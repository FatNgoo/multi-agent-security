import atexit
import math
import re
import struct
from functools import lru_cache
from threading import Lock
from weakref import WeakSet

from app.config import settings
from app.rag.ingestion.sources import atomic_write
from app.rag.schemas import digest

MODELS = {"BAAI/bge-m3": (1024, "cls"), "intfloat/multilingual-e5-small": (384, "mean")}
LOAD_LOCK = Lock()
CLIENT_LOCK = Lock()
_LOCAL_CLIENTS = WeakSet()


@atexit.register
def close_local_clients():
    for client in list(_LOCAL_CLIENTS):
        client.close()


def model_path(name, revision):
    if name not in {*MODELS, "BAAI/bge-reranker-v2-m3"} or not re.fullmatch("[a-f0-9]{40}", revision or ""):
        raise ValueError("unapproved_model_or_revision")
    return settings.rag_model_cache / name.replace("/", "--") / revision


def prepare(name, revision, network):
    from huggingface_hub import HfApi, snapshot_download

    path = model_path(name, revision)
    if not network:
        raise ValueError("network_opt_in_required")
    files = HfApi().list_repo_files(name, revision=revision)
    weight = "model.safetensors" if "model.safetensors" in files else "pytorch_model.bin"
    snapshot_download(
        name,
        revision=revision,
        local_dir=path,
        allow_patterns=[
            weight,
            "config.json",
            "tokenizer*",
            "special_tokens_map.json",
            "sentencepiece.bpe.model",
            "modules.json",
            "sentence_bert_config.json",
            "config_sentence_transformers.json",
            "1_Pooling/config.json",
            "README.md",
            "LICENSE*",
        ],
    )
    return {"model": name, "revision": revision, "path": str(path)}


@lru_cache(maxsize=2)
def encoder(path, model):
    from sentence_transformers import SentenceTransformer
    from sentence_transformers.models import Transformer, Pooling

    if not path.is_dir():
        raise ValueError("embedding_unavailable")
    # Both pooling rules are specified in the respective model cards.
    transformer = Transformer(
        str(path),
        max_seq_length=512,
        model_args={"local_files_only": True},
        tokenizer_args={"local_files_only": True},
    )
    width = transformer.get_word_embedding_dimension()
    if width != MODELS[model][0]:
        raise ValueError("embedding_dimension_mismatch")
    return SentenceTransformer(
        modules=[transformer, Pooling(width, pooling_mode=MODELS[model][1])], device="cpu"
    )


@lru_cache(maxsize=4)
def _open_client(url, data_dir):
    from qdrant_client import QdrantClient

    if url == "local":
        client = QdrantClient(path=str(data_dir / "qdrant"), force_disable_check_same_thread=True)
        _LOCAL_CLIENTS.add(client)
        return client
    return QdrantClient(
        url=url, timeout=max(1, int(settings.rag_search_timeout_seconds)), check_compatibility=False
    )


def vector_client(url, data_dir):
    # Qdrant local holds an exclusive storage lock; concurrent cold reads must share one client.
    with CLIENT_LOCK:
        return _open_client(url, data_dir)


def payload(record, chunk):
    return {
        "document_id": record.document_id,
        "version_id": record.version_id,
        "source_ids": [record.provenance.source_id],
        "knowledge_types": [record.knowledge_type],
        **{
            k: getattr(record, k)
            for k in ("platforms", "tactics", "technique_ids", "rule_ids", "log_sources", "event_ids")
        },
    }


class DenseIndex:
    def __init__(self, model, revision):
        self.name = model
        self.path = model_path(model, revision)
        with LOAD_LOCK:
            self.model = encoder(self.path, model)
        self.tokenizer = self.model.tokenizer
        self.dim = self.model.get_sentence_embedding_dimension()
        self.signature = {
            "model": model,
            "revision": revision,
            "dimension": self.dim,
            "pooling": MODELS[model][1],
            "normalize": True,
            "preprocess": "title-id-v1",
            "tokenizer": revision,
            "max_length": 512,
            "device": "cpu",
        }

    @classmethod
    def configured(cls):
        return cls(settings.rag_embedding_model, settings.rag_embedding_revision)

    @property
    def client(self):
        return vector_client(settings.rag_qdrant_url, settings.rag_knowledge_dir)

    def encode(self, texts, query=False):
        prefix = ("query: " if query else "passage: ") if self.name.startswith("intfloat/") else ""
        return self.model.encode(
            [prefix + s for s in texts],
            normalize_embeddings=True,
            show_progress_bar=False,
            batch_size=settings.rag_embedding_batch_size,
        ).tolist()

    def verify(self, collection, ids):
        size = self.client.get_collection(collection).config.params.vectors["dense"].size
        if size != self.dim or self.client.count(collection, exact=True).count != len(ids):
            raise ValueError("incomplete_vector_collection")
        for pos in range(0, len(ids), 256):
            group = ids[pos : pos + 256]
            points = self.client.retrieve(collection, group, with_payload=False, with_vectors=False)
            if {str(p.id) for p in points} != set(group):
                raise ValueError("vector_membership_mismatch")
        if ids and not self.client.query_points(collection, query=ids[0], using="dense", limit=1).points:
            raise ValueError("vector_smoke_failed")

    def build(self, collection, rows):
        from qdrant_client import models as q

        self.client.create_collection(
            collection, vectors_config={"dense": q.VectorParams(size=self.dim, distance=q.Distance.COSINE)}
        )
        if settings.rag_qdrant_url != "local":
            for field in (
                "source_ids",
                "knowledge_types",
                "platforms",
                "tactics",
                "technique_ids",
                "rule_ids",
                "log_sources",
                "event_ids",
            ):
                self.client.create_payload_index(
                    collection,
                    field,
                    q.PayloadSchemaType.INTEGER if field == "event_ids" else q.PayloadSchemaType.KEYWORD,
                    wait=True,
                )
        directory = settings.rag_knowledge_dir / "vectors" / digest(self.signature)
        encoded = 0
        width = settings.rag_embedding_batch_size
        for pos in range(0, len(rows), width):
            batch = rows[pos : pos + width]
            needs = {
                c["text_sha256"]: c["text"] for _, c in batch if not (directory / c["text_sha256"]).exists()
            }
            if needs:
                vectors = self.encode(list(needs.values()))
                for key, vector in zip(needs, vectors, strict=True):
                    if len(vector) != self.dim or not all(map(math.isfinite, vector)):
                        raise ValueError("invalid_embedding")
                    atomic_write(directory / key, struct.pack(f"<{self.dim}f", *vector))
                encoded += len(needs)
            points = [
                q.PointStruct(
                    id=c["id"],
                    payload=payload(rec, c),
                    vector={
                        "dense": list(
                            struct.unpack(f"<{self.dim}f", (directory / c["text_sha256"]).read_bytes())
                        )
                    },
                )
                for rec, c in batch
            ]
            self.client.upsert(collection, points, wait=True)
        self.verify(collection, [c["id"] for _, c in rows])
        return encoded

    def search(self, signature, collection, query, filters, limit):
        from qdrant_client import models as q

        if signature != self.signature:
            raise ValueError("embedding_unavailable")
        conditions = [
            q.FieldCondition(key=k, match=q.MatchAny(any=v)) for k, v in filters.model_dump().items() if v
        ]
        points = self.client.query_points(
            collection,
            query=self.encode([query], query=True)[0],
            using="dense",
            query_filter=q.Filter(must=conditions) if conditions else None,
            limit=limit,
            with_payload=False,
        ).points
        return {str(p.id): p.score for p in points}


@lru_cache(maxsize=1)
def reranker(path):
    from sentence_transformers import CrossEncoder

    if not path.is_dir():
        raise ValueError("reranker_unavailable")
    return CrossEncoder(str(path), device="cpu", local_files_only=True)


def rerank(query, candidates):
    if not settings.rag_rerank_enabled:
        raise ValueError("reranker_unavailable")
    ranker = reranker(model_path(settings.rag_rerank_model, settings.rag_rerank_revision))
    return ranker.predict([(query, text) for _, text in candidates], show_progress_bar=False).tolist()
