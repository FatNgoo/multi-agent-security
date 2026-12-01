"""Shared read-only entry point. SQL owns membership; backend scores are diagnostics."""

import json
import re
from importlib.util import find_spec
import time
from sqlalchemy import select
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import BoundedSemaphore

from app.config import settings
from app.db.database import SessionLocal
from app.rag.repository import active_snapshot, content, mitigations, snapshot
from app.rag.retrieval.lexical import expand, fusion, lexical, ranked
from app.tools.attack import CORPUS_VERSION, lookup

_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="knowledge-read")
_SLOTS = BoundedSemaphore(2)
_LEX_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="knowledge-sql")
_LEX_SLOTS = BoundedSemaphore(2)


def bounded(fn, deadline, *, lexical_work=False):
    pool, slots = (_LEX_POOL, _LEX_SLOTS) if lexical_work else (_POOL, _SLOTS)
    if not slots.acquire(blocking=False):
        raise TimeoutError
    if deadline <= time.monotonic():
        slots.release()
        raise TimeoutError
    future = pool.submit(fn)
    future.add_done_callback(lambda _: slots.release())
    try:
        return future.result(timeout=max(0, deadline - time.monotonic()))
    except TimeoutError:
        future.cancel()
        raise


def legacy_hits(request):
    hits = []
    for item in lookup(request.query):
        tech = item["technique_id"]
        meta = {"knowledge_types": ["attack_technique"], "source_ids": ["legacy"], "technique_ids": [tech]}
        if any(
            v and not set(v).intersection(meta.get(k, [])) for k, v in request.filters.model_dump().items()
        ):
            continue
        ref = f"legacy:{CORPUS_VERSION}:{tech}"
        hits.append(
            {
                "knowledge_ref_id": ref,
                "chunk_id": ref,
                "document_id": "mitre_enterprise:" + tech,
                "document_version_id": CORPUS_VERSION,
                "native_id": tech,
                "title": item["name"],
                "excerpt": item["summary"],
                "knowledge_type": "attack_technique",
                "source_id": "legacy",
                "source_url": item["source"],
                "source_revision": CORPUS_VERSION,
                "locator": tech,
                "snapshot_id": None,
                "review_status": "human_reviewed",
                "rank": len(hits) + 1,
                "scores": {"overlap": item["retrieval_score"]},
                "retrieval_reason": "legacy_overlap",
            }
        )
    return hits[: request.top_k]


def make_hit(row, identifier, rank, reason, scores):
    rec, p = row["record"], row["record"]["provenance"]
    return {
        "knowledge_ref_id": "kb:" + row["id"],
        "chunk_id": row["id"],
        "document_id": row["document_id"],
        "document_version_id": row["version_id"],
        "native_id": rec["native_id"],
        "title": rec["title"],
        "excerpt": row["text"][:1400],
        "knowledge_type": rec["knowledge_type"],
        "source_id": p["source_id"],
        "source_url": p["source_url"],
        "source_revision": p["source_revision"],
        "locator": p["locator"],
        "snapshot_id": identifier,
        "review_status": rec["review_status"],
        "rank": rank,
        "scores": scores,
        "retrieval_reason": reason,
    }


class KnowledgeService:
    def search(self, request, snapshot_id, deadline=None, config=None):
        started = time.monotonic()
        config = config or {}
        mode = request.mode or config.get("requested_mode", settings.rag_mode)
        deadline = deadline if deadline is not None else started + settings.rag_search_timeout_seconds
        effective, reason, counts = mode, None, {}

        def finish(hits, status=None):
            return {
                "snapshot_id": snapshot_id,
                "requested_mode": mode,
                "effective_mode": effective,
                "status": status or ("degraded" if reason else "ok" if hits else "no_relevant_knowledge"),
                "fallback_reason": reason,
                "counts": counts,
                "hits": hits,
                "duration_ms": round((time.monotonic() - started) * 1000, 3),
            }

        if mode == "legacy":
            return finish(legacy_hits(request))
        if not config.get("enabled", settings.rag_enabled):
            effective, reason = "legacy", "disabled"
            return finish(legacy_hits(request), "disabled")
        try:

            def lexical_stage():
                with SessionLocal() as db:
                    snap = snapshot(db, snapshot_id)
                if not snap:
                    return None, {}, {}, set()
                return snap, *lexical(snapshot_id, request.query, request.filters)

            snap, exact, sparse, eligible = bounded(lexical_stage, deadline, lexical_work=True)
            if not snap:
                effective, reason = "legacy", "snapshot_not_ready"
                return finish(legacy_hits(request))
        except Exception as exc:
            effective, reason = (
                "legacy",
                "retrieval_timeout" if isinstance(exc, TimeoutError) else "lexical_unavailable",
            )
            return finish(legacy_hits(request))
        dense, rrf, reranked = {}, {}, {}
        lex_order = ranked(sparse, max(request.top_k, config.get("bm25_k", settings.rag_bm25_top_k)))
        counts.update(exact=len(exact), bm25=len(lex_order), eligible=len(eligible))
        if mode in {"dense", "hybrid", "hybrid_rerank"}:
            if not snap["signature"]:
                effective, reason = "bm25", "embedding_unavailable"
            elif eligible:

                def dense_stage():
                    from app.rag.retrieval.dense import DenseIndex

                    sig = snap["signature"]
                    try:
                        adapter = DenseIndex(sig["model"], sig["revision"])
                    except Exception as exc:
                        raise ValueError("embedding_unavailable") from exc
                    return adapter.search(
                        sig,
                        snap["collection"],
                        expand(request.query),
                        request.filters,
                        max(request.top_k, config.get("dense_k", settings.rag_dense_top_k)),
                    )

                try:
                    dense = bounded(dense_stage, deadline)
                    counts["dense"] = len(dense)
                except Exception as exc:
                    effective = "bm25"
                    reason = (
                        "retrieval_timeout"
                        if isinstance(exc, TimeoutError)
                        else "embedding_unavailable"
                        if str(exc) == "embedding_unavailable"
                        else "vector_unavailable"
                    )
        if not exact and not sparse:
            # Conservative abstention without a calibrated model-specific relevance threshold.
            return finish([])
        rows = content(snapshot_id)
        if effective == "bm25":
            order = ranked(sparse, len(sparse))
            if exact and config.get("pin_exact", True):
                order = sorted(exact) + order
        elif effective == "dense":
            order = ranked(dense, len(dense))
        else:
            rrf = fusion([lex_order, ranked(dense, len(dense))], config.get("rrf_k", settings.rag_rrf_k))
            order = ranked(rrf, len(rrf))
            if effective == "hybrid_rerank" and order:
                from app.rag.retrieval.dense import rerank

                top = order[:20]
                try:
                    values = bounded(
                        lambda: rerank(request.query, [(k, rows[k]["text"]) for k in top]), deadline
                    )
                    reranked = dict(zip(top, values, strict=True))
                    order = ranked(reranked, len(top)) + order[20:]
                except Exception as exc:
                    effective, reason = (
                        "hybrid",
                        "retrieval_timeout" if isinstance(exc, TimeoutError) else "reranker_unavailable",
                    )
            order = sorted(exact, key=lambda k: (-rrf.get(k, 0), k)) + order
        linked = set()
        if request.role == "response" and effective != "dense":
            ids = re.findall(r"\bT\d{4}(?:\.\d{3})?\b", request.query.upper())
            if ids:
                targets = set().union(*(mitigations(snapshot_id).get(technique, set()) for technique in ids))
                linked = {key for key in eligible if rows[key]["document_id"] in targets}
                if linked:
                    best = min(linked, key=lambda k: (-rrf.get(k, 0), -sparse.get(k, 0), k))
                    order = order[:1] + [best] + order[1:]
        hits, per_doc = [], {}
        for key in dict.fromkeys(order):
            if key not in eligible:
                continue
            row = rows[key]
            doc = row["document_id"]
            if per_doc.get(doc, 0) == 2:
                continue
            per_doc[doc] = per_doc.get(doc, 0) + 1
            scores = {
                "exact": exact.get(key),
                "bm25": sparse.get(key),
                "dense": dense.get(key),
                "rrf": rrf.get(key),
                "rerank": reranked.get(key),
            }
            why = effective
            if key in linked:
                why = "source_explicit_mitigation"
            elif key in exact and effective != "dense" and config.get("pin_exact", True):
                why = "exact"
            hits.append(make_hit(row, snapshot_id, len(hits) + 1, why, scores))
            if len(hits) == request.top_k:
                break
        return finish(hits)


def status(probe=True):
    from app.rag import tables as t

    with SessionLocal() as db:
        snap = snapshot(db, active_snapshot(db))
        latest = db.execute(
            select(t.builds.c.status, t.builds.c.details).order_by(t.builds.c.started_at.desc()).limit(1)
        ).first()
        failure = db.scalar(
            select(t.builds.c.details)
            .where(t.builds.c.status == "failed")
            .order_by(t.builds.c.started_at.desc())
            .limit(1)
        )
    last = settings.rag_knowledge_dir / "last-build.json"
    result = {
        "enabled": settings.rag_enabled,
        "mode": settings.rag_mode,
        "active_snapshot": snap["id"] if snap else None,
        "counts": snap["counts"] if snap else {},
        "embedding_signature": snap["signature"] if snap else None,
        "lexical": "ready" if snap else "snapshot_not_ready",
        "dense": "not_indexed",
        "embedding_cache": "not_indexed",
        "last_build": (latest.details or {"status": latest.status})
        if latest
        else json.loads(last.read_bytes())
        if last.is_file()
        else None,
        "last_failure": failure,
    }
    if snap and snap["signature"]:
        from app.rag.retrieval.dense import model_path

        result["dense"] = "indexed"
        signature = snap["signature"]
        try:
            directory = model_path(signature["model"], signature["revision"])
            weights = any((directory / name).is_file() for name in ("model.safetensors", "pytorch_model.bin"))
            prepared = weights and (directory / "tokenizer_config.json").is_file() and find_spec("sentence_transformers") is not None
        except (KeyError, ValueError):
            prepared = False
        result["embedding_cache"] = "prepared" if prepared else "embedding_unavailable"
        if probe:
            from app.rag.retrieval.dense import vector_client

            try:
                client = vector_client(settings.rag_qdrant_url, settings.rag_knowledge_dir)
                exists = bounded(lambda: client.collection_exists(snap["collection"]), time.monotonic() + 2)
                result["dense"] = ("ready" if prepared else "embedding_unavailable") if exists else "vector_unavailable"
            except Exception:
                result["dense"] = "vector_unavailable"
    return result
