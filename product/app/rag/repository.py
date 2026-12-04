from functools import lru_cache

from sqlalchemy import select
from app.config import settings
from app.db.database import SessionLocal
from app.rag import tables as t


def active_snapshot(db):
    return db.scalar(select(t.active.c.snapshot_id).where(t.active.c.slot == 1))


def snapshot(db, identifier):
    if not identifier:
        return None
    return (
        db.execute(select(t.snapshots).where(t.snapshots.c.id == identifier, t.snapshots.c.status == "ready"))
        .mappings()
        .first()
    )


def pin(db):
    row = snapshot(db, active_snapshot(db)) if settings.rag_enabled else None
    return {
        "enabled": settings.rag_enabled,
        "snapshot_id": row["id"] if row else None,
        "requested_mode": settings.rag_mode if settings.rag_enabled else "legacy",
        "embedding_signature": row["signature"] if row else None,
        "legacy_tool": settings.rag_legacy_tool_enabled,
        "prefetch": settings.rag_prefetch_enabled,
        "max_chunks": settings.rag_max_chunks,
        "max_context_tokens": settings.rag_max_context_tokens,
        "max_searches": settings.rag_max_searches_per_job,
        "timeout": settings.rag_search_timeout_seconds,
        "top_k": settings.rag_top_k,
        "bm25_k": settings.rag_bm25_top_k,
        "dense_k": settings.rag_dense_top_k,
        "rrf_k": settings.rag_rrf_k,
    }


@lru_cache(maxsize=4)
def content(identifier):
    with SessionLocal() as db:
        stmt = (
            select(t.chunks, t.versions.c.document_id, t.versions.c.record)
            .select_from(t.members)
            .join(t.chunks, t.chunks.c.id == t.members.c.chunk_id)
            .join(t.versions, t.versions.c.id == t.chunks.c.version_id)
            .where(t.members.c.snapshot_id == identifier)
            .order_by(t.chunks.c.id)
        )
        return {r["id"]: dict(r) for r in db.execute(stmt).mappings()}


def document(identifier, document_id):
    with SessionLocal() as db:
        stmt = (
            select(t.versions.c.id, t.versions.c.record)
            .select_from(t.members)
            .join(t.chunks, t.chunks.c.id == t.members.c.chunk_id)
            .join(t.versions, t.versions.c.id == t.chunks.c.version_id)
            .where(t.members.c.snapshot_id == identifier, t.versions.c.document_id == document_id)
            .limit(1)
        )
        row = db.execute(stmt).first()
        if row:
            record = row.record
            return {
                "snapshot_id": identifier,
                "document_id": document_id,
                "document_version_id": row.id,
                **{k: v for k, v in record.items() if k not in {"body", "structured"}},
                "excerpt": record["body"][:1400],
                "links": [
                    link
                    for link in db.scalars(select(t.links.c.data).where(t.links.c.snapshot_id == identifier))
                    if document_id in (link["from_id"], link["to_id"])
                ],
            }


@lru_cache(maxsize=4)
def mitigations(identifier):
    with SessionLocal() as db:
        result = {}
        for link in db.scalars(select(t.links.c.data).where(t.links.c.snapshot_id == identifier)):
            if link["relation_type"] == "mitigates" and link["mapping_status"] == "source_explicit":
                technique = link["to_id"].removeprefix("mitre_enterprise:")
                result.setdefault(technique, set()).add(link["from_id"])
        return result
