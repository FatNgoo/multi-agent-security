"""Read-only public knowledge routes. Publishing is exclusively a local CLI operation."""

from fastapi import APIRouter, HTTPException, Query
from app.db.database import SessionLocal
from app.rag.repository import active_snapshot, document, snapshot
from app.rag.schemas import Search
from app.rag.service import KnowledgeService, status

router = APIRouter(prefix="/api/v1/knowledge", tags=["knowledge"])


@router.post("/search")
def search(body: Search):
    with SessionLocal() as db:
        identifier = active_snapshot(db)
    return KnowledgeService().search(body, identifier)


@router.get("/status")
def knowledge_status():
    return status()


@router.get("/sources")
def sources(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)):
    with SessionLocal() as db:
        row = snapshot(db, active_snapshot(db))
    manifest = row["manifest"] if row else {}
    items = [
        {
            "source_id": k,
            "url": v.get("canonical_url"),
            "revision": v.get("revision"),
            "license": v.get("license"),
            "review_status": "source_extracted",
            "count": row["counts"]["sources"][k],
            "policy": v.get("inclusion_policy"),
        }
        for k, v in sorted(manifest.items())
    ]
    return {
        "total": len(items),
        "items": items[offset : offset + limit],
        "snapshot_id": row["id"] if row else None,
    }


@router.get("/documents/{document_id}")
def get_document(document_id: str, snapshot_id: str | None = Query(None, pattern=r"^[a-f0-9]{64}$")):
    with SessionLocal() as db:
        identifier = snapshot_id or active_snapshot(db)
    result = document(identifier, document_id) if identifier else None
    if not result:
        raise HTTPException(404, "Knowledge document not found in snapshot")
    return result
