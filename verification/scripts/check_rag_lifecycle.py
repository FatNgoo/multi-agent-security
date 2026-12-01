"""Publish a scoped extract from the locked Zeek reference, then restore the verification pointer."""

import json
import tempfile
from pathlib import Path
from shutil import copytree

import yaml

from app.config import settings
from app.db.database import SessionLocal, init_db
from app.rag.ingestion import publish, sources
from app.rag.repository import active_snapshot, content, document
from app.rag.schemas import Search
from app.rag.service import KnowledgeService


def main():
    if settings.deployment_environment != "verification":
        raise RuntimeError("Verification only")
    init_db()
    with SessionLocal() as db:
        original = active_snapshot(db)
    row = next(c for c in content(original).values() if c["document_id"] == "zeek_docs:conn.fields")["record"]
    field = row["structured"]["fields"]["uid"]
    original_bundle = sources.BUNDLE
    raw_root = settings.rag_knowledge_dir
    # Keep the published source lock and registry outside this demo's temporary staging manifest.
    lock = sources.read_lock()
    with tempfile.TemporaryDirectory(prefix="knowledge-lifecycle-") as directory:
        path = Path(directory)
        curated = path / "bundle"
        copytree(original_bundle, curated)
        # Work on a private manifest and raw/cache paths using directory links to the verification-only data.
        staging = path / "data"
        staging.mkdir()
        for sub in ("raw", "vectors"):
            (staging / sub).symlink_to((raw_root / sub).resolve(), target_is_directory=True)
        if settings.rag_qdrant_url == "local":
            raise RuntimeError("Run lifecycle demo inside the verification API with its Qdrant service")
        sources.save_json(staging / "sources.lock.json", lock)
        sources.BUNDLE = publish.BUNDLE = curated
        settings.rag_knowledge_dir = staging
        registry = yaml.safe_load((curated / "sources.yaml").read_bytes())
        canonical = row["provenance"]["source_url"].split("#")[0] + "#field-Conn::Info$uid"
        entry = {
            "id": "zeek_uid_extract",
            "enabled": True,
            "local": True,
            "parser": "custom_sections",
            "url": canonical,
            "license": row["provenance"]["license"],
            "files": ["uid.yaml"],
            "policy": "Scoped UID definition from locked Zeek conn.fields at "
            + row["provenance"]["source_revision"],
        }
        registry["sources"].append(entry)
        (curated / "sources.yaml").write_text(yaml.safe_dump(registry), encoding="utf8")
        note = {"id": "connection-uid", "title": "Zeek connection UID field", "body": field["description"]}

        def ingest():
            (curated / "curated/uid.yaml").write_text(yaml.safe_dump(note), encoding="utf8")
            sources.sync([entry["id"]], resolve=True)
            return publish.build("hybrid")

        try:
            added = ingest()
            doc_id = entry["id"] + ":" + note["id"]
            req = Search(query="connection-uid", mode="hybrid", filters={"source_ids": [entry["id"]]})
            hit = KnowledgeService().search(req, added["snapshot_id"])
            assert hit["effective_mode"] == "hybrid" and hit["hits"][0]["document_id"] == doc_id
            assert added["embedded"] <= 1
            note["body"] += " Field type: " + field["type"]
            updated = ingest()
            assert updated["embedded"] <= 1 and updated["snapshot_id"] != added["snapshot_id"]
            assert (
                document(added["snapshot_id"], doc_id)["excerpt"]
                != document(updated["snapshot_id"], doc_id)["excerpt"]
            )
            entry["enabled"] = False
            (curated / "sources.yaml").write_text(yaml.safe_dump(registry), encoding="utf8")
            removed = publish.build("hybrid")
            assert not document(removed["snapshot_id"], doc_id) and document(added["snapshot_id"], doc_id)
            publish.rollback(added["snapshot_id"])
            assert KnowledgeService().search(req, added["snapshot_id"])["hits"]
            print(
                json.dumps(
                    {
                        "original": original,
                        "added": added,
                        "updated": updated,
                        "removed": removed,
                        "opening_old_version": True,
                        "restored": original,
                    }
                )
            )
        finally:
            publish.rollback(original)
            sources.BUNDLE = publish.BUNDLE = original_bundle
            settings.rag_knowledge_dir = raw_root


if __name__ == "__main__":
    main()
