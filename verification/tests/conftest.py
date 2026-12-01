"""Tests always use an isolated temporary database and offline providers."""
import os
import tempfile
import pytest
from pathlib import Path

TEST_DIRECTORY = Path(tempfile.mkdtemp(prefix="multi-agent-security-tests-"))
os.environ["DATABASE_URL"] = "sqlite:///" + (TEST_DIRECTORY / "test.db").as_posix()
os.environ["AGENT_MODE"] = "offline"
os.environ["WORKER_ENABLED"] = "false"
os.environ["RAG_ENABLED"] = "false"
os.environ["RAG_ALLOW_NETWORK_FETCH"] = "false"
os.environ["RAG_KNOWLEDGE_DIR"] = str(TEST_DIRECTORY / "knowledge")
os.environ["RAG_QDRANT_URL"] = "local"


@pytest.fixture
def fixture_snapshot(tmp_path, monkeypatch):
    import yaml
    from app.config import settings
    from app.rag.ingestion import publish
    from app.rag.schemas import Provenance, Record, digest
    from app.db.database import init_db

    init_db()
    fixture_file = Path(__file__).resolve().parents[1] / 'rag_fixtures/reference.yaml'
    raw = fixture_file.read_bytes()
    catalog = {}
    for doc in yaml.safe_load(raw):
        prov = Provenance(
            source_id="fixture",
            source_url="https://example.org/reference",
            source_revision=digest(raw),
            source_path=fixture_file.name,
            locator=doc["id"],
            raw_sha256=digest(raw),
            retrieved_at="2026-12-01T00:00:00Z",
            license="Project-local test fixture",
        )
        record = Record(
            native_id=doc["id"],
            title=doc["title"],
            body=doc["body"],
            knowledge_type=doc["type"],
            provenance=prov,
            rule_ids=["run_key"] if doc["id"] == "run_key" else [],
            log_sources=["sysmon"] if doc["id"] == "event-13" else [],
            event_ids=[13] if doc["id"] == "event-13" else [],
        )
        catalog[record.document_id] = record
    monkeypatch.setattr(publish, "collect", lambda: (catalog, [], {"fixture": {"license": prov.license}}))
    monkeypatch.setattr(settings, "rag_enabled", True)
    monkeypatch.setattr(settings, "rag_mode", "bm25")
    monkeypatch.setattr(settings, "rag_knowledge_dir", tmp_path)
    return publish.build(), catalog
