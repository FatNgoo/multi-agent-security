import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.provider_runtime import KnowledgeReferenceError
from app.db.database import SessionLocal
from app.main import app
from app.rag.context import JobKnowledge, query_for
from app.rag.ingestion import publish
from app.rag.repository import pin
from app.rag.schemas import Filters, Search
from app.schemas.domain import Assessment
from app.schemas.investigation import InvestigationRequest
from app.services.investigations import claim_job, create_job, run_claimed_job
from app.tools.shared import Cancelled
from tests.helpers import upload_case


def test_reserved_budget_cache_role_and_unshown_refs(fixture_snapshot):
    with SessionLocal() as db:
        cfg = pin(db)
    tools = SimpleNamespace(checkpoint=lambda: None, remaining=lambda: 1000, reserved_llm_calls=1)
    kb = JobKnowledge({**cfg, "max_searches": 1})
    first = kb.retrieve(tools, "response", "run_key", Filters())
    assert first
    ref = first[0]["knowledge_ref_id"]
    with pytest.raises(KnowledgeReferenceError):
        kb.validate("response", [ref])
    kb.sent("response")
    assert kb.validate("response", [ref]) is None
    with pytest.raises(KnowledgeReferenceError):
        kb.validate("persistence", [ref])
    assert not kb.retrieve(tools, "response", "run_key", Filters(), "model_tool")
    assert kb.trace[-1]["cache_hit"]
    assert not kb.retrieve(tools, "response", "another query", Filters())
    assert kb.trace[-1]["fallback_reason"] == "budget_exhausted"
    tiny = JobKnowledge({**cfg, "max_context_tokens": 10})
    assert not tiny.retrieve(tools, "response", "run_key", Filters())
    tiny.sent("response")
    assert tiny.trace[-1]["final_refs"] and not tiny.trace[-1]["injected_refs"]
    tools.remaining = lambda: 2
    assert not JobKnowledge(cfg).retrieve(tools, "persistence", "run_key", Filters())

    def cancel():
        raise Cancelled

    tools.checkpoint = cancel
    with pytest.raises(Cancelled):
        kb.retrieve(tools, "response", "run_key", Filters())


def test_query_does_not_include_raw_observation_and_claims_validate():
    values = {"host": "SECRET-HOST", "command_line": "private command", "raw": {"key": "hidden"}}
    query, _ = query_for(
        "persistence",
        {"findings": [{"rule_id": "run_key", "technique_ids": ["T1547.001"]}]},
        [{"source": "sysmon", "event_id": 13, **values}],
    )
    assert "T1547.001" in query and "Sysmon event 13" in query
    assert all(value not in query for value in ("SECRET-HOST", "private command", "hidden"))
    base = {"text": "Observation", "evidence_ids": ["event1"]}
    bad = {"statement": "Observation", "claim_type": "observation", "evidence_ids": ["other"]}
    with pytest.raises(ValueError):
        Assessment(**base, claims=[bad])
    with pytest.raises(ValueError):
        Assessment(**base, claims=[{"statement": "External claim", "claim_type": "reference"}])


def test_queued_job_survives_corpus_switch(fixture_snapshot):
    original, catalog = fixture_snapshot
    with TestClient(app) as client:
        request = InvestigationRequest.model_validate(upload_case(client))
        identifier = create_job(request)
        item = catalog["fixture:run_key"]
        catalog[item.document_id] = item.model_copy(update={"body": "New reference version"})
        changed = publish.build()
        assert changed["snapshot_id"] != original["snapshot_id"]
        assert claim_job(identifier, "test-worker")
        run_claimed_job(identifier, "test-worker")
        job = client.get("/api/v1/investigations/" + identifier).json()
        assert job["result"]["knowledge"]["snapshot_id"] == original["snapshot_id"]
        assert job["status"] == "completed" and job["result"]["timings"]["llm_calls"] == 0
        report = client.get(f"/api/v1/investigations/{identifier}/report", params={"format": "markdown"})
        assert original["snapshot_id"] in report.text


def test_sql_unavailable_timeout_and_document_history(fixture_snapshot, monkeypatch):
    from app.rag import service

    original, _ = fixture_snapshot

    def broken(*args):
        raise RuntimeError("an internal message with sensitive text")

    monkeypatch.setattr(service, "lexical", broken)
    r = service.KnowledgeService().search(Search(query="dns", mode="hybrid"), original["snapshot_id"])
    assert r["fallback_reason"] == "lexical_unavailable" and "sensitive text" not in json.dumps(r)
    r = service.KnowledgeService().search(
        Search(query="dns", mode="hybrid"), original["snapshot_id"], deadline=0
    )
    assert r["fallback_reason"] == "retrieval_timeout"
