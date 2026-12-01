import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents import response_agent, specialists
from app.config import settings
from app.main import app
from tests.helpers import upload_case

@pytest.mark.parametrize("invalid", [False, True])
def test_first_provider_turn_receives_refs_and_validates_each_role(fixture_snapshot, monkeypatch, invalid):
    captured = []

    def create(**options):
        data = json.loads(options["messages"][1]["content"])
        refs = [h["knowledge_ref_id"] for h in data["KNOWLEDGE_CONTEXT"]]
        captured.append(refs)
        evidence = data.get("scoped_evidence", data.get("evidence"))
        citation = ["kb:never-displayed"] if invalid else refs[:1]
        fields = {"evidence_ids": [evidence[0]["evidence_id"]], "knowledge_ref_ids": citation}
        if "role" in data:
            reply = {"text": "Đối chiếu dấu vết.", **fields}
        else:
            reply = {
                "summary": "Xác minh",
                "steps": [
                    {
                        "title": "Kiểm tra",
                        "action": "Đối chiếu",
                        "condition": "Sau phê duyệt",
                        "verification": "Kiểm tra log",
                        **fields,
                    }
                ],
            }
        msg = SimpleNamespace(
            content=json.dumps(reply),
            tool_calls=None,
            model_dump=lambda **kw: {"role": "assistant", "content": json.dumps(reply)},
        )
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    fake = lambda **kw: nullcontext(
        SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    )
    monkeypatch.setattr(specialists, "OpenAI", fake)
    monkeypatch.setattr(response_agent, "OpenAI", fake)
    monkeypatch.setattr(settings, "deepseek_api_key", "unit-test")
    with TestClient(app) as client:
        scope = upload_case(client)
        result = client.post(
            "/api/v1/investigate", json={**scope, "mode": "deepseek", "strategy": "single_agent"}
        ).json()
        kb = result["knowledge"]
        assert captured and all(captured)
        assert {t["agent"] for t in kb["retrieval_trace"] if t["injected_refs"]} == {
            "single_agent",
            "response",
        }
        assert kb["snapshot_id"] == fixture_snapshot[0]["snapshot_id"]
        assert all("query" not in t for t in kb["retrieval_trace"])
        assert result["response_plan"]["source"] == ("local_playbook" if invalid else "ai")
        if invalid:
            assert result["response_plan"]["error_code"] == "invalid_knowledge_reference"
            assert all(not r["cited"] for r in kb["references"])
        else:
            assert any(r["cited"] for r in kb["references"])
        assert "kb:never-displayed" not in json.dumps(result)
        assert result["timings"]["llm_calls"] == len(captured)
