import json
from types import SimpleNamespace
from app.agents import specialists
from app.config import settings


class FakeTools:
    request = SimpleNamespace(model_dump=lambda **kwargs: {"dataset_ids": ["allowed"]})
    coverage = {"truncated": False, "returned_records": 26}
    tokens = {"prompt": 0, "completion": 0}
    llm_calls = 0

    def checkpoint(self):
        pass

    def remaining(self):
        return 30

    def run(self, role, name, **arguments):
        assert "dataset_id" not in arguments
        return [{"evidence_id": "real-id", "description": "Untrusted log content"}]


def test_provider_tool_scope_and_reference_validation(monkeypatch):
    monkeypatch.setattr(settings, "gemini_api_key", "synthetic-test-key")

    def run_with_reference(reference):
        class Client:
            def __init__(self, **kwargs):
                assert kwargs["max_retries"] == 0
                self.chat = SimpleNamespace(completions=self)
                self.count = 0

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def create(self, **kwargs):
                self.count += 1
                if self.count == 1 and kwargs.get('tool_choice') != 'none':
                    calls = [SimpleNamespace(id="call-1", function=SimpleNamespace(name="query_events", arguments='{"dataset_id":"outside-scope"}'))]
                    message = SimpleNamespace(tool_calls=calls, content=None, model_dump=lambda **kw: {"role": "assistant", "content": "tool requested"})
                else:
                    assert 'tools' not in kwargs
                    content = json.dumps({"text": "Giả thuyết cần xác minh", "evidence_ids": [reference], "limitations": ["Lab only"]})
                    message = SimpleNamespace(tool_calls=None, content=content, model_dump=lambda **kw: {"role": "assistant", "content": content})
                return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5))
        monkeypatch.setattr(specialists, "OpenAI", Client)
        tools = FakeTools()
        tools.tokens = {"prompt": 0, "completion": 0}
        return specialists.interpret("persistence", tools, "gemini")

    assert run_with_reference("real-id")["status"] == "completed"
    assert run_with_reference("invented-id")["status"] == "unavailable"


def test_c2_repairs_unknown_id_and_accepts_scoped_id_visible_in_statistics(monkeypatch):
    tools = FakeTools()
    tools.tokens = {"prompt": 0, "completion": 0}
    events = [{"evidence_id": f"event-{i}", "source": "zeek_conn"} for i in range(26)]
    tools.run = lambda *args: events
    context = {"beacon_statistics": [{"evidence_ids": ["event-25"]}]}
    calls = []

    def reply(client, budget, role, mode, **options):
        calls.append(options)
        prompt = json.loads(options["messages"][1]["content"])
        assert "event-25" not in [e["evidence_id"] for e in prompt["scoped_evidence"]]
        assert "event-25" in prompt["investigation_context"]["beacon_statistics"][0]["evidence_ids"]
        if len(calls) == 2:
            assert "response_format" in options
        reference = "outside-scope" if len(calls) == 1 else "event-25"
        content = json.dumps({"text": "Xác minh kết nối", "evidence_ids": [reference]})
        message = SimpleNamespace(content=content, tool_calls=None,
                                  model_dump=lambda **kw: {"role": "assistant", "content": content})
        return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    from contextlib import nullcontext
    monkeypatch.setattr(settings, "deepseek_api_key", "mock")
    monkeypatch.setattr(specialists, "OpenAI", lambda **kw: nullcontext())
    monkeypatch.setattr(specialists, "completion", reply)
    result = specialists.interpret("c2", tools, "deepseek", context)
    assert len(calls) == 2 and result["status"] == "completed"
    assert result["assessment"]["evidence_ids"] == ["event-25"]
