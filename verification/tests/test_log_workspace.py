import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main
from app.db.database import Base
from app.db.models import Alert, Investigation

SAMPLES = Path(__file__).resolve().parents[1] / "logs" / "samples"


@pytest.fixture
def client(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + (tmp_path / "workspace.db").as_posix())
    Base.metadata.create_all(engine)
    monkeypatch.setattr(main, "SessionLocal", sessionmaker(bind=engine))
    with TestClient(main.app) as http:
        yield http
    engine.dispose()


@pytest.mark.parametrize("file,source", [("sysmon-event-viewer.xml", "sysmon"), ("synthetic-conn.tsv", "zeek_conn"),
                                         ("synthetic-zeek_conn.jsonl", "zeek_conn"), ("synthetic-zeek_dns.jsonl", "zeek_dns"),
                                         ("synthetic-zeek_http.jsonl", "zeek_http"), ("synthetic-sysmon.jsonl", "sysmon")])
def test_preview_does_not_store(client, file, source):
    data = (SAMPLES / file).read_bytes()
    result = client.post("/api/v1/logs/preview", files={"file": (file, data)})
    assert result.status_code == 200, result.text
    assert result.json()["source"] == source
    assert result.json()["sha256"] == hashlib.sha256(data).hexdigest()
    assert result.json()["records"] > 0
    assert client.get("/api/v1/overview").json()["recent"] == []
    assert client.get("/api/v1/datasets").json() == []


def test_ambiguous_or_mixed_zeek_file(client):
    conn = json.loads((SAMPLES / "synthetic-zeek_conn.jsonl").read_text().splitlines()[0])
    dns = json.loads((SAMPLES / "synthetic-zeek_dns.jsonl").read_text().splitlines()[0])
    ambiguous = {key: val for key, val in conn.items() if key in ("ts", "uid", "proto") or key.startswith("id.")}
    files = {"file": ("input.log", json.dumps(ambiguous))}
    assert client.post("/api/v1/logs/preview", files=files).status_code == 422
    explicit = client.post("/api/v1/logs/preview", files=files, data={"source_type": "zeek_conn"})
    assert explicit.status_code == 200
    mixed = {"file": ("mixed.log", json.dumps(conn) + "\n" + json.dumps(dns))}
    for endpoint in ("preview", "upload"):
        r = client.post("/api/v1/logs/" + endpoint, files=mixed, data={"source_type": "auto"})
        assert r.status_code == 422 and "line 2" in r.json()["detail"]
    assert client.get("/api/v1/datasets").json() == []


def test_retry_and_overview_trace_to_xml(client):
    xml = (SAMPLES / "sysmon-event-viewer.xml").read_bytes().replace(
        b"<EventID>1</EventID>", b"<EventID>1</EventID><EventRecordID>417</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>")
    files = {"file": ("events.xml", xml)}

    def save(_):
        result = client.post("/api/v1/logs/upload", files=files, data={"source_type": "auto", "reuse_existing": True})
        assert result.status_code == 201
        return result.json()

    with ThreadPoolExecutor(max_workers=3) as pool:
        saved = list(pool.map(save, range(3)))
    assert sorted(r["imported_records"] for r in saved) == [0, 0, 2]
    identifier = saved[0]["dataset_id"]
    assert all(r["dataset_id"] == identifier for r in saved)
    assert client.post("/api/v1/logs/preview", files=files).json()["duplicate_of"] == identifier
    assert [r["dataset_id"] for r in client.get("/api/v1/datasets", params={"ids": identifier}).json()] == [identifier]
    view = client.get("/api/v1/overview", params={"source": "sysmon"}).json()
    assert view["sources"] == {"sysmon": 2}
    assert sum(b["count"] for b in view["bins"]) == 2 and sum(t["count"] for t in view["types"]) == 2
    assert [r["record_index"] for r in view["recent"]] == [2, 1]
    evidence = client.get("/api/v1/evidence/" + view["recent"][-1]["evidence_id"]).json()
    assert evidence["raw"]["channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert evidence["raw"]["event_record_id"] == "417"
    assert evidence["raw"]["time_created"].endswith(".1234567Z")
    assert evidence["dataset_id"] == identifier


def test_overview_window_uses_event_time_and_keeps_fractional_boundaries(client):
    def event(ts):
        return json.dumps({"timestamp": ts, "event_id": 1, "host": "test", "description": "test"})
    times = ["2044-04-01T09:00:00.999998Z", "2044-04-01T09:00:00.999999Z", "2044-04-01T10:00:00.999999Z"]
    result = client.post("/api/v1/logs/upload", files={"file": ("events.jsonl", "\n".join(map(event, times)))})
    assert result.status_code == 201
    view = client.get("/api/v1/overview", params={"hours": 1}).json()
    assert view["end"].startswith("2044-04-01T10:00:00.999999")
    assert view["sources"] == {"sysmon": 2}
    assert sum(b["count"] for b in view["bins"]) == 2
    assert client.get("/api/v1/overview", params={"source": "zeek_dns"}).json()["recent"] == []
    exact = {"start_time": "2044-04-01T16:00:00.999998+07:00", "end_time": times[0]}
    single = client.get("/api/v1/overview", params=exact).json()
    assert single["sources"] == {"sysmon": 1} and single["recent"][0]["record_index"] == 1
    invalid = client.get("/api/v1/overview", params={"start_time": times[2], "end_time": times[0]})
    assert invalid.status_code == 422

@pytest.mark.parametrize("content", [b"not an event log", b"ElfFile\x00" + bytes(4100)])
def test_invalid_evtx_atomic(client, content):
    for action in ("preview", "upload"):
        response = client.post("/api/v1/logs/" + action, files={"file": ("bad.EVTX", content)})
        assert response.status_code == 422
    assert client.get("/api/v1/datasets").json() == []


def test_real_evtx_record_and_duplicate(client):
    sample = SAMPLES.parents[2] / "testcase/Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx"
    if not sample.exists():
        pytest.skip("Downloaded EVTX corpus is optional")
    data = sample.read_bytes()
    args = {"files": {"file": ("renamed.evtx", data)}, "data": {"reuse_existing": True}}
    preview = client.post("/api/v1/logs/preview", **args).json()
    assert preview["records"] == 1 and preview["source"] == "sysmon"
    assert client.post("/api/v1/logs/upload", **args).json()["imported_records"] == 1
    assert client.post("/api/v1/logs/upload", **args).json()["imported_records"] == 0
    row = client.get("/api/v1/overview").json()["recent"][0]
    evidence = client.get("/api/v1/evidence/" + row["evidence_id"]).json()
    assert evidence["event_id"] == 13 and evidence["raw"]["event_record_id"]
    assert evidence["raw"]["channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert evidence["raw"]["event_data"] and "<EventRecordID>" in evidence["raw"]["xml"]


def test_otrf_mixed_channels_timezone_and_atomic_failure(client):
    common = {"EventID": 1, "Hostname": "LAB", "Channel": "Security", "SourceName": "Microsoft-Windows-Security-Auditing"}
    rows = [{**common, "TimeCreated": "2020-10-19 10:46:42"},
            {**common, "SourceName": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational",
             "UtcTime": "2020-10-20 02:46:43", "RecordNumber": 55},
            {**common, "@timestamp": "2020-10-20T02:46:44Z"}]
    data = "\n".join(json.dumps(r) for r in rows)
    files = {"file": ("mix.json", data)}
    preview = client.post("/api/v1/logs/preview", files=files).json()
    assert preview["records"] == 2 and preview["missing_timezone"] == 1
    assert preview["source_counts"] == {"sysmon": 1, "windows_event": 1}
    result = client.post("/api/v1/logs/upload", files=files)
    assert result.status_code == 201
    for src, line in [("sysmon", 2), ("windows_event", 3)]:
        view = client.get("/api/v1/overview", params={"source": src}).json()
        assert view["sources"] == {src: 1} and view["recent"][0]["record_index"] == line
        evidence = client.get("/api/v1/evidence/" + view["recent"][0]["evidence_id"]).json()
        assert evidence["raw"] == rows[line - 1]
    invalid = client.post("/api/v1/logs/upload", files={"file": ("mix.json", data + "\n{")})
    assert invalid.status_code == 422 and len(client.get("/api/v1/datasets").json()) == 1

def test_metrics_uses_job_and_alert_times_with_binary_data_in_evidence(client):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with main.SessionLocal.begin() as db:
        db.add(Investigation(id="test", status="completed", request={}, config_snapshot={}, created_at=start, started_at=start,
                             finished_at=start + timedelta(milliseconds=12.345), result={"evidence": [{"raw": "\x00"}]}))
        db.flush()
        db.add(Alert(id="alert", investigation_id="test", severity="high", confidence="high", status="new",
                     detected_at=start, created_at=start + timedelta(milliseconds=2.5), detection_to_alert_ms=2.5))
    metrics = client.get("/api/v1/metrics").json()
    assert metrics["runtime"] == {"samples": 1, "p50_ms": 12.345, "p95_ms": 12.345}
    assert metrics["detection_to_alert"] == {"samples": 1, "p50_ms": 2.5, "p95_ms": 2.5}

def test_combined_otrf_zeek_preserves_line_and_resolves_per_event_source(client):
    connection = {"@proc": "zeek", "@stream": "conn", "ts": 100, "uid": "A",
                  "id_orig_h": "192.0.2.1", "id_orig_p": 12000, "id_resp_h": "192.0.2.2", "id_resp_p": 443, "proto": "tcp"}
    script = {"@proc": "zeek", "@stream": "loaded_scripts", "name": "test"}
    other = {"@proc": "zeek", "@stream": "ssl", "ts": 101, "uid": "A"}
    def files(rows):
        return {"file": ("combined_zeek.log", "\n".join(map(json.dumps, rows)))}
    batch = files([script, connection, other])
    preview = client.post("/api/v1/logs/preview", files=batch).json()
    assert preview["untimed_zeek"] == 1 and preview["source"] == "zeek_combined"
    assert preview["source_counts"] == {"zeek_conn": 1, "zeek_other": 1}
    assert client.post("/api/v1/logs/upload", files=batch, data={"source_type": preview["source"]}).status_code == 201
    event = client.get("/api/v1/overview", params={"source": "zeek_conn"}).json()["recent"][0]
    detail = client.get("/api/v1/evidence/" + event["evidence_id"]).json()
    assert detail["record_index"] == 2 and detail["normalized"]["dest_port"] == 443
    assert detail["raw"]["id_orig_h"] == connection["id_orig_h"]
    assert client.post("/api/v1/logs/upload", files=files([script])).status_code == 422
    assert client.post("/api/v1/logs/upload", files=files([other, {**connection, "id_orig_p": -1}])).status_code == 422
    assert len(client.get("/api/v1/datasets").json()) == 1


def test_flow_match_requires_full_directional_tuple_and_utc_tolerance():
    from app.tools.correlation import match_observations
    n = {"source_ip": "192.0.2.10", "source_port": 1234, "dest_ip": "192.0.2.20", "dest_port": 443, "protocol": "tcp"}
    endpoint = {"evidence_id": "E", "source": "sysmon", "event_id": 3, "timestamp": "2020-01-01T01:00:00+01:00", "normalized": n}
    flow = {**endpoint, "source": "zeek_conn", "evidence_id": "Z", "timestamp": "2020-01-01T00:00:02+00:00"}
    assert match_observations([endpoint, flow]) == [{"endpoint_id": "E", "flow_id": "Z", "skew_ms": 2000, "candidates": 1}]
    assert not match_observations([endpoint, {**flow, "timestamp": "2020-01-01T00:00:02.001+00:00"}])
    assert not match_observations([endpoint, {**flow, "normalized": {**n, "source_port": 1235}}])


def test_flat_sysmon_json_array_upload_and_invalid_element(client):
    row = {"Computer": "LAB", "EventID": 11, "UtcTime": "2026-11-28 10:00:02.110",
           "ProcessGuid": "{test}", "TargetFilename": "example.txt"}
    files = {"file": ("export.json", json.dumps([row], indent=2))}
    preview = client.post("/api/v1/logs/preview", files=files).json()
    assert preview["source"] == "sysmon" and preview["records"] == 1
    assert preview["start_time"].startswith("2026-11-28T10:00:02.110")
    assert client.post("/api/v1/logs/upload", files=files, data={"source_type": "sysmon"}).status_code == 201
    invalid = {"file": ("other.json", json.dumps([row, {"x": 1}]))}
    response = client.post("/api/v1/logs/upload", files=invalid)
    assert response.status_code == 422 and "số 2" in response.json()["detail"]
    assert len(client.get("/api/v1/datasets").json()) == 1


def test_supplemental_zeek_formats(client):
    tls = {"ts": 100, "uid": "C1", "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2",
           "server_name": "lab.example", "version": "TLSv13"}
    for ext, body in [("ndjson", json.dumps(tls)), ("json", json.dumps([tls], indent=2)),
                      ("log", "#path\tcustom\n#fields\tts\tvalue\n#types\ttime\tstring\n100\tsample")]:
        files = {"file": (f"capture.{ext}", body)}
        preview = client.post("/api/v1/logs/preview", files=files).json()
        assert preview["source"] == "zeek_other" and preview["records"] == 1
        assert client.post("/api/v1/logs/upload", files=files).status_code == 201
    bad = {"file": ("invalid.json", json.dumps({**tls, "id.orig_p": -1}))}
    assert client.post("/api/v1/logs/upload", files=bad).status_code == 422


def test_mapped_import_preserves_source_and_mapping_identity(client):
    row = {"device": {"name": "A", "alias": "B"}, "time": "2026-01-01 00:00:00", "code": 3}
    files = {"file": ("custom.json", json.dumps([row]))}
    def save(path):
        mapping = {"Computer": path, "UtcTime": "time", "EventID": "code"}
        return client.post("/api/v1/logs/upload", files=files, data={
            "field_map": json.dumps(mapping), "source_type": "sysmon", "reuse_existing": "true"})
    first = save("device.name").json()
    assert first["metadata"]["hosts"] == ["A"]
    assert save("device.name").json()["status"] == "reused"
    second = save("device.alias").json()
    assert second["dataset_id"] != first["dataset_id"] and second["metadata"]["hosts"] == ["B"]
    assert save("unknown").status_code == 422


def test_windows_jsonl_with_eventdata_and_explicit_provider(client):
    row = {"Provider": "Microsoft-Windows-Sysmon", "EventID": 3, "Computer": "LAB",
           "TimeCreated": "2026-11-20T00:00:13Z", "EventData": {"DestinationIp": "192.0.2.1"}}
    files = {"file": ("events.jsonl", json.dumps(row))}
    saved = client.post("/api/v1/logs/upload", files=files).json()
    assert saved["source"] == "sysmon" and saved["metadata"]["ips"] == ["192.0.2.1"]
    event = client.get("/api/v1/events", params={"dataset_id": saved["dataset_id"],
                       "start_time": row["TimeCreated"], "end_time": row["TimeCreated"]}).json()[0]
    assert event["raw"] == row and event["normalized"]["dest_ip"] == "192.0.2.1"
