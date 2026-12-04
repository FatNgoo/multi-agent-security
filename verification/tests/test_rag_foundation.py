import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.db.database import Base, SessionLocal
from app.main import app
from app.rag.ingestion import parsers, publish, sources
from app.rag.repository import active_snapshot, document, pin
from app.rag.retrieval.dense import DenseIndex
from app.rag.retrieval.lexical import fusion, tokens
from app.rag.schemas import Filters, Link, Provenance, Search, digest
from app.rag.service import KnowledgeService
from app.rag import tables


def test_shipped_starter_seeds_once_without_raw_sources(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + (tmp_path / "starter.db").as_posix())
    sessions = sessionmaker(bind=engine)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(publish, "engine", engine)
    monkeypatch.setattr(publish, "SessionLocal", sessions)
    monkeypatch.setattr(settings, "rag_knowledge_dir", tmp_path / "empty-volume")
    try:
        first = publish.build(seed_if_empty=True)
        assert first["counts"]["sources"].keys() == {
            name for name, src in sources.registry().items() if src["enabled"]
        }
        assert first["counts"]["chunks"] >= first["counts"]["documents"] > 0
        assert publish.build(seed_if_empty=True) == {"snapshot_id": first["snapshot_id"], "reused": True}
        with sessions() as db:
            assert active_snapshot(db) == first["snapshot_id"]
            assert db.scalar(select(func.count()).select_from(tables.builds)) == 1
    finally:
        engine.dispose()


def with_meta(native, kind, title, body, **kw):
    return {"native": native, "kind": kind, "title": title, "body": body, **kw}


def test_stix_direction_selection_and_inactive():
    def obj(s, native, typ="attack-pattern", **kw):
        return {
            "id": s,
            "type": typ,
            "name": native,
            "description": "Synthetic verification record",
            "modified": "2026-12-01",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": native, "url": "https://attack.mitre.org/"}
            ],
            "x_mitre_platforms": ["Windows"],
            **kw,
        }

    child = obj(
        "child",
        "T1547.001",
        kill_chain_phases=[{"phase_name": "persistence"}, {"phase_name": "privilege-escalation"}],
    )

    def rel(key, source, target, typ):
        return {
            "id": key,
            "type": "relationship",
            "source_ref": source,
            "target_ref": target,
            "relationship_type": typ,
        }

    objects = [
        child,
        obj("parent", "T1547"),
        obj("mit", "M1018", "course-of-action"),
        obj("rev", "T1053.005", revoked=True),
        obj("deprecated", "T1071.004", x_mitre_deprecated=True),
        rel("r1", "child", "parent", "subtechnique-of"),
        rel("r2", "mit", "child", "mitigates"),
    ]
    output = list(parsers.stix(json.dumps({"objects": objects}).encode(), with_meta))
    assert {r["native"] for r in output if isinstance(r, dict)} == {"T1547", "T1547.001", "M1018"}
    assert {(r.from_id, r.to_id) for r in output if isinstance(r, Link)} == {
        ("mitre_enterprise:M1018", "mitre_enterprise:T1547.001"),
        ("mitre_enterprise:T1547.001", "mitre_enterprise:T1547"),
    }


def test_safe_multidoc_artifacts_and_sigmas():
    raw = b"name: WindowsRunKeys\ndoc: Location\nsources: [{type: FILE, attributes: {paths: ['C:\\Run']}}]\nsupported_os: [Windows]\n"
    rows = list(
        parsers.artifacts(raw + b"---\n" + raw.replace(b"WindowsRunKeys", b"WindowsServices"), with_meta)
    )
    assert len(rows) == 2 and "C:\\Run" in rows[0]["body"] and "event_ids" not in rows[0]
    raw = b"title: Local test\nid: sigma-test\ndescription: Example reference\ntags: [attack.t1547.001]\nfalsepositives: [Approved changes]\n"
    src = {"id": "sigma", "parser": "sigma_yaml", "url": "https://github.com/SigmaHQ/sigma"}
    lock = {
        "revision": digest(raw),
        "files": {"test.yml": {"sha256": digest(raw), "bytes": len(raw)}},
        "license": "Project-local test fixture",
        "fetched_at": "2026-12-01T00:00:00Z",
    }
    (row,) = parsers.parse(src, lock, "test.yml", raw)
    assert row.technique_ids == ["T1547.001"] and row.structured["falsepositives"] == ["Approved changes"]
    with pytest.raises(ValueError):
        list(parsers.safe_yaml(b"a: &a [a]\nb: *a"))
    with pytest.raises(ValueError):
        list(parsers.safe_yaml(b"[" * 30 + b"0" + b"]" * 30))


@pytest.mark.parametrize("value", ["../outside", "../curated/../outside"])
def test_local_path_escape(tmp_path, value):
    with pytest.raises(ValueError):
        sources.inside(tmp_path, value)


def test_fetch_allowlist_redirect_size_and_https(monkeypatch):
    for url in (
        "http://learn.microsoft.com/a",
        "https://127.0.0.1/private",
        "https://docs.zeek.org@localhost/a",
    ):
        with pytest.raises(ValueError, match="unapproved_source_url"):
            sources.fetch(url)
    client_type = httpx.Client
    for response, code in (
        (httpx.Response(302, headers={"location": "https://localhost/private"}), "unapproved_redirect"),
        (httpx.Response(200, content=b"123456"), "source_too_large"),
    ):
        transport = httpx.MockTransport(lambda req: response)
        monkeypatch.setattr(sources.httpx, "Client", lambda **kw: client_type(transport=transport))
        with pytest.raises(ValueError, match=code):
            sources.fetch("https://docs.zeek.org/test", limit=5)


def test_provenance_requires_timezone_url_hash_license():
    fields = dict(
        source_id="test",
        source_url="https://example.org/test",
        source_revision="c" * 40,
        source_path="x",
        locator="s",
        raw_sha256="a" * 64,
        retrieved_at="2026-12-01T00:00:00Z",
        license="test",
    )
    for k, v in (
        ("source_url", "file:///foo"),
        ("source_revision", "resolved-at-ingestion"),
        ("raw_sha256", "no"),
        ("license", ""),
        ("retrieved_at", "2026-12-01T12:00:00"),
    ):
        with pytest.raises(ValidationError):
            Provenance(**{**fields, k: v})


def test_html_parser_boundaries_preserve_fields():
    html = b'<main><h1>Sysmon test</h1><h3 id="ev13">Event ID 13: Value Set</h3><p>Observed value</p><script>ignore this</script><h3 id="other">Event ID 22: DNS</h3><p>Other text</p></main>'
    (row,) = parsers.documentation(html, with_meta, "sysmon_html", "sysmon.html")
    assert row["event_ids"] == [13] and row["body"] == "Observed value" and row["locator"] == "ev13"
    html = b'<title>Zeek edition</title><dl><dt id="type-Conn::Info"></dt><dd><dl class="zeek field"><dt><span class="sig-name">uid</span><code class="zeek-type">string</code></dt><dd>Connection identifier.</dd></dl></dd></dl>'
    (row,) = parsers.documentation(html, with_meta, "zeek_html", "conn-fields.html")
    assert row["structured"]["fields"]["uid"]["type"] == "string" and row["log_sources"] == ["zeek_conn"]


def test_chunk_id_overlap_technical_path_and_provenance(fixture_snapshot):
    _, docs = fixture_snapshot
    rec = next(iter(docs.values())).model_copy(
        update={"body": ("ProcessGuid CurrentVersion\\Run T1547.001 ") * 600}
    )
    chunks = list(publish.chunk_record(rec))
    assert (
        len(chunks) > 1
        and chunks == list(publish.chunk_record(rec))
        and len({c["id"] for c in chunks}) == len(chunks)
    )
    assert all(r"CurrentVersion\Run" in row["text"] for row in chunks)
    other = rec.model_copy(update={"provenance": rec.provenance.model_copy(update={"source_id": "second"})})
    assert next(publish.chunk_record(other))["id"] != chunks[0]["id"]
    assert next(publish.chunk_record(other))["text_sha256"] == chunks[0]["text_sha256"]
    assert {"processguid", "currentversion\\run", "run", "t1547.001", "conn.log"} <= set(
        tokens("ProcessGuid CurrentVersion\\Run T1547.001 conn.log")
    )


def test_verified_incremental_publish_deletion_rollback_and_job_pin(fixture_snapshot, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from qdrant_client import models
    old, catalog = fixture_snapshot
    with SessionLocal() as db:
        frozen = pin(db)
    fake = object.__new__(DenseIndex)
    fake.name, fake.dim, fake.tokenizer = "unit-test", 3, None
    fake.signature = {"model": "unit-test", "dimension": 3, "revision": "unit-only"}
    monkeypatch.setattr(settings, "rag_qdrant_url", "local")
    monkeypatch.setattr(fake, "encode", lambda texts: [[1.0, 0.0, 0.0] for _ in texts])
    with ThreadPoolExecutor(max_workers=3) as readers:
        assert len(set(readers.map(lambda _: fake.client, range(3)))) == 1
    first = publish.build("hybrid", dense=fake)
    assert first["embedded"] == 3
    same = publish.build("hybrid", dense=fake)
    assert (
        same["embedded"] == 0
        and same["documents_chunked"] == 0
        and same["snapshot_id"] == first["snapshot_id"]
    )
    removed = catalog.pop("fixture:event-13")
    original = catalog["fixture:run_key"]
    catalog["fixture:run_key"] = original.model_copy(update={"body": "Changed approved reference"})
    new_record = original.model_copy(update={"native_id": "new-record", "body": "Additional reference"})
    catalog[new_record.document_id] = new_record
    second = publish.build("hybrid", dense=fake)
    assert second["embedded"] == 2 and second["documents_chunked"] == 2
    assert not document(second["snapshot_id"], removed.document_id)
    assert document(frozen["snapshot_id"], removed.document_id)
    catalog.pop(new_record.document_id)
    failed_collections = []
    def incompatible_index(name, rows):
        failed_collections.append(name)
        fake.client.create_collection(name, vectors_config={"dense": models.VectorParams(size=4, distance=models.Distance.COSINE)})
        fake.verify(name, [])
    monkeypatch.setattr(fake, "build", incompatible_index)
    with pytest.raises(ValueError, match="incomplete_vector_collection"):
        publish.build("hybrid", dense=fake)
    assert not fake.client.collection_exists(failed_collections[0])
    with SessionLocal() as db:
        assert active_snapshot(db) == second["snapshot_id"]
    assert publish.rollback(old["snapshot_id"])["active_snapshot"] == frozen["snapshot_id"]


def test_exact_filters_noanswer_fallback_and_metrics(fixture_snapshot, monkeypatch):
    snap, _ = fixture_snapshot
    svc = KnowledgeService()

    def search(q, **args):
        return svc.search(Search(query=q, **args), snap["snapshot_id"])

    assert search("Sysmon Event ID 13", mode="bm25")["hits"][0]["native_id"] == "event-13"
    assert search("conn.log", mode="hybrid")["effective_mode"] == "bm25"
    assert not search("conn.log", mode="dense", filters={"source_ids": ["absent"]})["hits"]
    assert search("zzzzquux", mode="bm25")["status"] == "no_relevant_knowledge"
    assert svc.search(Search(query="dns", mode="hybrid"), None)["effective_mode"] == "legacy"
    assert fusion([["a", "b"], ["b"]], 60)["b"] == pytest.approx(1 / 62 + 1 / 61)
    from scripts.evaluate_rag import metrics

    result = metrics(["a", "a", "c"], {"a": 3, "b": 1}, 3)
    assert result["precision"] == 1 / 3 and result["recall"] == 0.5 and result["mrr"] == 1
    assert 0 < result["ndcg"] < 1
    with pytest.raises(ValidationError):
        Filters(event_ids=[13])
    with pytest.raises(ValidationError):
        Search(query="a", top_k=21)


def test_readonly_api_pagination_and_history(fixture_snapshot):
    snap, _ = fixture_snapshot
    with TestClient(app) as c:
        base = "/api/v1/knowledge"
        assert c.get(base, params={"query": "registry autorun"}).json()["version"].startswith("curated")
        assert c.get(base + "/status").json()["active_snapshot"] == snap["snapshot_id"]
        assert c.get(base + "/sources", params={"offset": 1}).json()["items"] == []
        response = c.post(
            base + "/search", json={"query": "registry", "filters": {"source_ids": ["fixture"]}}
        )
        hit = response.json()["hits"][0]
        doc = c.get(
            base + "/documents/" + hit["document_id"], params={"snapshot_id": snap["snapshot_id"]}
        ).json()
        assert doc["document_version_id"] == hit["document_version_id"]
        assert c.post(base + "/search", json={"query": "any", "collection": "invalid"}).status_code == 422
        assert c.post(base + "/sync").status_code == 404
        assert c.get(base + "/documents/missing").status_code == 404


@pytest.mark.integration
def test_real_cpu_embedding_with_qdrant(fixture_snapshot):
    import os

    if not os.environ.get("RAG_VERIFY_REAL"):
        pytest.skip("Set RAG_VERIFY_REAL=1 with prepared pinned CPU weights for real embedding smoke")
    dense = DenseIndex.configured()
    snap = publish.build("hybrid", dense=dense)
    assert snap["embedded"] == 3
    query = Search(
        query="Sysmon Event ID 13", mode="hybrid", filters={"log_sources": ["sysmon"], "event_ids": [13]}
    )
    hit = KnowledgeService().search(query, snap["snapshot_id"])
    assert hit["effective_mode"] == "hybrid" and hit["counts"]["dense"] == 1
    assert hit["hits"][0]["scores"]["dense"] is not None
