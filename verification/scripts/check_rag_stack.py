"""Exercise persisted knowledge and a real log upload only on the verification HTTP stack."""

import argparse
import json
import time
from pathlib import Path

import httpx
from scripts.target import VERIFICATION_API, require_verification_api


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api-url", default=VERIFICATION_API)
    p.add_argument("--stage", choices=["ready", "outage", "restart"], default="ready")
    p.add_argument("--baseline", type=Path)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    require_verification_api(args.api_url)
    with httpx.Client(base_url=args.api_url, timeout=30) as c:

        def get(route, **kw):
            r = c.get(route, **kw)
            r.raise_for_status()
            return r.json()

        def post(route, **kw):
            r = c.post(route, **kw)
            r.raise_for_status()
            return r.json()

        status = get("/api/v1/knowledge/status")
        result = {
            "stage": args.stage,
            "snapshot": status["active_snapshot"],
            "status": status,
            "searches": [],
        }
        for term in ["T1547.001", "Sysmon Event ID 13", "Zeek conn.log", "khóa tự chạy Windows", "WMI"]:
            hit = post("/api/v1/knowledge/search", json={"query": term, "mode": "hybrid"})
            if hit["fallback_reason"] == "retrieval_timeout" and args.stage != "outage":
                # The first CPU model load may finish after the request budget.
                for _ in range(4):
                    time.sleep(1)
                    hit = post("/api/v1/knowledge/search", json={"query": term, "mode": "hybrid"})
                    if not hit["fallback_reason"]:
                        break
            assert hit["effective_mode"] == ("bm25" if args.stage == "outage" else "hybrid"), hit[
                "fallback_reason"
            ]
            result["searches"].append(
                {
                    "query": term,
                    "mode": hit["effective_mode"],
                    "reason": hit["fallback_reason"],
                    "hit": hit["hits"][0],
                }
            )
        assert result["searches"][0]["hit"]["native_id"] == "T1547.001"
        data = (
            Path(__file__).resolve().parents[1].joinpath("logs/samples/synthetic-sysmon.jsonl").read_bytes()
        )
        upload = {
            "files": {"file": ("synthetic-sysmon.jsonl", data)},
            "data": {"source_type": "sysmon", "reuse_existing": "true"},
        }
        preview = post("/api/v1/logs/preview", files=upload["files"], data={"source_type": "sysmon"})
        first = post("/api/v1/logs/upload", **upload)
        again = post("/api/v1/logs/upload", **upload)
        assert again["dataset_id"] == first["dataset_id"]
        rows = [json.loads(line) for line in data.splitlines() if line]
        times = sorted(r["timestamp"] for r in rows)
        job = post(
            "/api/v1/investigate",
            json={
                "dataset_ids": [first["dataset_id"]],
                "mode": "offline",
                "start_time": times[0],
                "end_time": times[-1],
            },
        )
        assert [f["rule_id"] for f in job["findings"]] == ["run_key"] and job["risk"]["severity"] == "medium"
        assert job["timings"]["llm_calls"] == 0 and job["knowledge"]["snapshot_id"] == result["snapshot"]
        old = get("/api/v1/knowledge", params={"query": "registry autorun"})
        result.update(
            legacy=old,
            preview=preview,
            dataset_id=first["dataset_id"],
            job_id=job["investigation_id"],
            coverage=job["coverage"],
            risk=job["risk"],
            rules=[f["rule_id"] for f in job["findings"]],
            mapping=job["findings"][0].get("knowledge_mapping"),
        )
        if args.baseline:
            before = json.loads(args.baseline.read_text(encoding="utf8"))
            assert result["snapshot"] == before["snapshot"]
            history = get(f"/api/v1/investigations/{before['job_id']}/report")
            assert history["knowledge"]["snapshot_id"] == before["snapshot"]
            result["history_verified"] = before["job_id"]
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf8")
        print(
            json.dumps(
                {
                    "stage": args.stage,
                    "snapshot": result["snapshot"],
                    "job": job["investigation_id"],
                    "risk": job["risk"]["severity"],
                    "effective": result["searches"][0]["mode"],
                }
            )
        )


if __name__ == "__main__":
    main()
