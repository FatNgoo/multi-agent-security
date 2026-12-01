"""One synthetic multi-agent HTTP investigation on the loopback verification service."""

import argparse
import json
import time
from pathlib import Path

import httpx

from scripts.rag_generation import scope_for
from scripts.target import VERIFICATION_API, require_verification_api


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--provider", choices=["deepseek", "gemini"], required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    require_verification_api(VERIFICATION_API)
    with httpx.Client(base_url=VERIFICATION_API, timeout=610) as client:
        status = client.get("/api/v1/knowledge/status").json()
        if not status["enabled"] or status["mode"] != "hybrid":
            raise RuntimeError("Set VERIFICATION_RAG_MODE=hybrid for the online hybrid smoke")
        for _ in range(4):
            res = client.post(
                "/api/v1/knowledge/search", json={"query": "Sysmon Event ID 13", "mode": "hybrid"}
            )
            res.raise_for_status()
            if res.json()["effective_mode"] == "hybrid":
                break
            time.sleep(1)
        scope = scope_for(client, "combined", args.provider)
        scope["strategy"] = "multi_agent"
        r = client.post("/api/v1/investigate", json=scope)
        r.raise_for_status()
        job = r.json()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(job, ensure_ascii=False, indent=2), encoding="utf8")
        traces = job["knowledge"]["retrieval_trace"]
        print(
            json.dumps(
                {
                    "job": job["investigation_id"],
                    "plan_source": job["response_plan"]["source"],
                    "roles": [(t["agent"], t["effective_mode"], len(t["injected_refs"])) for t in traces],
                    "assessments": [(a["agent"], a["status"]) for a in job["assessments"]],
                }
            )
        )
        assert {"persistence", "c2", "correlation", "response"} <= {
            t["agent"]
            for t in traces
            if t["trigger"] == "prefetch" and t["injected_refs"] and t["effective_mode"] == "hybrid"
        }
        assert all(a["status"] == "completed" for a in job["assessments"])


if __name__ == "__main__":
    main()
