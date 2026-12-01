"""Paired provider runs on project-authored synthetic cases only."""

import json
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from scripts.scenarios import BASE_CASES, LAB_CASES, jsonl, scenario

CASES = (*BASE_CASES, *list(LAB_CASES)[:10], "empty_scope")
VARIANTS = ("G0", "G1", "G2", "G3")
REVIEW = [
    "knowledge_entailment",
    "evidence_support",
    "grounded_claims",
    "unsupported_claims",
    "benign_alternatives",
    "uncertainty",
    "conditional_actions",
]
BARRIERS = {"missing_key", "authentication", "model_not_found", "rate_limit", "invalid_request"}


def scope_for(client, case, provider):
    ids = []
    for source, records in scenario("negative" if case == "empty_scope" else case).items():
        res = client.post(
            "/api/v1/logs/upload",
            data={"source_type": source, "reuse_existing": "true"},
            files={"file": (f"synthetic-{case}-{source}.jsonl", jsonl(records))},
        )
        res.raise_for_status()
        ids.append(res.json()["dataset_id"])
    start = "2026-10-14T08:00:00Z" if case != "empty_scope" else "2026-10-15T08:00:00Z"
    end = start.replace("08:00", "09:00")
    return {
        "dataset_ids": ids,
        "mode": provider,
        "strategy": "single_agent",
        "host": "WIN-LAB-01",
        "start_time": start,
        "end_time": end,
        "host_mappings": [{"host": "WIN-LAB-01", "ip": "192.0.2.10", "start_time": start, "end_time": end}],
        "benign_destinations": ["198.51.100.20"] if case == "benign" else [],
    }


def generate(client, case, scope, variant, out):
    start = time.monotonic()
    res = client.post("/api/v1/investigate", json=scope)
    res.raise_for_status()
    job = res.json()
    kb, plan, assessments = job["knowledge"], job["response_plan"], job["assessments"]
    evidence = {r["evidence_id"] for r in job["evidence"]}
    roles = {}
    for trace in kb["retrieval_trace"]:
        roles.setdefault(trace["agent"], set()).update(trace["injected_refs"])
    cited = [
        (a["agent"], a["assessment"]) for a in assessments if a["agent"] != "response" and a.get("assessment")
    ]
    if plan["source"] == "ai":
        cited.extend(("response", step) for step in plan["steps"])
    ev = [ref in evidence for _, item in cited for ref in item["evidence_ids"]]
    refs = [
        ref in roles.get(role, set()) for role, item in cited for ref in item.get("knowledge_ref_ids", [])
    ]
    # Save exactly the material needed for a blinded analyst rubric, without API keys or SDK messages.
    sample = {
        "case": case,
        "job_id": job["investigation_id"],
        "evidence": job["evidence"],
        "assessments": assessments,
        "response_plan": plan,
        "findings": job["findings"],
        "knowledge": kb,
    }
    path = out / f"{case}-{variant}.json"
    path.write_text(json.dumps(sample, ensure_ascii=False, indent=2), encoding="utf8")
    return {
        "case": case,
        "variant": variant,
        "job_id": job["investigation_id"],
        "response_source": plan["source"],
        "completed": plan["source"] == "ai" and all(a["status"] == "completed" for a in assessments),
        "statuses": [a["status"] for a in assessments],
        "errors": [a["error_code"] for a in assessments if a.get("error_code")],
        "valid_evidence": sum(ev),
        "evidence_cited": len(ev),
        "valid_knowledge": sum(refs),
        "knowledge_cited": len(refs),
        "actual_sources": sorted({r["source_id"] for r in kb["references"] if r["cited"]}),
        "rag_fallbacks": [t["fallback_reason"] for t in kb["retrieval_trace"] if t["status"] == "degraded"],
        "tokens": job["timings"]["tokens"],
        "calls": job["timings"]["llm_calls"],
        "duration_ms": round((time.monotonic() - start) * 1000),
        "review": {k: None for k in REVIEW},
        "review_file": path.name,
    }


def run(args, out, config, write):
    from app.config import settings
    from app.main import app
    from app.rag.service import status

    if settings.deployment_environment != "verification" or not settings.database_url.startswith(
        "sqlite:///"
    ):
        raise ValueError("Generation requires the dedicated verification SQLite database")
    provider = args.provider
    config.update(
        provider=provider,
        model=getattr(settings, provider + "_model"),
        strategy="single_agent",
        temperature="provider default",
        cases=list(CASES),
        variants=list(VARIANTS),
        repetitions=1,
        max_records=settings.max_records,
        max_calls=settings.max_llm_calls,
        max_tokens=settings.max_llm_tokens,
        max_output_tokens=settings.max_output_tokens,
    )
    rows, errors, blocker = [], [], None
    if not getattr(settings, provider + "_api_key"):
        blocker = "missing_key"
    with TestClient(app) as client:
        snapshot = status(probe=False)
        config["snapshot"] = snapshot
        if args.resume and (out / "per_query.jsonl").exists():
            previous = json.loads((out / "config.json").read_bytes())
            keys = (
                "provider",
                "model",
                "strategy",
                "cases",
                "variants",
                "implementation_sha256",
                "max_records",
                "max_calls",
                "max_tokens",
                "max_output_tokens",
            )
            if (
                any(previous[k] != config[k] for k in keys)
                or previous["snapshot"]["active_snapshot"] != snapshot["active_snapshot"]
            ):
                raise ValueError("resume_configuration_mismatch")
            rows = [
                json.loads(line)
                for line in (out / "per_query.jsonl").read_text(encoding="utf8").splitlines()
                if line
            ]
            errors = [
                {"case": r["case"], "variant": r["variant"], "code": e} for r in rows for e in r["errors"]
            ]
        write("config.json", config)
        finished = {(r["variant"], r["case"]) for r in rows}
        scopes = {case: scope_for(client, case, provider) for case in CASES} if not blocker else {}
        for variant in VARIANTS:
            if blocker:
                break
            settings.rag_enabled = variant in {"G2", "G3"}
            settings.rag_mode = "hybrid" if variant == "G3" else "bm25"
            settings.rag_legacy_tool_enabled = variant != "G0"
            if variant == "G3" and not snapshot["embedding_signature"]:
                blocker = "hybrid_snapshot_not_ready"
                break
            if variant == "G3":
                from app.rag.retrieval.dense import DenseIndex

                DenseIndex.configured()

            def run_case(case):
                return generate(client, case, scopes[case], variant, out)

            # Stop at the first systematic credential/quota failure; no repeated paid calls to a failing provider.
            todo = [case for case in CASES if (variant, case) not in finished]
            batches = ([todo[:1]] if todo else []) + [todo[i : i + 2] for i in range(1, len(todo), 2)]
            connection_failures = 0
            for batch in batches:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    for row in pool.map(run_case, batch):
                        rows.append(row)
                        errors.extend(
                            {"case": row["case"], "variant": variant, "code": code} for code in row["errors"]
                        )
                write("per_query.jsonl", rows)
                recent = rows[-len(batch) :]
                barrier = next((e for row in recent for e in row["errors"] if e in BARRIERS), None)
                connection_failures = (
                    connection_failures + len(recent)
                    if all("connection" in r["errors"] for r in recent)
                    else 0
                )
                if connection_failures >= 3:
                    barrier = "connection"
                if barrier:
                    blocker = barrier
                    break
    write("config.json", config)
    write("per_query.jsonl", rows)
    write("errors.jsonl", errors)
    summary = {
        "status": "BLOCKED" if blocker else "RUN",
        "blocker": blocker,
        "planned": len(CASES) * len(VARIANTS),
        "executed": len(rows),
        "completed": sum(r["completed"] for r in rows),
        "degraded": sum(not r["completed"] for r in rows),
        "review_status": "pending independent human review",
        "by_variant": {},
    }
    for variant in VARIANTS:
        part = [r for r in rows if r["variant"] == variant]
        summary["by_variant"][variant] = {
            k: sum(r[k] for r in part)
            for k in (
                "completed",
                "calls",
                "evidence_cited",
                "valid_evidence",
                "knowledge_cited",
                "valid_knowledge",
            )
        }
        summary["by_variant"][variant].update(
            executed=len(part), tokens=sum(sum(r["tokens"].values()) for r in part)
        )
    write("summary.json", summary)
    (out / "report.md").write_text(
        "# Generation ablation\n\n"
        + json.dumps(summary, ensure_ascii=False, indent=2)
        + "\n\nInspect the saved synthetic cases and rate each claim using the rubric in RAG_EVALUATION.md.\n",
        encoding="utf8",
    )
    return summary
