"""Compare deterministic job outputs using original record locations instead of run-specific UUIDs."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sqlite3


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def project(job, db):
    by_id = {r["evidence_id"]: (r["source"], r["record_index"]) for r in job["evidence"]}

    def references(ids):
        return sorted(by_id[ref] for ref in ids)

    findings, finding_ids = [], {}
    for f in job["findings"]:
        item = {
            k: f[k]
            for k in (
                "rule_id",
                "classification",
                "severity",
                "confidence",
                "technique_ids",
                "severity_reason",
                "limitations",
                "attack",
            )
        }
        item["refs"] = references(f["evidence_ids"])
        finding_ids[f["id"]] = (f["rule_id"], item["refs"])
        item["recommendations"] = [
            {
                **{k: v for k, v in step.items() if k not in {"id", "evidence_ids"}},
                "refs": references(step["evidence_ids"]),
            }
            for step in f["recommendations"]
        ]
        findings.append(encoded(item))
    rels = [
        {
            **{k: v for k, v in r.items() if k not in {"finding_id", "evidence_ids"}},
            "finding": finding_ids[r["finding_id"]],
            "refs": references(r["evidence_ids"]),
        }
        for r in job["relationships"]
    ]
    alerts = db.execute(
        "SELECT severity, confidence, status FROM alerts WHERE investigation_id=?", (job["investigation_id"],)
    ).fetchall()
    return {
        "findings": sorted(findings),
        "relationships": sorted(map(encoded, rels)),
        "risk": job["risk"],
        "coverage": job["coverage"],
        "evidence": sorted(
            encoded((r["source"], r["record_index"], r["timestamp"], r["raw"], r["normalized"]))
            for r in job["evidence"]
        ),
        "flow_matches": sorted(
            encoded((by_id[r["endpoint_id"]], by_id[r["flow_id"]], r["skew_ms"], r["candidates"]))
            for r in job["flow_matches"]
        ),
        "route": job["route"],
        "plan": job["plan"],
        "response_plan": {**job["response_plan"], "steps": [
            {**step, "evidence_ids": references(step["evidence_ids"])} for step in job["response_plan"]["steps"]
        ]},
        "alerts": sorted(alerts),
        "llm_calls": job["timings"]["llm_calls"],
    }


def projections(path):
    report = json.loads(path.read_bytes())
    db = sqlite3.connect(Path(report["database"]).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return {
            (row["case"], row["strategy"]): project(
                json.loads(
                    db.execute(
                        "SELECT result FROM investigations WHERE id=?", (row["investigation_id"],)
                    ).fetchone()[0]
                ),
                db,
            )
            for row in report["results"]
        }
    finally:
        db.close()


def main():
    p = argparse.ArgumentParser()
    for field in ("baseline", "after", "output"):
        p.add_argument("--" + field, type=Path, required=True)
    args = p.parse_args()
    a, b = projections(args.baseline), projections(args.after)
    assert set(a) == set(b)
    differences, matched = [], Counter()
    for key, record in a.items():
        for field in record:
            if record[field] != b[key][field]:
                differences.append({"case": key, "field": field})
            else:
                matched[field] += 1
    result = {"jobs": len(a), "matching_jobs_by_field": dict(matched), "differences": differences}
    args.output.write_text(json.dumps(result, indent=2), encoding="utf8")
    print(json.dumps(result))
    return bool(differences)


if __name__ == "__main__":
    raise SystemExit(main())
