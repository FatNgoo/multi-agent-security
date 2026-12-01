"""Prepare source-backed review packets and score explicitly submitted human annotations."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf8").splitlines() if line]


def write_lines(path, rows):
    path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf8")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--reviews", type=Path)
    args = p.parse_args()
    lookup, packets = [], []
    for row in lines(args.run / "per_query.jsonl"):
        sample = json.loads((args.run / row["review_file"]).read_bytes())
        items = [
            (a["agent"], a["assessment"])
            for a in sample["assessments"]
            if a["agent"] != "response" and a.get("assessment")
        ]
        if sample["response_plan"]["source"] == "ai":
            items.extend(("response", s) for s in sample["response_plan"]["steps"])
        knowledge = {r["knowledge_ref_id"]: r for r in sample["knowledge"]["references"]}
        for i, (role, item) in enumerate(items):
            key = hashlib.sha256(f"{row['job_id']}/{role}/{i}".encode()).hexdigest()[:18]
            lookup.append({"id": key, "variant": row["variant"], "case": row["case"]})
            excerpts = {}
            for trace in sample["knowledge"]["retrieval_trace"]:
                if trace["agent"] == role:
                    for ref in trace["injected_refs"]:
                        rec = knowledge[ref]
                        excerpts[ref] = {
                            "excerpt": rec["excerpt"][: trace.get("excerpt_chars", {}).get(ref)],
                            "source_url": rec["source_url"],
                            "locator": rec["locator"],
                        }
            packets.append(
                {
                    "id": key,
                    "role": role,
                    "output": item,
                    "cited_records": [
                        e for e in sample["evidence"] if e["evidence_id"] in item["evidence_ids"]
                    ],
                    "supplied_sources": excerpts,
                }
            )
    keymap = {r["id"]: r for r in lookup}
    if not args.reviews:
        write_lines(args.run / "review_packets.jsonl", sorted(packets, key=lambda r: r["id"]))
        write_lines(args.run / "review_key.jsonl", lookup)
        form = args.run / "review_blank.jsonl"
        write_lines(
            form,
            [
                {
                    "id": r["id"],
                    "reviewer": None,
                    "claims": None,
                    "grounded_claims": None,
                    "unsupported_claims": None,
                    "source_claims": None,
                    "entailed_source_claims": None,
                    "benign_alternative": None,
                    "uncertainty": None,
                    "action_appropriate": None,
                    "conditionality": None,
                    "notes": None,
                }
                for r in sorted(lookup, key=lambda r: r["id"])
            ],
        )
        print(json.dumps({"items_to_review": len(packets), "human_ratings": None}))
        return
    groups = defaultdict(list)
    seen = set()
    counts = ("claims", "grounded_claims", "unsupported_claims", "source_claims", "entailed_source_claims")
    flags = ("benign_alternative", "uncertainty", "action_appropriate", "conditionality")
    for r in lines(args.reviews):
        if not r.get("reviewer"):
            continue
        if r["id"] not in keymap or (r["id"], r["reviewer"]) in seen:
            raise ValueError("Unknown item or duplicate reviewer vote")
        if any(type(r.get(k)) is not int or r[k] < 0 for k in counts):
            raise ValueError("All claim counts must be nonnegative integers")
        if (
            r["grounded_claims"] + r["unsupported_claims"] > r["claims"]
            or not r["entailed_source_claims"] <= r["source_claims"] <= r["claims"]
        ):
            raise ValueError("Inconsistent claim counts")
        if any(r.get(k) is not None and type(r[k]) is not bool for k in flags):
            raise ValueError("Use true, false or null for rubric flags")
        groups[keymap[r["id"]]["variant"]].append(r)
        seen.add((r["id"], r["reviewer"]))
    report = {}
    for v, rows in groups.items():
        totals = {k: sum(r[k] for r in rows) for k in counts}
        report[v] = {
            "reviewer_item_ratings": len(rows),
            "unique_items": len({r["id"] for r in rows}),
            "reviewers": sorted({r["reviewer"] for r in rows}),
            **totals,
            "grounded_claim_ratio": totals["grounded_claims"] / totals["claims"]
            if totals["claims"]
            else None,
            "entailment_ratio": totals["entailed_source_claims"] / totals["source_claims"]
            if totals["source_claims"]
            else None,
            "rubric": {
                k: {
                    "yes": sum(r.get(k) is True for r in rows),
                    "rated": sum(r.get(k) is not None for r in rows),
                }
                for k in flags
            },
        }
    (args.run / "human_summary.json").write_text(
        json.dumps(
            {"status": "reviewed" if groups else "pending", "variants": report}, ensure_ascii=False, indent=2
        ),
        encoding="utf8",
    )


if __name__ == "__main__":
    main()
