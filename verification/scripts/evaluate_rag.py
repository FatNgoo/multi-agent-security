"""Benchmark document retrieval independently of detection and evidence evaluation."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import time

from scripts.paths import ARTIFACTS

QUESTIONS = Path(__file__).resolve().parents[1] / "rag_fixtures/retrieval_questions.jsonl"
KS = (1, 3, 5, 10)


def metrics(ids, gold, k):
    ranking = list(dict.fromkeys(ids))[:k]
    relevant = [gold.get(doc, 0) for doc in ranking]
    found = sum(g > 0 for g in relevant)
    ideal = sorted(gold.values(), reverse=True)[:k]

    def dcg(grades):
        return sum((2**g - 1) / math.log2(i + 2) for i, g in enumerate(grades))

    return {
        "recall": found / len(gold),
        "precision": found / k,
        "mrr": next((1 / (i + 1) for i, score in enumerate(relevant) if score), 0),
        "ndcg": dcg(relevant) / dcg(ideal),
    }


def percentile(values, q):
    return sorted(values)[math.ceil(q * len(values)) - 1] if values else None


def aggregate(rows):
    scored = [r for r in rows if r["quality_eligible"] and r["metrics"]]
    eligible = [r for r in rows if r["quality_eligible"]]
    abstained = [r for r in eligible if not r["ids"]]
    negatives = [r for r in eligible if r["expected_abstain"]]
    tp = sum(r["expected_abstain"] for r in abstained)
    return {
        "count": len(rows),
        "scored_answerable": len(scored),
        "abstain_expected": len(negatives),
        "abstain_predicted": len(abstained),
        "abstain_correct": tp,
        "abstain_precision": tp / len(abstained) if abstained else None,
        "abstain_recall": tp / len(negatives) if negatives else None,
        "fallbacks": sum(bool(r["fallback_reason"]) for r in rows),
        "effective_modes": dict(Counter(r["effective_mode"] for r in rows)),
        "p50_ms": percentile([r["latency_ms"] for r in rows], 0.5),
        "p95_ms": percentile([r["latency_ms"] for r in rows], 0.95),
        "corpus_gold_present": sum(r["gold_present"] for r in rows),
        "corpus_gold_total": sum(len(r["gold"]) for r in rows),
        "at_k": {
            str(k): {
                m: statistics.mean(r["metrics"][str(k)][m] for r in scored) if scored else None
                for m in ("recall", "precision", "mrr", "ndcg")
            }
            for k in KS
        },
    }


def retrieve(args, out, cfg, write):
    from app.config import settings
    from app.rag.repository import content
    from app.rag.retrieval.lexical import tokens
    from app.rag.retrieval.lexical import metadata
    from app.rag.schemas import Search
    from app.rag.service import KnowledgeService, status
    from app.tools.attack import _RECORDS

    if settings.deployment_environment != "verification":
        raise ValueError("select verification environment")
    manifest = status(probe=False)
    identifier = manifest["active_snapshot"]
    if not identifier:
        raise ValueError("snapshot_not_ready")
    qs = [json.loads(line) for line in args.questions.read_text(encoding="utf8").splitlines() if line.strip()]
    families = defaultdict(set)
    for q in qs:
        families[q["family"]].add(q["split"])
        if bool(q["relevant"]) == q["expected_abstain"]:
            raise ValueError("inconsistent_gold")
    if any(len(s) != 1 for s in families.values()) or len({q["query_id"] for q in qs}) != len(qs):
        raise ValueError("invalid_split_or_duplicate")
    modes = args.modes.split(",")
    if not set(modes) <= {"overlap", "legacy", "bm25", "dense", "hybrid", "hybrid_rerank"}:
        raise ValueError("invalid_mode")
    cfg.update(
        snapshot=manifest,
        source_lock_sha256=hashlib.sha256(
            (settings.rag_knowledge_dir / "sources.lock.json").read_bytes()
        ).hexdigest(),
        question_sha256=hashlib.sha256(args.questions.read_bytes()).hexdigest(),
        modes=modes,
        label_status=dict(Counter(q["label_status"] for q in qs)),
        glossary="vi-en-1",
        rrf_k=settings.rag_rrf_k,
        limits={"dense": settings.rag_dense_top_k, "bm25": settings.rag_bm25_top_k},
        k=list(KS),
        cold_definition="First request in this process for each mode, shared process/OS caches. Warm timings are per query.",
        storage_bytes={
            name: sum(p.stat().st_size for p in (settings.rag_knowledge_dir / name).rglob("*") if p.is_file())
            for name in ("raw", "vectors", "qdrant")
        },
    )
    if args.build_report:
        first = json.loads(args.build_report.read_bytes())
        if first["snapshot_id"] != identifier:
            raise ValueError("build_report_snapshot_mismatch")
        cfg["measured_index_build"] = first
    index = content(identifier)
    docs = {row["document_id"] for row in index.values()}
    legacy_docs = {"mitre_enterprise:" + r[0] for r in _RECORDS}
    bag = {key: set(tokens(row["text"])) for key, row in index.items()}
    svc = KnowledgeService()

    def search(mode, q):
        if mode == "overlap":
            terms = set(tokens(q["query"]))
            ranked = sorted(
                (
                    (len(words & terms), k)
                    for k, words in bag.items()
                    if words & terms
                    and all(
                        set(v).intersection(metadata(index[k])[field])
                        for field, v in q["filters"].items()
                        if v
                    )
                ),
                key=lambda pair: (-pair[0], pair[1]),
            )
            return {
                "hits": [
                    {"document_id": index[k]["document_id"], "knowledge_ref_id": "kb:" + k} for _, k in ranked
                ],
                "effective_mode": "overlap",
                "fallback_reason": None,
            }
        return svc.search(
            Search(query=q["query"], role=q["role"], mode=mode, filters=q["filters"], top_k=20),
            identifier,
            config={"enabled": True, "pin_exact": mode != "bm25"},
        )

    rows, cold, errors = [], {}, []
    for mode in modes:
        start = time.perf_counter()
        res = search(mode, qs[0])
        cold[mode] = {
            "ms": round((time.perf_counter() - start) * 1000, 3),
            "effective_mode": res["effective_mode"],
            "reason": res["fallback_reason"],
        }
        if mode in {"dense", "hybrid", "hybrid_rerank"} and manifest["embedding_signature"]:
            try:
                from app.rag.retrieval.dense import DenseIndex

                sig = manifest["embedding_signature"]
                DenseIndex(sig["model"], sig["revision"])
            except Exception as exc:
                errors.append({"mode": mode, "error": type(exc).__name__})
        corpus = legacy_docs if mode == "legacy" else docs
        for q in qs:
            start = time.perf_counter()
            result = search(mode, q)
            ms = (time.perf_counter() - start) * 1000
            ids = list(dict.fromkeys(h["document_id"] for h in result["hits"]))[:10]
            gold = q["relevant"]
            row = {
                "query_id": q["query_id"],
                "query": q["query"],
                "group": q["group"],
                "split": q["split"],
                "language": q["language"],
                "variant": mode,
                "gold": gold,
                "expected_abstain": q["expected_abstain"],
                "gold_present": len(set(gold) & corpus),
                "legacy_shared": bool(gold) and set(gold) <= legacy_docs,
                "ids": ids,
                "refs": [h["knowledge_ref_id"] for h in result["hits"][:20]],
                "effective_mode": result["effective_mode"],
                "fallback_reason": result["fallback_reason"],
                "latency_ms": round(ms, 3),
                "quality_eligible": mode == result["effective_mode"] and not result["fallback_reason"],
                "metrics": {str(k): metrics(ids, gold, k) for k in KS} if gold else {},
            }
            rows.append(row)
            if (
                result["fallback_reason"]
                or (q["expected_abstain"] and ids)
                or (gold and not set(ids) & set(gold))
            ):
                errors.append({k: row[k] for k in ("query_id", "variant", "gold", "ids", "fallback_reason")})
    summary = {"n_queries": len(qs), "cold": cold, "variants": {}}
    for mode in modes:
        part = [r for r in rows if r["variant"] == mode]
        summary["variants"][mode] = {
            "overall": aggregate(part),
            "legacy_shared": aggregate([r for r in part if r["legacy_shared"]]),
        }
        for field in ("group", "language", "split"):
            summary["variants"][mode][field] = {
                g: aggregate([r for r in part if r[field] == g]) for g in sorted({r[field] for r in part})
            }
    write("config.json", cfg)
    write("per_query.jsonl", rows)
    write("summary.json", summary)
    write("errors.jsonl", errors)
    lines = [
        "# Retrieval evaluation",
        "",
        f"Snapshot `{identifier}`, {len(qs)} queries. Label review: {cfg['label_status']}.",
        "",
        "|Variant|Answerable n|Recall@5|Precision@5|MRR@5|nDCG@5|p50 ms|p95 ms|Fallbacks|",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for mode in modes:
        overall = summary["variants"][mode]["overall"]
        values = [overall["at_k"]["5"][name] for name in ("recall", "precision", "mrr", "ndcg")]
        lines.append(
            "|"
            + "|".join(
                map(
                    str,
                    [
                        mode,
                        overall["scored_answerable"],
                        *[round(v, 4) if v is not None else "N/A" for v in values],
                        overall["p50_ms"],
                        overall["p95_ms"],
                        overall["fallbacks"],
                    ],
                )
            )
            + "|"
        )
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf8")
    return {"queries": len(qs), "rows": len(rows), "output": str(out)}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--suite", choices=["retrieval", "generation"], required=True)
    p.add_argument("--modes", default="legacy,overlap,bm25,dense,hybrid")
    p.add_argument("--provider", choices=["gemini", "deepseek"], default="deepseek")
    p.add_argument("--questions", type=Path, default=QUESTIONS)
    p.add_argument(
        "--build-report", type=Path, help="Measured initial index build JSON for the same snapshot"
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help="Continue missing generation pairs from a matching configuration",
    )
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    out = args.output or ARTIFACTS / "rag" / args.suite
    out.mkdir(parents=True, exist_ok=True)

    def write(name, data):
        output = (
            "\n".join(json.dumps(r, ensure_ascii=False) for r in data)
            if name.endswith(".jsonl")
            else json.dumps(data, indent=2, ensure_ascii=False)
        )
        (out / name).write_text(output + "\n" if output else "", encoding="utf8")

    root = Path(__file__).resolve().parents[2]

    def git(*argv):
        return subprocess.check_output(["git", "-C", str(root), *argv]).decode().strip()

    cfg = {
        "utc": datetime.now(timezone.utc).isoformat(),
        "commit": git("rev-parse", "HEAD"),
        "working_tree_dirty": bool(git("status", "--porcelain")),
        "implementation_sha256": hashlib.sha256(
            b"".join(path.read_bytes() for path in sorted((root / "product/app").rglob("*.py")))
        ).hexdigest(),
        "platform": platform.platform(),
        "cpu": platform.processor(),
        "threads": os.cpu_count(),
        "omp_threads": os.environ.get("OMP_NUM_THREADS"),
        "python": platform.python_version(),
        "packages": {p: importlib.metadata.version(p) for p in ("qdrant-client", "SQLAlchemy", "fastapi")},
    }
    if args.suite == "generation":
        from scripts.rag_generation import run

        result = run(args, out, cfg, write)
    else:
        result = retrieve(args, out, cfg, write)
    print(json.dumps(result, ensure_ascii=False))
    return 2 if result.get("status") == "BLOCKED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
