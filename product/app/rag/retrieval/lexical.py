import math
import re
import unicodedata
from collections import Counter
from functools import lru_cache

from app.rag.repository import content

GLOSSARY_VERSION = "vi-en-1"
GLOSSARY = {
    "khóa tự chạy": "registry run keys",
    "khoá tự chạy": "registry run keys",
    "thư mục khởi động": "startup folder",
    "tác vụ theo lịch": "scheduled task",
    "kết nối định kỳ": "periodic connection",
    "truy vấn tên miền": "dns query",
    "dịch vụ windows": "windows service",
    "tiến trình": "process",
    "mã định danh kết nối": "uid",
    "đổi tên khóa": "registry rename",
    "tạo tệp": "filecreate",
    "mã hóa tls": "ssl.log",
}
STOP = set(
    "a an and are at by can do for from how in into is it of on or that the this to was what when which with "
    "các cho có của để gì khi là những ở ra theo thông tin trong và về với".split()
)


def expand(text):
    value = unicodedata.normalize("NFC", text).casefold()
    return value + " " + " ".join(en for vi, en in GLOSSARY.items() if vi in value)


def tokens(text):
    terms = re.findall(r"[\w]+(?:[.\\/:$-][\w]+)*", unicodedata.normalize("NFC", text).casefold())
    result = []
    for term in terms:
        if term not in STOP:
            result.append(term)
        parts = re.split(r"[.\\/:$_-]", term)
        if len(parts) > 1:
            result.extend(p for p in parts if p and p not in STOP)
    return result


def metadata(row):
    rec = row["record"]
    return {
        "source_ids": [rec["provenance"]["source_id"]],
        "knowledge_types": [rec["knowledge_type"]],
        **{
            k: rec[k]
            for k in ("platforms", "tactics", "technique_ids", "rule_ids", "log_sources", "event_ids")
        },
    }


def identifiers(row):
    rec = row["record"]
    keys = {rec["native_id"].casefold(), *rec["rule_ids"]}
    for event in rec["event_ids"]:
        keys.update({f"sysmon event id {event}", f"sysmon {event}", f"sysmon event {event}"})
    if rec["native_id"].endswith(".fields"):
        for field in rec["structured"].get("fields", {}):
            stream = rec["native_id"].split(".")[0]
            keys.update({f"{stream}.log {field}", f"{stream}.{field}"})
    return keys


@lru_cache(maxsize=6)
def index(snapshot_id):
    rows = content(snapshot_id)
    counts, filters, exact = {}, {}, {}
    for key, row in rows.items():
        counts[key] = Counter(tokens(row["text"]))
        filters[key] = metadata(row)
        for term in identifiers(row):
            exact.setdefault(term, set()).add(key)
    return counts, filters, exact


def lexical(snapshot_id, query, filters):
    counts, metadata_by_key, exact_index = index(snapshot_id)
    wanted = {k: set(v) for k, v in filters.model_dump().items() if v}
    eligible = [
        k
        for k in counts
        if all(values.intersection(metadata_by_key[k][field]) for field, values in wanted.items())
    ]
    query_terms = set(tokens(expand(query)))
    matched = {key: query_terms.intersection(counts[key]) for key in eligible}
    df = Counter(term for terms in matched.values() for term in terms)
    total = len(eligible)
    avg = sum(counts[k].total() for k in eligible) / max(total, 1)
    scores = {}
    for key, terms in matched.items():
        if not terms:
            continue
        freq = counts[key]
        norm = 1.2 * (0.25 + 0.75 * freq.total() / max(1, avg))
        scores[key] = sum(
            math.log1p((total - df[w] + 0.5) / (df[w] + 0.5)) * freq[w] * 2.2 / (freq[w] + norm)
            for w in sorted(terms)
        )
    raw = query.casefold().strip()
    # Boundary-aware so T1547 does not pin every sub-technique and Sysmon 1 does not pin 13.
    words = re.findall(r"[\w.]+", raw)
    probes = {raw, *words}
    for size in (2, 3, 4):
        probes.update(" ".join(words[i : i + size]) for i in range(len(words) - size + 1))
    exact_keys = set().union(*(exact_index.get(term, set()) for term in probes))
    exact = dict.fromkeys(exact_keys.intersection(eligible), 1)
    return exact, scores, set(eligible)


def ranked(scores, limit):
    return sorted(scores, key=lambda key: (-scores[key], key))[:limit]


def fusion(rankings, k):
    scores = Counter()
    for ranking in rankings:
        for rank, key in enumerate(ranking, 1):
            scores[key] += 1 / (k + rank)
    return scores
