"""Verify both compound days through the verification API and cross-check original network tuples."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json

import requests

from scripts.paths import ARTIFACTS, VERIFICATION_ROOT
from scripts.target import VERIFICATION_API, require_verification_api


def upload(http, base, path, expected):
    with path.open("rb") as stream:
        result = http.post(base + "/logs/upload", files={"file": (path.name, stream)},
                           data={"reuse_existing": "true"}, timeout=300)
    if not result.ok:
        raise ValueError(f"{path.name}: {result.status_code} {result.text[:350]}")
    saved = result.json()
    assert sum(saved["metadata"]["source_counts"].values()) == expected
    print(path.name, expected, flush=True)
    return saved["dataset_id"]


def day_check(day, parts, http, base):
    flows = defaultdict(list)
    zeek = day / "zeek" / "combined_zeek.log"
    timed_zeek = 0
    with zeek.open(encoding="utf-8") as src:
        for line in src:
            row = json.loads(line)
            if row.get("ts") is not None:
                timed_zeek += 1
            if row["@stream"] == "conn":
                key = tuple(row[k] for k in ("id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto"))
                flows[key].append(row["ts"])
    ids = [upload(http, base, zeek, timed_zeek)]
    manifest = json.loads((parts / "manifest.json").read_text())
    matched = 0
    same_tuple = 0
    closest = None
    first, last = None, None
    network = 0
    for part in manifest["parts"]:
        path = parts / part["file"]
        ids.append(upload(http, base, path, part["records"]))
        with path.open("rb") as src:
            for line in src:
                row = json.loads(line)
                if row["EventID"] != 3:
                    continue
                network += 1
                key = (row["SourceIp"], int(row["SourcePort"]), row["DestinationIp"],
                       int(row["DestinationPort"]), row["Protocol"].lower())
                ts = datetime.fromisoformat(row["UtcTime"]).replace(tzinfo=timezone.utc)
                first = min(first, ts) if first else ts
                last = max(last, ts) if last else ts
                if key in flows:
                    same_tuple += 1
                    gap = min(abs(flow_time - ts.timestamp()) for flow_time in flows[key])
                    closest = min(gap, closest) if closest is not None else gap
                    if gap <= 2:
                        matched += 1
    times = [datetime.fromtimestamp(t, timezone.utc) for values in flows.values() for t in values]
    # Include every imported event, including ancillary log streams.
    listed = http.get(base + "/datasets", params={"ids": ids}, timeout=30)
    listed.raise_for_status()
    datasets = listed.json()
    scope = dict(dataset_ids=ids, start_time=min(d["metadata"]["start_time"] for d in datasets),
                 end_time=max(d["metadata"]["end_time"] for d in datasets), mode="offline")
    response = http.post(base + "/investigate", json=scope, timeout=180)
    response.raise_for_status()
    result = response.json()
    evidence = result["evidence"]
    endpoint = next(e for e in evidence if e["source"] == "sysmon")
    flow = next(e for e in evidence if e["source"] == "zeek_conn")
    for e in [endpoint, flow]:
        detail = http.get(base + "/evidence/" + e["evidence_id"], timeout=30)
        detail.raise_for_status()
        assert detail.json()["raw"] == e["raw"]
    assert result["status"] == "completed" and result["route"] == "persistence+c2+correlation"
    coverage = result["coverage"]
    assert coverage["matching_records"] == timed_zeek + manifest["sysmon_records"]
    for source, bounds in (("sysmon", (first, last)), ("zeek_conn", (min(times), max(times)))):
        window = coverage["network_windows"][source]
        assert (datetime.fromisoformat(window["first"]), datetime.fromisoformat(window["last"])) == bounds
    if not matched:
        assert not result["flow_matches"]
    return dict(sysmon=manifest["sysmon_records"], zeek=timed_zeek, network_events=network,
                tuple_only_or_better=same_tuple, matched_network_events=matched, max_skew_seconds=2,
                sysmon_network_utc=[first.isoformat(), last.isoformat()], zeek_conn_utc=[min(times).isoformat(), max(times).isoformat()],
                closest_tuple_gap_seconds=closest, scope=scope, investigation_id=result["investigation_id"],
                endpoint_id=endpoint["evidence_id"], flow_id=flow["evidence_id"], coverage=result["coverage"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default=VERIFICATION_API)
    args = parser.parse_args()
    require_verification_api(args.api)
    summary = {}
    with requests.Session() as http:
        for name in ("day1", "day2"):
            summary[name] = day_check(VERIFICATION_ROOT.parent / "testcase/apt29" / name,
                                      ARTIFACTS / "apt29" / name / "sysmon", http, args.api + "/api/v1")
            (ARTIFACTS / "apt29/results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
