"""Strict atomic ingestion of Zeek JSON Lines and ASCII logs with #fields/#types."""
import json
import math
import re
from datetime import datetime, timezone
from ipaddress import ip_address


def _unescape(value: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match[1], 16)), value)


def _typed(value: str, kind: str, unset: str, empty: str, set_separator: str):
    if value == unset:
        return None
    if value == empty:
        return [] if kind.startswith(("set[", "vector[")) else ""
    if kind.startswith(("set[", "vector[")):
        return [_typed(item, kind[kind.index("[") + 1:-1], unset, empty, set_separator)
                for item in value.split(set_separator)]
    if kind in {"count", "int", "port"}:
        return int(value)
    if kind in {"time", "interval", "double"}:
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("non-finite number")
        return result
    if kind == "bool":
        if value not in {"T", "F"}:
            raise ValueError("invalid bool")
        return value == "T"
    return _unescape(value)


def stream_source(name):
    return "zeek_" + name if name in ("conn", "dns", "http") else "zeek_other"


def identify_zeek_source(row: dict) -> str | None:
    if "_path" in row:
        return stream_source(row["_path"])
    for source, fields in (("dns", ("query", "qtype_name", "rcode_name")),
                           ("http", ("method", "uri", "status_code")),
                           ("conn", ("conn_state", "orig_bytes", "resp_bytes", "history"))):
        if any(field in row for field in fields):
            return "zeek_" + source
    base = {"ts", "uid", "id.orig_h", "id.resp_h"}
    if base <= row.keys() and row.keys() - base - {"id.orig_p", "id.resp_p", "proto"}:
        return "zeek_other"
    return None


def _normalize(raw: dict, source: str, stream=None) -> dict:
    ts = raw.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (float, int)) or not math.isfinite(ts):
        raise ValueError("ts must be a finite Unix timestamp")
    uid = raw.get("uid")
    supplemental = source == "zeek_other"
    if (uid is not None or not supplemental) and (not isinstance(uid, str) or not uid or len(uid) > 128):
        raise ValueError("uid must be a nonempty string up to 128 characters")
    normalized = {"zeek_uid": uid, "timestamp": datetime.fromtimestamp(ts, timezone.utc),
                  "event_type": source.removeprefix("zeek_")}
    if supplemental:
        normalized["event_type"] = stream or raw.get("_path") or (
            "tls" if any(k in raw for k in ("ja3", "ja3s", "server_name", "cipher")) else "other")
        for key in ("server_name", "version", "validation_status", "ja3", "ja3s"):
            if key in raw:
                normalized[key] = raw[key]
    for src, dest in (("id.orig_h", "source_ip"), ("id.resp_h", "dest_ip")):
        if supplemental and raw.get(src) is None:
            continue
        normalized[dest] = str(ip_address(raw[src]))
    for src, dest in (("id.orig_p", "source_port"), ("id.resp_p", "dest_port")):
        port = raw.get(src)
        if supplemental and port is None:
            continue
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError(f"{src} must be a port between 0 and 65535")
        normalized[dest] = port
    proto = raw.get("proto")
    if source in {"zeek_conn", "zeek_dns"} and proto not in {"tcp", "udp", "icmp"}:
        raise ValueError("proto must be tcp, udp, or icmp")
    normalized["protocol"] = proto
    for name in ("duration", "orig_bytes", "resp_bytes"):
        value = raw.get(name)
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                  or not math.isfinite(value) or value < 0):
            raise ValueError(f"{name} must be a finite nonnegative number")
    for name in ("service", "duration", "orig_bytes", "resp_bytes", "conn_state", "query", "qtype_name",
                 "answers", "method", "host", "uri", "status_code", "user_agent"):
        normalized[name if name != "host" else "http_host"] = raw.get(name)
    return normalized


def parse_zeek(data: bytes, source: str) -> list[tuple[int, dict, dict]]:
    if source not in {"zeek_conn", "zeek_dns", "zeek_http", "zeek_other"}:
        raise ValueError("Unsupported Zeek log type")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("Zeek upload must be UTF-8") from exc
    rows = []
    separator, set_separator, unset, empty = "\t", ",", "-", "(empty)"
    fields, types = [], []
    stream = None
    json_mode = text.lstrip().startswith("{")
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            if not json_mode and line.startswith("#"):
                if line.startswith("#separator "):
                    separator = _unescape(line.split(" ", 1)[1])
                    if not separator or len(separator) != 1:
                        raise ValueError("invalid separator")
                    continue
                key, _, value = line.partition(separator)
                if key == "#fields":
                    fields = value.split(separator)
                elif key == "#types":
                    types = value.split(separator)
                elif key == "#unset_field":
                    unset = value
                elif key == "#empty_field":
                    empty = value
                elif key == "#set_separator":
                    set_separator = value
                elif key == "#path":
                    if stream_source(value) != source:
                        raise ValueError("#path differs from selected source")
                    stream = value
                continue
            if json_mode:
                raw = json.loads(line)
                json.dumps(raw, allow_nan=False)
                if not isinstance(raw, dict):
                    raise ValueError("each line must be an object")
                detected = identify_zeek_source(raw)
                if detected and detected != source:
                    raise ValueError(f"record belongs to {detected}, expected {source}")
            else:
                values = line.split(separator)
                if not fields or len(fields) != len(types) or len(fields) != len(set(fields)):
                    raise ValueError("valid #fields and #types headers required")
                if len(values) != len(fields):
                    raise ValueError("column count differs from #fields")
                raw = {key: _typed(value, kind, unset, empty, set_separator)
                       for key, kind, value in zip(fields, types, values)}
            if source == "zeek_other" and not (stream or identify_zeek_source(raw) == source or
                                                {"ts", "uid", "id.orig_h", "id.resp_h"} <= raw.keys()):
                raise ValueError("expected Zeek _path or connection identifiers")
            normalized = _normalize(raw, source, stream)
            # Preserve the exact data line alongside decoded structured fields.
            rows.append((line_no, normalized, {**raw, "_raw_line": line}))
        except (ValueError, TypeError, KeyError, OverflowError, OSError) as exc:
            raise ValueError(f"Invalid Zeek record on line {line_no}: {exc}") from exc
    if not rows:
        raise ValueError("File contains no Zeek records")
    return rows


def otrf_zeek_rows(stream, stats):
    """OTRF tags each JSON record with its stream, including in combined files."""
    for index, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line.decode("utf-8-sig"))
            if not isinstance(row, dict) or row.get("@proc") != "zeek" or not isinstance(row.get("@stream"), str):
                raise ValueError("expected @proc=zeek and @stream")
            json.dumps(row, allow_nan=False)
            kind = row["@stream"]
            if kind == "loaded_scripts" and row.get("ts") is None:
                stats["untimed_zeek"] += 1
                continue
            if kind in ("conn", "dns", "http"):
                fields = row.copy()
                for key in ("orig_h", "orig_p", "resp_h", "resp_p"):
                    if "id_" + key in fields:
                        if "id." + key in fields and fields["id." + key] != fields["id_" + key]:
                            raise ValueError(f"conflicting address fields for {key}")
                        fields["id." + key] = fields["id_" + key]
                source = "zeek_" + kind
                norm = _normalize(fields, source)
                ts = norm.pop("timestamp")
                desc = f"{kind} · {norm['source_ip']}:{norm['source_port']} → {norm['dest_ip']}:{norm['dest_port']}"
            else:
                value = row.get("ts")
                if type(value) not in (int, float) or not math.isfinite(value):
                    raise ValueError("expected finite Unix ts")
                ts = datetime.fromtimestamp(value, timezone.utc)
                source = "zeek_other"
                norm = {"event_type": kind, "zeek_uid": row.get("uid")}
                desc = f"Zeek · {kind}"
            yield index, ts, "", 0, desc[:2000], norm, {**row, "_raw_line": line.decode("utf-8-sig").rstrip("\r\n")}, source
        except (ValueError, TypeError, KeyError, OverflowError, OSError) as exc:
            raise ValueError(f"Zeek OTRF, dòng {index}: {exc}") from exc
