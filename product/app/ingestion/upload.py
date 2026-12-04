"""Classify uploads and validate their contents before committing a dataset."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException
from app.common import iso
from app.config import settings
from app.ingestion.normalize import normalize_sysmon
from app.ingestion.sysmon_parser import parse_jsonl
from app.ingestion.sysmon_xml_parser import sysmon_xml_rows
from app.ingestion.web_access import APACHE, web_rows
from app.ingestion.windows_logs import evtx_rows, is_windows_json, otrf_rows, windows_row, reject_nonfinite
from app.ingestion.zeek_parser import identify_zeek_source, otrf_zeek_rows, parse_zeek, stream_source

ZEEK = ("zeek_conn", "zeek_dns", "zeek_http", "zeek_other")


def identify(stream, ext, requested):
    if ext == ".evtx":
        return "evtx"
    if ext == ".xml":
        return "sysmon"
    if ext not in (".json", ".jsonl", ".ndjson", ".log", ".tsv", ".txt"):
        raise HTTPException(415, "Đuôi tệp chưa được hỗ trợ.")
    sample = stream.read(1024 * 1024).decode("utf-8-sig", errors="replace").lstrip()
    if sample.startswith(("#Software: Microsoft Internet Information Services", "#Fields:")):
        return "iis"
    first = sample.partition("\n")[0].rstrip("\r")
    if sample.startswith("[") or first.strip() == "{":
        return "json_document"
    if APACHE.fullmatch(first):
        return "apache"
    path = re.search(r"(?m)^#path\s+([^\s]+)", sample)
    if path:
        return stream_source(path[1])
    try:
        row = json.loads(first)
    except ValueError:
        if sample.startswith("{"):
            return "json_document"
        row = {}
    if isinstance(row, dict):
        if row.get("@proc") == "zeek" and "@stream" in row:
            return "otrf_zeek"
        if is_windows_json(row):
            return "otrf"
        if has_windows_event_data(row):
            return "windows_jsonl"
        if is_flat_sysmon(row):
            return "flat_sysmon"
        if {"timestamp", "host", "event_id"} <= row.keys():
            return "sysmon"
        if {"ts", "uid", "id.orig_h", "id.resp_h"} <= row.keys() or ("ts" in row and "_path" in row):
            source = identify_zeek_source(row)
            if source:
                return source
    if requested == "auto":
        if isinstance(row, dict) and row:
            raise HTTPException(422, unknown_fields(row))
        raise HTTPException(422, "Chưa nhận diện được nguồn. Kiểm tra định dạng hoặc chọn nguồn phù hợp.")
    return requested


def is_flat_sysmon(row):
    return (isinstance(row, dict) and {"EventID", "Computer", "UtcTime"} <= row.keys()
            and (row.get("SourceName") == "Microsoft-Windows-Sysmon" or
                 ("SourceName" not in row and bool({"ProcessGuid", "ParentProcessGuid", "TargetObject"} & row.keys()))))


def unknown_fields(row):
    names = ", ".join(str(k)[:64] for k in list(row)[:10]) if isinstance(row, dict) else "—"
    return f"Chưa nhận diện được sự kiện JSON. Trường tìm thấy: {names}. Có thể ánh xạ trong Cấu hình nguồn log."


def has_windows_event_data(row):
    return isinstance(row, dict) and {"EventID", "Computer", "Provider", "EventData"} <= row.keys()


def document_row(index, row, requested="auto"):
    if has_windows_event_data(row):
        fields = row["EventData"]
        provider = row["Provider"]
        if isinstance(provider, dict):
            provider = provider.get("Name")
        if not isinstance(fields, dict) or not isinstance(provider, str) or not provider:
            raise ValueError("Windows JSON cần EventData dạng đối tượng và tên Provider.")
        clock = row.get("TimeCreated")
        if isinstance(clock, dict):
            clock = clock.get("SystemTime")
        explicit_utc = fields.get("UtcTime")
        ts = datetime.fromisoformat(explicit_utc or clock)
        if explicit_utc and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return windows_row(index, provider, row["EventID"], row["Computer"], ts, fields, row)
    if is_flat_sysmon(row):
        ts = datetime.fromisoformat(row["UtcTime"])
        return windows_row(index, "Microsoft-Windows-Sysmon", row["EventID"], row["Computer"],
                           ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc), row, row)
    if isinstance(row, dict):
        source = identify_zeek_source(row)
        if source in (None, "zeek_other") and requested in ZEEK and "_path" not in row:
            source = requested
        if source in ZEEK:
            _, norm, _ = parse_zeek(json.dumps(row).encode(), source)[0]
            ts = norm.pop("timestamp")
            return index, ts, "", 0, zeek_description(norm), norm, row, source
        if {"timestamp", "host", "event_id"} <= row.keys():
            _, rec, _ = parse_jsonl(json.dumps(row).encode())[0]
            return index, rec.timestamp, rec.host, rec.event_id, rec.description, normalize_sysmon(row), row, "sysmon"
    raise ValueError(unknown_fields(row))


def zeek_description(norm):
    return f"Zeek · {norm['event_type']} · {norm.get('source_ip', '—')} → {norm.get('dest_ip', '—')}"


def mapped_record(row, mapping):
    if not isinstance(row, dict):
        raise ValueError("Sự kiện phải là một đối tượng JSON.")
    fields = row.copy()
    for target, path in mapping.items():
        value = row
        if path in row:
            value = row[path]
        else:
            for component in path.split("."):
                if not isinstance(value, dict) or component not in value:
                    raise ValueError(f"Thiếu trường {path} cho {target}.")
                value = value[component]
        if target in row and row[target] != value:
            raise ValueError(f"Ánh xạ xung đột với trường gốc {target}.")
        fields[target] = value
    return fields


class LogImport:
    def __init__(self, file, requested, field_map=""):
        self.stream = file.file
        self.filename = file.filename or ""
        self.ext = Path(self.filename).suffix.lower()
        self.mapping = {}
        if field_map:
            try:
                self.mapping = json.loads(field_map)
            except ValueError as exc:
                raise HTTPException(422, "Ánh xạ trường phải là đối tượng JSON hợp lệ.") from exc
            if not isinstance(self.mapping, dict) or len(self.mapping) > 64 or not all(
                k and isinstance(v, str) and 0 < len(v) <= 256 for k, v in self.mapping.items()
            ):
                raise HTTPException(422, "Ánh xạ phải gồm các cặp tên trường và đường dẫn.")
        if self.mapping:
            if self.ext not in (".json", ".jsonl", ".ndjson", ".log", ".txt"):
                raise HTTPException(415, "Ánh xạ trường chỉ áp dụng cho nội dung JSON.")
            sample = self.stream.read(1024 * 1024).decode("utf-8-sig", errors="replace").lstrip()
            try:
                first = json.loads(sample.partition("\n")[0])
            except ValueError:
                first = None
            self.kind = "mapped_jsonl" if isinstance(first, dict) else "json_document"
        else:
            self.kind = identify(self.stream, self.ext, requested)
        self.requested = requested
        self.windows = self.kind in ("evtx", "otrf", "windows_jsonl")
        if not self.windows and self.kind not in ("otrf_zeek", "json_document", "flat_sysmon", "mapped_jsonl"):
            source = "web_access" if self.kind in ("apache", "iis") else self.kind
            if source not in ("sysmon", "web_access", *ZEEK) or requested not in ("auto", source):
                raise HTTPException(422, "Nội dung khác nguồn đã chọn hoặc chưa được hỗ trợ.")
            allowed = (".xml", ".json", ".jsonl", ".ndjson", ".log", ".txt") if source == "sysmon" else (".json", ".jsonl", ".ndjson", ".log", ".tsv", ".txt")
            if self.ext not in allowed or (source == "web_access" and self.kind not in ("apache", "iis")):
                raise HTTPException(415, "Đuôi hoặc định dạng tệp chưa được hỗ trợ cho nguồn đã chọn.")
        limit = settings.max_windows_upload_bytes if self.windows or self.ext == ".xml" else settings.max_upload_bytes
        self.stream.seek(0, 2)
        if self.stream.tell() > limit:
            raise HTTPException(413, f"Tệp vượt giới hạn {limit:,} byte cho định dạng này.")
        self.stream.seek(0)
        self.sha256 = hashlib.file_digest(self.stream, "sha256").hexdigest()

    def rows(self):
        self.stream.seek(0)
        self.stats = {"untimed_zeek": 0, "missing_timezone": 0, "clock_fields": Counter()}
        try:
            if self.kind == "evtx":
                yield from evtx_rows(self.stream)
            elif self.kind in ("json_document", "flat_sysmon", "mapped_jsonl", "windows_jsonl"):
                if self.kind == "json_document":
                    document = json.loads(self.stream.read().decode("utf-8-sig"), parse_constant=reject_nonfinite)
                    records = enumerate(document if isinstance(document, list) else [document], 1)
                else:
                    records = ((i, json.loads(line.decode("utf-8-sig"), parse_constant=reject_nonfinite))
                               for i, line in enumerate(self.stream, 1) if line.strip())
                for i, row in records:
                    try:
                        fields = mapped_record(row, self.mapping) if self.mapping else row
                        if self.kind == "windows_jsonl" and not has_windows_event_data(fields):
                            raise ValueError("Thiếu EventID, Computer, Provider hoặc EventData.")
                        if self.mapping and self.requested == "sysmon" and {"Computer", "UtcTime", "EventID"} <= fields.keys():
                            fields.setdefault("SourceName", "Microsoft-Windows-Sysmon")
                        index, ts, host, eid, desc, norm, _, source = document_row(i, fields, self.requested)
                        yield index, ts, host, eid, desc, norm, row, source
                    except (ValueError, TypeError, OverflowError) as exc:
                        raise ValueError(f"Bản ghi JSON số {i}: {exc}") from exc
            elif self.kind == "otrf_zeek":
                yield from otrf_zeek_rows(self.stream, self.stats)
            elif self.kind == "otrf":
                yield from otrf_rows(self.stream, self.stats)
            elif self.kind in ("apache", "iis"):
                yield from web_rows(self.stream, self.kind)
            elif self.kind == "sysmon":
                records = sysmon_xml_rows(self.stream) if self.ext == ".xml" else parse_jsonl(self.stream.read())
                for idx, rec, raw in records:
                    yield idx, rec.timestamp, rec.host, rec.event_id, rec.description, normalize_sysmon(raw), raw, "sysmon"
            else:
                for idx, n, raw in parse_zeek(self.stream.read(), self.kind):
                    desc = zeek_description(n)
                    yield idx, n["timestamp"], "", 0, desc, {k: v for k, v in n.items() if k != "timestamp"}, raw, self.kind
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(422, str(exc)) from exc

    def summarize(self):
        counts, hosts, ips = Counter(), set(), set()
        start = end = None
        for _, ts, host, _, _, normalized, _, source in self.rows():
            counts[source] += 1
            start = min(start, ts) if start else ts
            end = max(end, ts) if end else ts
            if host:
                hosts.add(host)
            ips.update(normalized[k] for k in ("source_ip", "dest_ip") if normalized.get(k))
        if not counts and self.stats["untimed_zeek"]:
            raise HTTPException(422, "Tệp loaded_scripts chỉ chứa danh sách script của cảm biến, thiếu ts để đưa lên timeline.")
        if not counts:
            raise HTTPException(422, "Tệp không có sự kiện với thời gian UTC xác định.")
        if set(counts).intersection(("sysmon", "windows_event")) and set(counts).intersection(ZEEK):
            raise HTTPException(422, "Tệp chứa cả Sysmon và Zeek. Hãy tách hai nguồn thành hai tệp.")
        source = next(iter(counts)) if len(counts) == 1 else (
            "zeek_combined" if set(counts).issubset(ZEEK) else "windows_event")
        if self.requested not in ("auto", source):
            raise HTTPException(422, f"Tệp thuộc nguồn {source}. Chọn Tự nhận diện để nhập đầy đủ.")
        metadata = {"format": self.kind, "field_map": self.mapping, "source_counts": dict(counts), "start_time": iso(start), "end_time": iso(end),
                    "hosts": sorted(hosts), "ips": sorted(ips), "error_count": 0, **self.stats}
        return source, sum(counts.values()), metadata
