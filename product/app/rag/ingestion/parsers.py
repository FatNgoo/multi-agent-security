"""Extract reference objects. Nothing in downloaded material is executed."""

import json
import re
from urllib.parse import urljoin

import yaml
from bs4 import BeautifulSoup

from app.rag.ingestion.sources import PLAYBOOK
from app.rag.schemas import Link, Provenance, Record, digest

CANDIDATES = {"T1547.001", "T1053.005", "T1543.003", "T1071.001", "T1071.004"}
EVENTS = {1, 3, 11, 12, 13, 14}
ARTIFACTS = re.compile(
    r"runkeys|startupfolders|scheduledtasks|^windowsservices$|prefetchfiles|amcache|wmi", re.I
)


def safe_yaml(raw):
    depth = 0
    for event in yaml.parse(raw, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.AliasEvent):
            raise ValueError("yaml_alias_denied")
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
        if isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
        if depth > 24:
            raise ValueError("yaml_depth")
    yield from yaml.safe_load_all(raw)


def stix(raw, emit):
    objs = [o for o in json.loads(raw)["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in objs}
    refs = {
        o["id"]: next(
            (
                r
                for r in o.get("external_references", [])
                if r.get("source_name") == "mitre-attack" and r.get("external_id")
            ),
            {},
        )
        for o in objs
    }
    tactics = {o["x_mitre_shortname"]: o["name"] for o in objs if o["type"] == "x-mitre-tactic"}
    chosen = {
        o["id"]
        for o in objs
        if o["type"] == "attack-pattern"
        and (
            refs[o["id"]].get("external_id") in CANDIDATES
            or (
                "Windows" in o.get("x_mitre_platforms", [])
                and any(
                    p["phase_name"] in {"persistence", "command-and-control"}
                    for p in o.get("kill_chain_phases", [])
                )
            )
        )
    }
    relationships = [o for o in objs if o["type"] == "relationship"]
    parents = [
        o
        for o in relationships
        if o["relationship_type"] == "subtechnique-of"
        and o["source_ref"] in chosen
        and o["target_ref"] in by_id
    ]
    chosen.update(o["target_ref"] for o in parents)
    mitigations = [
        o
        for o in relationships
        if o["relationship_type"] == "mitigates" and o["target_ref"] in chosen and o["source_ref"] in by_id
    ]
    chosen.update(o["source_ref"] for o in mitigations)
    for key in sorted(chosen):
        obj, ref = by_id[key], refs[key]
        native = ref["external_id"]
        phases = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
        kind = "attack_technique" if obj["type"] == "attack-pattern" else "attack_mitigation"
        yield emit(
            native,
            kind,
            obj["name"],
            obj["description"],
            url=ref["url"],
            locator=key,
            platforms=[p.lower() for p in obj.get("x_mitre_platforms", [])],
            technique_ids=[native] if kind == "attack_technique" else [],
            tactics=phases,
            structured={
                "stix_id": key,
                "modified": obj["modified"],
                "version": obj.get("x_mitre_version"),
                "references": obj.get("external_references", []),
                "tactic_names": [tactics[p] for p in phases if p in tactics],
            },
        )
    for rel in parents + mitigations:
        yield Link(
            from_id="mitre_enterprise:" + refs[rel["source_ref"]]["external_id"],
            to_id="mitre_enterprise:" + refs[rel["target_ref"]]["external_id"],
            relation_type=rel["relationship_type"],
            source_reference=rel["id"],
            mapping_status="source_explicit",
        )


def artifacts(raw, emit):
    for doc in safe_yaml(raw):
        name = doc["name"]
        platforms = [p.lower() for p in doc.get("supported_os", [])]
        if "windows" not in platforms or not ARTIFACTS.search(name):
            continue
        if not isinstance(doc["sources"], list) or not isinstance(doc["doc"], str):
            raise ValueError("invalid_artifact")
        fields = {k: doc[k] for k in ("sources", "labels", "dependencies", "urls") if k in doc}
        # Index locations as text. Other source attributes remain inert metadata.
        locations = []
        for source in doc["sources"]:
            for key, value in source.get("attributes", {}).items():
                if key in {"keys", "paths", "key_value_pairs", "names"}:
                    locations.extend(
                        v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in value
                    )
        body = "\n".join([doc["doc"].strip(), *locations])
        yield emit(name, "forensic_artifact", name, body, platforms=platforms, structured=fields)


def documentation(raw, emit, parser, name):
    soup = BeautifulSoup(raw, "html.parser")
    for node in soup.select("nav,script,style,.headerlink"):
        node.decompose()
    if parser == "sysmon_html":
        for h in soup.select("h2,h3,h4"):
            title = h.get_text(" ", strip=True)
            match = re.match(r"Event ID (\d+):", title)
            if not match or int(match[1]) not in EVENTS:
                continue
            parts = []
            for sibling in h.find_next_siblings():
                if sibling.name in {"h2", "h3", "h4"}:
                    break
                if sibling.name in {"p", "table", "ul"}:
                    parts.append(sibling.get_text(" ", strip=True))
            yield emit(
                "event-" + match[1],
                "log_reference",
                "Sysmon " + title,
                "\n".join(parts),
                locator=h["id"],
                anchor=h["id"],
                platforms=["windows"],
                log_sources=["sysmon"],
                event_ids=[int(match[1])],
                structured={"edition": soup.select_one("main h1").get_text(strip=True)},
            )
        return
    stream = re.split(r"[-.]", name)[0]
    title = stream + ".log"
    edition = soup.title.get_text(strip=True)
    if "-fields" in name:
        anchor = "type-" + {"conn": "Conn", "dns": "DNS", "http": "HTTP", "ssl": "SSL"}[stream] + "::Info"
        fields = {}
        for field in soup.find(id=anchor).parent.select("dl.zeek.field"):
            key = field.select_one(".sig-name").get_text(strip=True)
            dtype = field.select_one("dt .zeek-type")
            fields[key] = {
                "type": dtype.get_text(strip=True) if dtype else None,
                "description": field.dd.get_text(" ", strip=True),
            }
        if not fields:
            raise ValueError("missing_zeek_fields")
        yield emit(
            stream + ".fields",
            "log_reference",
            "Zeek " + title + " fields",
            "\n".join(f"{k} ({v['type']}): {v['description']}" for k, v in fields.items()),
            locator=anchor,
            anchor=anchor,
            log_sources=["zeek_" + stream],
            structured={"fields": fields, "edition": edition},
        )
    else:
        main = soup.select_one('[role="main"], main, article')
        h = main.find("h1")
        intro = h.parent.find_all("p", recursive=False) or [main.find("p")]
        yield emit(
            title,
            "log_reference",
            "Zeek " + title,
            "\n".join(p.get_text(" ", strip=True) for p in intro if p),
            locator=h.parent.get("id") or title,
            log_sources=["zeek_" + stream],
            structured={"edition": edition},
        )


def playbook(raw, emit):
    from app.services.recommendations import VERIFY_ACTIONS, recommend

    if digest(raw) != digest(PLAYBOOK.read_bytes().replace(b"\r\n", b"\n")):
        raise ValueError("playbook_code_mismatch")
    for rule, verify in VERIFY_ACTIONS.items():
        phases = {}
        for severity in ("low", "high"):
            item = {
                "agent": "c2" if rule in {"long_dns_label", "periodic_connection"} else "persistence",
                "rule_id": rule,
                "severity": severity,
                "evidence_ids": [],
                "technique_ids": [],
            }
            recommend([item])
            for action in item["recommendations"]:
                phases[action["phase"]] = {
                    k: action[k] for k in ("action", "condition", "verification", "operational_impact")
                }
        yield emit(
            rule,
            "investigation_playbook",
            "Playbook · " + rule,
            "\n".join(phase + " — " + " ".join(parts.values()) for phase, parts in phases.items()),
            rule_ids=[rule],
            structured={"verify": verify, "phases": phases},
        )


def parse(source, lock, name, raw):
    parser = source["parser"]
    if name.startswith("LICENSE"):
        return
    if digest(raw) != lock["files"][name]["sha256"] or len(raw) != lock["files"][name]["bytes"]:
        raise ValueError("snapshot_hash_mismatch")
    url = source.get("urls", {}).get(name, source["url"])
    if source.get("repository"):
        url += "/blob/" + lock["revision"] + "/" + name
    elif url.endswith("/"):
        url = urljoin(url, name)

    def emit(native_id, kind, title, body, locator=None, anchor=None, url=url, **metadata):
        provenance = Provenance(
            source_id=source["id"],
            source_url=url + ("#" + anchor if anchor else ""),
            source_revision=lock["revision"],
            source_path=name,
            locator=locator or native_id,
            raw_sha256=lock["files"][name]["sha256"],
            retrieved_at=lock["fetched_at"],
            license=lock["license"],
        )
        return Record(
            native_id=native_id,
            knowledge_type=kind,
            title=title,
            body=body,
            provenance=provenance,
            **metadata,
        )

    if parser == "attack_stix":
        yield from stix(raw, emit)
    elif parser == "artifact_yaml":
        yield from artifacts(raw, emit)
    elif parser in {"sysmon_html", "zeek_html"}:
        yield from documentation(raw, emit, parser, name)
    elif parser == "playbook":
        yield from playbook(raw, emit)
    elif parser == "sigma_yaml":
        for doc in safe_yaml(raw):
            ids = [
                t[7:].upper()
                for t in doc.get("tags", [])
                if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t, re.I)
            ]
            yield emit(
                doc["id"],
                "detection_rule",
                doc["title"],
                doc["description"],
                technique_ids=ids,
                structured={
                    k: doc.get(k)
                    for k in ("logsource", "tags", "falsepositives", "level", "status", "references")
                },
                limitations=["Reference rule, not executed."],
            )
    elif parser == "custom_sections" and source.get("local"):
        for doc in safe_yaml(raw):
            yield emit(doc["id"], "custom_reference", doc["title"], doc["body"])
    else:
        raise ValueError("unsupported_parser")
