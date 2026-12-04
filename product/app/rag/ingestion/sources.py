import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx
import yaml
from filelock import FileLock

from app.config import settings
from app.rag.schemas import digest

BUNDLE = Path(__file__).resolve().parents[3] / "knowledge"
PLAYBOOK = Path(__file__).resolve().parents[2] / "services" / "recommendations.py"
PARSER_VERSION = "reference-1"
MAX_BYTES = 100 * 1024 * 1024
HOSTS = {"api.github.com", "raw.githubusercontent.com", "learn.microsoft.com", "docs.zeek.org"}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def inside(root, relative):
    root = root.resolve()
    child = (root / relative).resolve()
    if (
        Path(relative).is_absolute()
        or ".." in Path(relative).parts
        or not child.is_relative_to(root)
        or child == root
    ):
        raise ValueError("unsafe_path")
    return child


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
        try:
            tmp.write(data)
        except BaseException:
            tmp.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def save_json(path, data):
    atomic_write(path, (json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode())


def registry():
    data = yaml.safe_load((BUNDLE / "sources.yaml").read_bytes())
    result = {source["id"]: source for source in data["sources"]}
    if data["schema_version"] != 1 or len(result) != len(data["sources"]):
        raise ValueError("invalid_registry")
    return result


def read_lock():
    path = settings.rag_knowledge_dir / "sources.lock.json"
    if not path.exists():
        path = BUNDLE / "sources.lock.json"
    return json.loads(path.read_bytes()) if path.exists() else {"schema_version": 1, "sources": {}}


def fetch(url, limit=MAX_BYTES):
    deadline = time.monotonic() + 120
    original = urlsplit(url)
    if original.scheme != "https" or original.hostname not in HOSTS or original.netloc != original.hostname:
        raise ValueError("unapproved_source_url")
    with httpx.Client(timeout=httpx.Timeout(30, connect=10), follow_redirects=False) as client:
        for _ in range(3):
            with client.stream(
                "GET", url, headers={"User-Agent": "security-knowledge-ingestion/1"}
            ) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers["location"])
                    parts = urlsplit(url)
                    if parts.scheme != "https" or parts.netloc != original.netloc:
                        raise ValueError("unapproved_redirect")
                    continue
                response.raise_for_status()
                media = response.headers.get("content-type", "").split(";")[0].lower()
                if media and not (
                    media.startswith("text/")
                    or media
                    in {
                        "application/json",
                        "application/yaml",
                        "application/octet-stream",
                        "application/xhtml+xml",
                    }
                ):
                    raise ValueError("unsupported_source_media_type")
                if int(response.headers.get("content-length", 0)) > limit:
                    raise ValueError("source_too_large")
                data = bytearray()
                for part in response.iter_bytes(65536):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("source_fetch_timeout")
                    data.extend(part)
                    if len(data) > limit:
                        raise ValueError("source_too_large")
                return bytes(data)
    raise ValueError("redirect_limit")


def sync(identifiers, resolve=False, network=False):
    root = settings.rag_knowledge_dir
    root.mkdir(parents=True, exist_ok=True)
    with FileLock(str(root / "sync.lock"), timeout=1):
        lock = read_lock()
        for identifier in identifiers:
            src = registry()[identifier]
            if not src["enabled"] or not src.get("license") or not src.get("files"):
                raise ValueError("source_disabled_or_unlicensed")
            old = lock["sources"].get(identifier, {})
            if not resolve and not old:
                raise ValueError("source_not_pinned")
            allow_network = network or settings.rag_allow_network_fetch
            revision = old.get("revision")
            if src.get("repository") and resolve:
                if not allow_network:
                    raise ValueError("network_opt_in_required")
                meta = fetch(
                    f"https://api.github.com/repos/{src['repository']}/commits/{src['branch']}", 4_000_000
                )
                revision = json.loads(meta)["sha"]
            if src.get("repository") and not re.fullmatch("[a-f0-9]{40}", revision or ""):
                raise ValueError("unresolved_git_revision")
            files = {}
            for name in src["files"]:
                expected = old.get("files", {}).get(name, {}).get("sha256")
                cached = inside(root / "raw", expected) if expected else None
                if not resolve and cached and cached.exists():
                    data = cached.read_bytes()
                elif src["parser"] == "playbook":
                    data = PLAYBOOK.read_bytes().replace(b"\r\n", b"\n")
                elif src.get("local"):
                    data = inside(BUNDLE / "curated", name).read_bytes()
                else:
                    if not allow_network:
                        raise ValueError("network_opt_in_required")
                    url = (
                        f"https://raw.githubusercontent.com/{src['repository']}/{revision}/{name}"
                        if src.get("repository")
                        else urljoin(src["url"], name)
                        if src["url"].endswith("/")
                        else src["url"]
                    )
                    data = fetch(
                        src.get("urls", {}).get(name, url),
                        MAX_BYTES if src["parser"] == "attack_stix" else 8_000_000,
                    )
                sha = digest(data)
                if src["parser"] == "playbook" and sha != src.get("code_sha256"):
                    raise ValueError("playbook_requires_revision_review")
                if not data or len(data) > MAX_BYTES or (not resolve and sha != expected):
                    raise ValueError("snapshot_hash_mismatch: " + identifier + "/" + name)
                raw = inside(root / "raw", sha)
                if not raw.exists() or digest(raw.read_bytes()) != sha:
                    atomic_write(raw, data)
                files[name] = {"sha256": sha, "bytes": len(data)}
            revision = revision if src.get("repository") else src.get("code_revision") or digest(files)
            same = files == old.get("files") and revision == old.get("revision")
            lock["sources"][identifier] = {
                "source_id": identifier,
                "canonical_url": src["url"],
                "revision": revision,
                "files": files,
                "fetched_at": old["fetched_at"] if same else utc_now(),
                "license": src["license"],
                "parser": src["parser"],
                "parser_version": PARSER_VERSION,
                "inclusion_policy": src["policy"],
            }
        save_json(root / "sources.lock.json", lock)
    return lock
