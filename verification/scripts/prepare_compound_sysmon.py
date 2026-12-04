"""Stream the Sysmon subset of an OTRF Windows JSONL zip into uploadable files."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

PART_BYTES = 64 * 1024 * 1024


def prepare(archive, destination):
    if destination.exists():
        raise FileExistsError(f"Choose a new output directory: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temp, ZipFile(archive) as z:
        members = [i for i in z.infolist() if i.filename.lower().endswith((".json", ".jsonl")) and not i.is_dir()]
        if len(members) != 1:
            raise ValueError("Expected one Windows JSON Lines file")
        out = Path(temp, "parts")
        out.mkdir()
        parts = []
        lines = total = 0
        with z.open(members[0]) as stream, ExitStack() as files:
            for lines, original in enumerate(stream, 1):
                if not original.strip():
                    continue
                row = json.loads(original)
                if row.get("SourceName") != "Microsoft-Windows-Sysmon":
                    continue
                if len(original) > PART_BYTES:
                    raise ValueError(f"Record too large at line {lines}")
                if not parts or size + len(original) > PART_BYTES:
                    files.close()
                    name = f"{archive.stem}-sysmon-{len(parts)+1:03}.jsonl"
                    handle = files.enter_context((out / name).open("wb"))
                    parts.append(dict(file=name, records=0, first_original_line=lines))
                    size = 0
                handle.write(original)
                size += len(original)
                parts[-1]["records"] += 1
                parts[-1]["last_original_line"] = lines
                total += 1
        if not total:
            raise ValueError("No Sysmon events")
        with archive.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        manifest = dict(archive=archive.name, sha256=digest, member=members[0].filename, lines=lines,
                        sysmon_records=total, parts=parts)
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        out.rename(destination)
        return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(prepare(args.archive, args.destination)["sysmon_records"])
