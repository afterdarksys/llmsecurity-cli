"""Metadata-only document inventory and optional filtered local export."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .rag import IGNORED_DIRECTORIES, MAX_DOCUMENT_BYTES, SUPPORTED_EXTENSIONS, _scan_bytes


def inventory(path: str, export: str | None = None) -> dict:
    source = Path(path).expanduser()
    if source.is_symlink() or not (source.is_file() or source.is_dir()):
        raise ValueError("expected a document or directory")
    source = source.resolve()
    destination = None
    if export is not None:
        output = Path(export).expanduser()
        if output.is_symlink() or output.exists() or source in output.resolve().parents:
            raise ValueError("use a new directory outside the source")
        output.mkdir(mode=0o700)
        destination = output.resolve()

    groups = {"personal": 0, "credentials": 0, "instructions": 0}
    discovered = scanned = flagged = skipped = errors = exported = 0

    def walk_error(_):
        nonlocal errors
        errors += 1

    def files():
        if source.is_file():
            yield source
            return
        for root, dirs, names in os.walk(source, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRECTORIES)
            for name in sorted(names):
                yield Path(root) / name

    for file in files():
        discovered += 1
        try:
            if file.suffix.lower() not in SUPPORTED_EXTENSIONS or not stat.S_ISREG(
                file.lstat().st_mode
            ):
                skipped += 1
                continue
            fd = os.open(
                file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("invalid source")
                raw = stream.read(MAX_DOCUMENT_BYTES + 1)
            findings, _ = _scan_bytes(raw, "")
        except (OSError, ValueError):
            errors += 1
            continue
        scanned += 1
        if findings:
            flagged += 1
            categories = set()
            for finding in findings:
                if finding.id.startswith("rag_pii_"):
                    categories.add("personal")
                elif finding.id.startswith("rag_secret_"):
                    categories.add("credentials")
                else:
                    categories.add("instructions")
            for category in categories:
                groups[category] += 1
        elif destination:
            # Write exactly the bytes inspected. Never copy source names or permissions.
            with (destination / f"document-{scanned:06d}.txt").open("xb") as out:
                out.write(raw)
            exported += 1

    return {
        "kind": "data_inventory_v1",
        "mode": "export" if destination else "scan",
        "discovered": discovered,
        "scanned": scanned,
        "skipped": skipped,
        "errors": errors,
        "flagged": flagged,
        "categories": groups,
        "exported": exported,
        "withheld": flagged if destination else 0,
    }
