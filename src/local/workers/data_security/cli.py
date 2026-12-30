"""Command-line entry point for Phase 3 RAG source scanning."""

from __future__ import annotations

import argparse
import json

from .inventory import inventory
from .rag import scan_rag_source


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="llmsecurity-data")
    parser.add_argument(
        "path", nargs="?", default=".", help="document or directory to scan before indexing"
    )
    parser.add_argument("--summary", action="store_true", help="return counts only")
    parser.add_argument("--export", help="copy unflagged text to a new directory and return counts")
    args = parser.parse_args(argv)
    if args.summary or args.export is not None:
        try:
            report = inventory(args.path, args.export)
        except (OSError, ValueError):
            parser.error(
                "cannot scan or export. Check input and use a new output directory outside the source"
            )
        print(json.dumps(report, sort_keys=True))
        if report["errors"] or not report["scanned"]:
            return 2
        return int(bool(report["flagged"] or report["skipped"]))
    result = scan_rag_source(args.path)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["safe"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
