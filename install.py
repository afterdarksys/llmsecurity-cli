"""Offline LLMSecurity skill installer. Run with Python 3.11 or newer."""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "skills"
REGISTRY = ROOT / "registry.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory(folder):
    require(
        folder.is_dir() and not folder.is_symlink(), f"Invalid skill directory {folder}"
    )
    result = {}

    def fail(error):
        raise error

    for parent, dirs, files in os.walk(folder, onerror=fail):
        for name in dirs + files:
            path = Path(parent) / name
            require(not path.is_symlink(), f"Symlink rejected in {folder.name}")
            if name in files:
                require(path.is_file(), "Unsupported special file")
                # Python bytecode is never distributed. Unexpected code fails verification.
                relative = path.relative_to(folder).as_posix()
                result[relative] = digest(path.read_bytes())
    return result


def catalog():
    raw = REGISTRY.read_bytes()
    lock = ROOT / "skills.lock.json"
    if lock.exists():
        pin = json.loads(lock.read_bytes())
        require(pin["registry_sha256"] == digest(raw), "Release pin mismatch")
    data = json.loads(raw)
    require(data["schema"] == 1, "Unsupported registry version")
    records = data["skills"]
    require(
        records and all(re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", n) for n in records),
        "Invalid skill names",
    )
    require(
        not SOURCE.is_symlink() and {p.name for p in SOURCE.iterdir()} == set(records),
        "Unexpected or missing skill",
    )
    for name, record in records.items():
        require(
            inventory(SOURCE / name) == record["files"], f"Bundle mismatch for {name}"
        )
    return data


def install(names, data, dest, update):
    dest = dest.expanduser()
    require(not dest.is_symlink(), "Destination cannot be a symlink")
    dest = dest.resolve()
    require(not dest.is_relative_to(SOURCE), "Destination inside source")
    dest.mkdir(parents=True, exist_ok=True)
    state = dest / ".llmsecurity"
    require(not state.is_symlink(), "Unsafe metadata directory")
    state.mkdir(mode=0o700, exist_ok=True)
    plan = []
    for name in names:
        target = dest / name
        receipt = state / (name + ".json")
        require(
            not target.is_symlink() and not receipt.is_symlink(),
            "Symlink at destination",
        )
        if update:
            require(
                target.is_dir() and receipt.is_file(),
                f"Unmanaged or missing skill {name}",
            )
            prior = json.loads(receipt.read_bytes())
            require(
                inventory(target) == prior["files"],
                f"Local changes in {name}, update stopped",
            )
            if (
                prior["files"] == data["skills"][name]["files"]
                and prior["version"] == data["version"]
            ):
                print(f"Current {name}")
                continue
        else:
            require(
                not target.exists() and not receipt.exists(),
                f"Already installed or unmanaged: {name}",
            )
        plan.append((name, target, receipt))

    for name, target, receipt in plan:
        with tempfile.TemporaryDirectory(dir=state) as work:
            staged = Path(work) / name
            shutil.copytree(SOURCE / name, staged, symlinks=True)
            files = data["skills"][name]["files"]
            require(inventory(staged) == files, "Staged content mismatch")
            pending = Path(work) / "receipt.json"
            pending.write_text(
                json.dumps({"files": files, "version": data["version"]}, sort_keys=True)
            )
            if update:
                backup = Path(tempfile.mkdtemp(prefix=name + "-", dir=state))
                shutil.copyfile(receipt, backup / "receipt.json")
                shutil.make_archive(str(backup / "previous"), "zip", root_dir=target)
                target.rename(Path(work) / "previous")
            try:
                staged.rename(target)
                pending.replace(receipt)
            except OSError:
                if not staged.exists():
                    target.rename(staged)
                if update:
                    (Path(work) / "previous").rename(target)
                raise
            print(f"Installed {name} {data['version']} at {target}")
            if update:
                print(f"Backup {backup}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=["list", "search", "install", "update", "verify"]
    )
    parser.add_argument("name", nargs="?")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--dir", type=Path)
    args = parser.parse_args()
    data = catalog()
    records = data["skills"]
    if args.command in ("list", "search"):
        require(args.command == "list" or args.name, "Supply a search term")
        for name, record in records.items():
            text = name + "  " + record["description"]
            if not args.name or args.name.casefold() in text.casefold():
                print(text)
        return
    if args.command == "verify" and not args.dir:
        require(not args.name or args.name in records, "Unknown skill")
        print(f"Verified {len(records)} bundled skills at {data['version']}")
        return
    require(args.dir is not None, "Choose --dir for installed skills")
    require(args.all != bool(args.name), "Choose a name or --all")
    names = list(records) if args.all else [args.name]
    require(all(name in records for name in names), "Unknown skill")
    if args.command == "verify":
        for name in names:
            require(
                inventory(args.dir.expanduser() / name) == records[name]["files"],
                f"Mismatch for {name}",
            )
            print(f"Verified {name}")
    else:
        install(names, data, args.dir, args.command == "update")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(f"Skill operation failed: {exc}")
