"""Plan, fetch and verify a pinned, flat Hugging Face safetensors bundle."""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

CONFIG = {
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "generation_config.json",
    "vocab.json",
    "merges.txt",
    "tokenizer.model",
    "added_tokens.json",
    "model.safetensors.index.json",
}
WEIGHT = re.compile(r"model(?:-[0-9]{5}-of-[0-9]{5})?\.safetensors")
MANIFEST = "llmsecurity-manifest.json"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class PolicyError(ValueError):
    """Message contains only a fixed local check description."""


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def layout(names):
    weights = {name for name in names if WEIGHT.fullmatch(name)}
    require(
        weights and "config.json" in names and set(names) <= CONFIG | weights, "unsupported layout"
    )
    if "model.safetensors" in weights:
        require(len(weights) == 1 and "model.safetensors.index.json" not in names, "mixed weights")
    else:
        require("model.safetensors.index.json" in names, "missing shard index")
        require(
            weights
            == {
                f"model-{i:05}-of-{len(weights):05}.safetensors" for i in range(1, len(weights) + 1)
            },
            "missing shard",
        )
    return weights


def inspect_local(root):
    """Review a local directory without importing model code or loading tensors."""
    require(root.is_dir() and not root.is_symlink(), "expected a model directory")
    issues = []
    total = 0
    weights = 0

    def flag(file, reason):
        issues.append({"path": str(file.relative_to(root)), "reason": reason})

    def on_error(error):
        raise error

    for directory, dirs, files in os.walk(root, onerror=on_error):
        for name in sorted(dirs):
            entry = Path(directory) / name
            if entry.is_symlink():
                flag(entry, "symlink")
        for name in sorted(files):
            total += 1
            file = Path(directory) / name
            if file.is_symlink() or not file.is_file():
                flag(file, "symlink or special file")
            elif (
                file.suffix.lower()
                in {".py", ".sh", ".dll", ".so", ".exe", ".dylib", ".bat", ".ps1", ".js"}
                or file.stat().st_mode & 0o111
            ):
                flag(file, "executable or code")
            elif file.suffix.lower() in {
                ".bin",
                ".pt",
                ".pth",
                ".pkl",
                ".pickle",
                ".ckpt",
                ".joblib",
            }:
                flag(file, "potential pickle serialization")
            elif file.parent != root or not (
                name in CONFIG or name == MANIFEST or WEIGHT.fullmatch(name)
            ):
                flag(file, "outside supported layout")
            elif WEIGHT.fullmatch(name):
                weights += 1
    if not issues:
        try:
            if (root / MANIFEST).exists():
                verify(root)
            else:
                inspect_files(root, {p.name for p in root.iterdir()})
        except PolicyError as exc:
            flag(root, str(exc))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            flag(root, "invalid model metadata")
    return {
        "files": total,
        "weight_files": weights,
        "findings": issues,
        "decision": "review" if issues else "pass",
    }


def inspect_files(root, names):
    weights = layout(names)
    hashes = {}
    for name in sorted(names):
        file = root / name
        require(not file.is_symlink() and file.is_file() and file.stat().st_size, "invalid file")
        if name in weights:
            with file.open("rb") as stream:
                size = int.from_bytes(stream.read(8), "little")
                require(
                    0 < size <= 16_000_000 and size + 8 < file.stat().st_size,
                    "invalid weights header",
                )
                header = json.loads(stream.read(size))
                require(
                    isinstance(header, dict) and set(header) - {"__metadata__"}, "empty weights"
                )
        elif name in ("config.json", "tokenizer_config.json", "model.safetensors.index.json"):
            require(file.stat().st_size <= 16_000_000, "oversized config")
            cfg = json.loads(file.read_bytes())
            require(
                isinstance(cfg, dict)
                and "auto_map" not in cfg
                and not cfg.get("trust_remote_code"),
                "custom loader or invalid config",
            )
            if name.endswith(".index.json"):
                require(set(cfg["weight_map"].values()) == weights, "shard index mismatch")
        hashes[name] = digest(file)
    return hashes


def verify(root, expected=None):
    manifest = root / MANIFEST
    require(
        not root.is_symlink()
        and not manifest.is_symlink()
        and manifest.is_file()
        and manifest.stat().st_size <= 2_000_000,
        "invalid manifest",
    )
    fingerprint = digest(manifest)
    require(expected is None or expected == fingerprint, "manifest digest mismatch")
    data = json.loads(manifest.read_bytes())
    names = {item.name for item in root.iterdir()} - {MANIFEST}
    require(data["files"] == inspect_files(root, names), "file digest or inventory mismatch")
    return fingerprint


def fetch(args):
    from huggingface_hub import HfApi, hf_hub_download

    token = os.environ.get("HF_TOKEN") or False
    info = HfApi(endpoint="https://huggingface.co", token=token).model_info(
        args.repo, revision=args.revision, files_metadata=True
    )
    require(re.fullmatch("[a-f0-9]{40}", info.sha or ""), "missing revision")
    files = {
        f.rfilename: f
        for f in info.siblings
        if f.rfilename in CONFIG or WEIGHT.fullmatch(f.rfilename)
    }
    weights = layout(files)
    require(all(isinstance(f.size, int) and f.size > 0 for f in files.values()), "missing size")
    total = sum(f.size for f in files.values())
    report = {
        "repo": args.repo,
        "revision": info.sha,
        "bytes": total,
        "files": sorted(files),
        "excluded": len(info.siblings) - len(files),
    }
    if args.action == "plan":
        return report
    require(info.sha == args.revision, "pull requires the exact commit from plan")
    require(total <= args.max_gib * 1024**3, "download exceeds --max-gib")
    root = args.directory
    root.mkdir(mode=0o700)
    try:
        for name, metadata in files.items():
            cached = hf_hub_download(
                args.repo, name, revision=info.sha, token=token, endpoint="https://huggingface.co"
            )
            require(Path(cached).stat().st_size == metadata.size, "size mismatch")
            shutil.copyfile(cached, root / name)
        hashes = inspect_files(root, files)
        for name in weights:
            lfs = files[name].lfs
            if lfs:
                require(lfs.sha256 == hashes[name], "upstream digest mismatch")
        manifest = root / MANIFEST
        manifest.write_text(
            json.dumps({"repo": args.repo, "revision": info.sha, "files": hashes}, sort_keys=True)
        )
        report["manifest_sha256"] = digest(manifest)
        return report
    except BaseException:
        shutil.rmtree(root)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("plan", "pull", "verify", "inspect"):
        sub = commands.add_parser(action)
        if action in ("plan", "pull"):
            sub.add_argument("repo")
            sub.add_argument("--revision", required=action == "pull", default="main")
        if action != "plan":
            sub.add_argument("directory", type=Path)
        if action == "pull":
            sub.add_argument("--max-gib", type=int, default=32)
        if action == "verify":
            sub.add_argument("--sha256")
    args = parser.parse_args()
    if args.action == "inspect":
        result = inspect_local(args.directory)
        print(json.dumps(result, indent=2))
        return int(bool(result["findings"]))
    if args.action == "verify":
        result = {"manifest_sha256": verify(args.directory, args.sha256)}
    else:
        result = fetch(args)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ImportError:
        sys.exit("Install huggingface_hub in the Python 3.11+ environment.")
    except PolicyError as exc:
        sys.exit(f"Model check failed: {exc}")
    except Exception as exc:  # noqa: BLE001 - omit remote error bodies and paths
        sys.exit(
            f"Model operation failed ({type(exc).__name__}). Check access, revision, size, layout and integrity."
        )
