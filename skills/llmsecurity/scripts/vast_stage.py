"""Stage a verified local bundle on an existing SSH-accessible Vast.ai instance."""

import argparse
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from model_bundle import MANIFEST, layout, verify


def instance_address(instance):
    rows = json.loads(subprocess.check_output(["vastai", "show", "instances", "--raw"]))
    for row in rows:
        if str(row["id"]) == instance and row["actual_status"] == "running":
            return "root@" + row["ssh_host"], int(row["ssh_port"])
    raise ValueError("instance is not running")


def stage(args):
    root = args.directory.resolve(strict=True)
    fingerprint = verify(root, args.sha256)
    host, port = instance_address(args.instance) if args.instance else (args.host, args.port)
    if (
        not re.fullmatch(r"(?:[a-zA-Z0-9_]+@)?[a-zA-Z0-9][a-zA-Z0-9.-]*", host)
        or not 1 <= port <= 65535
    ):
        raise ValueError("invalid SSH destination")
    remote = "/workspace/llmsecurity-" + secrets.token_hex(8)
    options = ["-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ForwardAgent=no"]
    ssh = ["ssh", *options, "-p", str(port), host]
    subprocess.run([*ssh, f"umask 077 && mkdir {remote}"], check=True)
    # Revalidate the exact file list before sending. No recursive directory transfer.

    files = json.loads((root / MANIFEST).read_bytes())["files"]
    layout(files)
    paths = [root / name for name in [*files, MANIFEST]]
    if any(p.is_symlink() or not p.is_file() for p in paths):
        raise ValueError("bundle changed")
    subprocess.run(
        ["scp", *options, "-P", str(port), *map(str, paths), host + ":" + remote + "/"], check=True
    )
    verifier = Path(__file__).with_name("model_bundle.py").read_bytes()
    subprocess.run(
        [*ssh, f"python3 -I - verify {remote} --sha256 {fingerprint}"], input=verifier, check=True
    )
    print(f"Verified {remote}", flush=True)
    if args.serve:
        subprocess.run(
            [
                *ssh,
                f"HF_HUB_OFFLINE=1 vllm serve {remote} --load-format safetensors --host 127.0.0.1 --port 8000",
            ],
            check=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--sha256", required=True)
    dest = parser.add_mutually_exclusive_group(required=True)
    dest.add_argument("--instance")
    dest.add_argument("--host")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--serve", action="store_true")
    try:
        stage(parser.parse_args())
    except Exception as exc:  # noqa: BLE001 - avoid printing remote details
        sys.exit(
            f"Staging failed ({type(exc).__name__}). Check manifest, SSH host key, instance and remote environment."
        )
