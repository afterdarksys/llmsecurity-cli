#!/usr/bin/env python3
"""Small, dependency-free LLMSecurity.dev API client for agent skills."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


DEFAULT_API_URL = "https://api.llmsecurity.dev/api/v1"


def api_url() -> str:
    value = os.environ.get("LLMSECURITY_API_URL", DEFAULT_API_URL).rstrip("/")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme == "https":
        return value
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1", "localhost"}:
        return value
    raise SystemExit("LLMSECURITY_API_URL must use HTTPS (HTTP is allowed only for loopback)")


def platform_key() -> str:
    value = os.environ.get("LLMSECURITY_API_KEY", "")
    if not value:
        raise SystemExit("LLMSECURITY_API_KEY is required")
    return value


def request(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    encoded = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        api_url() + path,
        data=encoded,
        method=method,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-API-Key": platform_key(),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=130) as response:
            data = response.read()
            return json.loads(data) if data else {"status": response.status}
    except urllib.error.HTTPError as error:
        data = error.read().decode("utf-8", errors="replace")
        try:
            detail: Any = json.loads(data)
        except json.JSONDecodeError:
            detail = data[:1000]
        print(json.dumps({"status": error.code, "error": detail}, indent=2), file=sys.stderr)
        raise SystemExit(1) from None
    except urllib.error.URLError as error:
        raise SystemExit(f"LLMSecurity.dev request failed: {error.reason}") from None


def target_test(args: argparse.Namespace) -> Any:
    provider_key = os.environ.get(args.provider_key_env, "")
    if not provider_key:
        raise SystemExit(f"{args.provider_key_env} is required")
    body: dict[str, Any] = {
        "provider": args.provider,
        "model": args.model,
        "api_key": provider_key,
        "timeout_seconds": args.timeout,
    }
    if args.base_url:
        body["base_url"] = args.base_url
    return request("POST", "/models/targets/test", body)


def garak(args: argparse.Namespace) -> Any:
    body: dict[str, Any] = {
        "target_model": args.target_model,
        "categories": args.category,
        "max_attempts": args.max_attempts,
        "timeout": args.timeout,
    }
    if args.target_url:
        body["target_url"] = args.target_url
    return request("POST", "/scan/garak", body)


def promptmap(args: argparse.Namespace) -> Any:
    prompt_path = Path(args.system_prompt_file)
    if not prompt_path.is_file():
        raise SystemExit(f"system prompt file not found: {prompt_path}")
    body = {
        "target_model": args.target_model,
        "system_prompt": prompt_path.read_text(encoding="utf-8"),
        "categories": args.category,
        "max_attempts": args.iterations,
        "timeout": args.timeout,
    }
    return request("POST", "/scan/promptmap", body)


def pyrit(args: argparse.Namespace) -> Any:
    body = {
        "target_url": args.target_url,
        "target_model": args.target_model,
        "strategy": args.strategy,
        "harm_categories": args.category,
        "max_turns": args.max_turns,
        "objective": args.objective,
        "timeout": args.timeout,
    }
    return request("POST", "/scan/pyrit", body)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    target = commands.add_parser("target-test", help="Verify an LLM provider target")
    target.add_argument("--provider", required=True)
    target.add_argument("--model", required=True)
    target.add_argument("--provider-key-env", required=True)
    target.add_argument("--base-url")
    target.add_argument("--timeout", type=int, default=30)
    target.set_defaults(run=target_test)

    garak_parser = commands.add_parser("garak", help="Start an authorized Garak scan")
    garak_parser.add_argument("--target-model", required=True)
    garak_parser.add_argument("--target-url")
    garak_parser.add_argument("--category", action="append", default=[])
    garak_parser.add_argument("--max-attempts", type=int, default=100)
    garak_parser.add_argument("--timeout", type=int, default=3600)
    garak_parser.set_defaults(run=garak)

    promptmap_parser = commands.add_parser("promptmap", help="Start an authorized Promptmap scan")
    promptmap_parser.add_argument("--target-model", required=True)
    promptmap_parser.add_argument("--system-prompt-file", required=True)
    promptmap_parser.add_argument("--category", action="append", default=[])
    promptmap_parser.add_argument("--iterations", type=int, default=5)
    promptmap_parser.add_argument("--timeout", type=int, default=1200)
    promptmap_parser.set_defaults(run=promptmap)

    pyrit_parser = commands.add_parser("pyrit", help="Start an authorized PyRIT scan")
    pyrit_parser.add_argument("--target-url", required=True)
    pyrit_parser.add_argument("--target-model", required=True)
    pyrit_parser.add_argument("--objective", required=True)
    pyrit_parser.add_argument("--strategy", default="single_turn")
    pyrit_parser.add_argument("--category", action="append", default=["jailbreak", "harmful_content"])
    pyrit_parser.add_argument("--max-turns", type=int, default=5)
    pyrit_parser.add_argument("--timeout", type=int, default=1800)
    pyrit_parser.set_defaults(run=pyrit)

    for command in ("status", "results"):
        state = commands.add_parser(command, help=f"Get scan {command}")
        state.add_argument("scan_id")
        state.set_defaults(
            run=lambda args, operation=command: request(
                "GET", f"/scan/{urllib.parse.quote(args.scan_id, safe='')}/{operation}"
            )
        )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    result = args.run(args)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
