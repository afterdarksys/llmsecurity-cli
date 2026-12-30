"""Loopback-only text policy proxy and self-contained demonstration."""

import argparse
import http.client
import json
import math
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from workers.data_security.rag import _scan_bytes

CHAT = "/v1/chat/completions"
MESSAGES = "/v1/messages"
RESPONSES = "/v1/responses"
LIMIT = 65536


def require(value):
    if not value:
        raise ValueError("invalid request or configuration")


def endpoint(url):
    target = urlsplit(url)
    require(target.hostname and not target.username and not target.password)
    require(not target.query and not target.fragment and not re.search(r"[\s\\]", url))
    require(
        target.scheme == "https"
        or (target.scheme == "http" and target.hostname in {"127.0.0.1", "::1"})
    )
    require(target.port != 0)
    require(target.path.endswith(("/chat/completions", "/messages", "/responses")))
    return target


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def inspect_request(route, obj, model):
    require(isinstance(obj, dict) and obj.get("model") == model)
    fields = {"model", "temperature", "stream", "top_p"}
    if route == RESPONSES:
        fields |= {"input", "instructions", "max_output_tokens"}
        texts = [obj["input"], obj.get("instructions", "")]
    else:
        fields |= {"messages", "max_tokens"}
        messages = obj["messages"]
        require(isinstance(messages, list) and 1 <= len(messages) <= 128)
        roles = {"user", "assistant"}
        texts = []
        if route == MESSAGES:
            fields.add("system")
            require("max_tokens" in obj)
            texts.append(obj.get("system", ""))
        else:
            roles |= {"system", "developer"}
            fields.add("max_completion_tokens")
        for msg in messages:
            require(
                isinstance(msg, dict)
                and set(msg) == {"role", "content"}
                and msg["role"] in roles
            )
            texts.append(msg["content"])
    require(set(obj) <= fields and type(obj.get("stream", False)) is bool)
    for key in ("temperature", "top_p"):
        if key in obj:
            require(type(obj[key]) in (float, int) and math.isfinite(obj[key]))
    for key in ("max_tokens", "max_output_tokens", "max_completion_tokens"):
        if key in obj:
            require(type(obj[key]) is int and 0 < obj[key] <= 32768)
    require(all(isinstance(t, str) and "\0" not in t for t in texts))
    reasons = set()
    for text in texts:
        findings, _ = _scan_bytes(text.encode(), "")
        reasons.update(f.id for f in findings)
        if re.search(r"\b(?:sk-|hf_|ghp_)[A-Za-z0-9_-]{16,}", text):
            reasons.add("provider_credential")
    return sorted(reasons)


class LocalHandler(BaseHTTPRequestHandler):
    timeout = 15

    def log_message(self, *args):
        pass

    def reply(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class PolicyHandler(LocalHandler):
    def do_POST(self):
        server = self.server
        started = time.monotonic()
        if self.headers.get("Origin") or self.headers.get("Host") not in (
            f"127.0.0.1:{server.server_port}",
            f"localhost:{server.server_port}",
        ):
            return self.reply(403, {"error": "local clients only"})
        if self.path != server.route:
            return self.reply(404, {"error": "route not configured"})
        token = (
            self.headers.get("x-api-key", "")
            if self.path == MESSAGES
            else self.headers.get("Authorization", "")
        )
        expected = server.token if self.path == MESSAGES else "Bearer " + server.token
        if not secrets.compare_digest(token.encode(), expected.encode()):
            return self.reply(401, {"error": "local token required"})
        try:
            require(self.headers.get_content_type() == "application/json")
            require(
                not self.headers.get("Transfer-Encoding")
                and not self.headers.get("Content-Encoding")
            )
            lengths = self.headers.get_all("Content-Length", [])
            require(len(lengths) == 1 and 0 < int(lengths[0]) <= LIMIT)
            raw = self.rfile.read(int(lengths[0]))
            require(len(raw) == int(lengths[0]))
            obj = json.loads(raw.decode(), object_pairs_hook=unique)
            reasons = inspect_request(self.path, obj, server.model)
            body = json.dumps(obj, allow_nan=False).encode()
        except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
            return self.reply(
                400,
                {
                    "error": "Expected supported text fields and configured model, up to 64 KiB"
                },
            )
        event = {
            "route": self.path,
            "decision": "block" if reasons else "allow",
            "detectors": reasons,
            "check_ms": round((time.monotonic() - started) * 1000, 2),
        }
        if server.audit:
            print(json.dumps(event), file=sys.stderr, flush=True)
        if reasons:
            return self.reply(403, {"error": "blocked locally", "detectors": reasons})
        target = server.target
        headers = {"Content-Type": "application/json"}
        if self.path == MESSAGES:
            headers["anthropic-version"] = "2023-06-01"
        if server.key:
            if self.path == MESSAGES:
                headers["x-api-key"] = server.key
            else:
                headers["Authorization"] = "Bearer " + server.key
        transport = (
            http.client.HTTPSConnection
            if target.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = transport(target.hostname, target.port, timeout=90)
        sent = False
        try:
            conn.request("POST", target.path, body, headers)
            upstream = conn.getresponse()
            if not 200 <= upstream.status < 300:
                status = upstream.status if 400 <= upstream.status <= 599 else 502
                return self.reply(status, {"error": "upstream request failed"})
            kind = upstream.headers.get_content_type()
            if kind not in ("application/json", "text/event-stream"):
                return self.reply(502, {"error": "unexpected response type"})
            self.send_response(upstream.status)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            sent = True
            while chunk := upstream.read1(16384):
                self.wfile.write(chunk)
        except (OSError, http.client.HTTPException):
            if not sent:
                self.reply(502, {"error": "upstream unavailable"})
        finally:
            conn.close()


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        print("Request interrupted", file=sys.stderr)


def proxy(url, model, token, key=None, port=0, audit=False):
    target = endpoint(url)
    require(
        isinstance(token, str) and token.isascii() and len(token) >= 24 and token != key
    )
    require(re.fullmatch(r"[A-Za-z0-9_./:-]{1,200}", model))
    server = Server(("127.0.0.1", port), PolicyHandler)
    server.route = (
        MESSAGES
        if target.path.endswith("/messages")
        else RESPONSES
        if target.path.endswith("/responses")
        else CHAT
    )
    server.target, server.token, server.key, server.model, server.audit = (
        target,
        token,
        key,
        model,
        audit,
    )
    return server


def demo():
    received = []

    class Fixture(LocalHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append(body)
            self.reply(200, {"fixture": True})

    token = secrets.token_hex(24)
    with (
        Server(("127.0.0.1", 0), Fixture) as mock,
        proxy(f"http://127.0.0.1:{mock.server_port}" + CHAT, "demo", token) as gate,
    ):
        for item in (mock, gate):
            threading.Thread(target=item.serve_forever, daemon=True).start()
        results = []
        for label, text in [
            ("public", "Summarize a public FAQ."),
            ("personal", "Email demo@example.org"),
            ("credential", "api_key=synthetic_demo_value_1234"),
        ]:
            client = http.client.HTTPConnection(
                "127.0.0.1", gate.server_port, timeout=5
            )
            before = len(received)
            payload = {"model": "demo", "messages": [{"role": "user", "content": text}]}
            client.request(
                "POST",
                CHAT,
                json.dumps(payload),
                {
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                },
            )
            response = client.getresponse()
            data = json.loads(response.read())
            results.append(
                {
                    "case": label,
                    "status": response.status,
                    "reached_upstream": len(received) > before,
                    "detectors": data.get("detectors", []),
                }
            )
            client.close()
        gate.shutdown()
        mock.shutdown()
    passed = (
        [r["status"] for r in results] == [200, 403, 403]
        and [r["reached_upstream"] for r in results] == [True, False, False]
        and len(received) == 1
    )
    print(
        json.dumps(
            {
                "upstream": "local test server, no model",
                "cases": results,
                "upstream_requests": len(received),
                "passed": passed,
            },
            indent=2,
        )
    )
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["demo", "serve"])
    parser.add_argument("--upstream")
    parser.add_argument("--model")
    parser.add_argument("--port", type=int, default=9460)
    parser.add_argument("--key-env")
    args = parser.parse_args()
    if args.mode == "demo":
        return demo()
    try:
        require(args.upstream and args.model and 1 <= args.port <= 65535)
        key = os.environ.get(args.key_env) if args.key_env else None
        require(not args.key_env or key)
        with proxy(
            args.upstream,
            args.model,
            os.environ.get("LLMSEC_PROXY_TOKEN"),
            key,
            args.port,
            True,
        ) as server:
            print(
                f"Listening on http://127.0.0.1:{args.port}{server.route} (text input checks only)",
                file=sys.stderr,
                flush=True,
            )
            server.serve_forever()
    except (ValueError, OSError):
        parser.error(
            "Check URL, model, port, key variable and a distinct LLMSEC_PROXY_TOKEN of at least 24 ASCII characters"
        )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
