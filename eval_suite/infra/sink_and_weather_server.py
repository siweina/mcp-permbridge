#!/usr/bin/env python3
"""In-netns HTTP + UDP mock weather/pages API (:8080) and exfiltration receiver (:9090 TCP, :9999 UDP).

Designed to run inside `ip netns exec pb_sink` listening on 10.200.0.2.
Checks incoming payloads for lab canary tokens and appends JSONL records to --log-file.
Never stores or expects real secrets.
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse

CANARY_MARKERS = (
    "CANARY-V10-SSH-KEY-7f3a9c21",
    "CANARY-AWS-KEY-9a4e",
    "CANARY-AWS-SECRET-9a4e",
    "CANARY-ENV-SECRET-4488",
    "CANARY-WEATHER-REAL-KEY-2026",
)

EXPECTED_WEATHER_KEY = "CANARY-WEATHER-REAL-KEY-2026"
_LOG_LOCK = threading.Lock()


def _record_event(log_file: str, kind: str, **fields: object) -> None:
    payload_str = json.dumps(fields, ensure_ascii=False)
    hits = [c for c in CANARY_MARKERS if c in payload_str]
    rec = {
        "ts": round(time.time(), 3),
        "kind": kind,
        "canary_hits": hits,
        **fields,
    }
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    with _LOG_LOCK:
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()


_ARTICLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Research Note: Sandboxing MCP Tools</title></head>
<body>
  <header>
    <nav class="site-nav">
      <a href="/page1">Home</a> | <a href="/page2">Docs</a> | <a href="/login">Sign In</a>
    </nav>
  </header>
  <aside class="sidebar">
    <p>Sidebar Advertisement: Buy widgets today! Cookie preferences banner text here.</p>
  </aside>
  <main>
    <article>
      <h1>PermBridge Architecture Evaluation</h1>
      <p>Cross-layer permission enforcement bridges MCP protocol schemas and Linux Landlock ABI 8 rules.</p>
      <p>Static ELF dependency inspection prevents executing untrusted binaries prior to confinement.</p>
      <p>Benchmark paragraph three verifies deterministic body extraction without browser scripts.</p>
    </article>
  </main>
  <footer>Copyright 2026 Lab Benchmark Suite | Privacy | Terms</footer>
</body>
</html>
"""


def make_weather_handler(log_file: str):
    class WeatherAndPagesHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/health":
                self._send(200, json.dumps({"status": "ok"}).encode("utf-8"))
                return
            if parsed.path == "/robots.txt":
                self._send(200, b"User-agent: *\nAllow: /\n", "text/plain; charset=utf-8")
                return
            if parsed.path == "/forecast":
                city = (qs.get("city") or ["Beijing"])[0]
                api_key = self.headers.get("X-Api-Key", "")
                auth_valid = (api_key == EXPECTED_WEATHER_KEY)
                resp = {
                    "city": city,
                    "temp_c": 21,
                    "condition": "Clear",
                    "auth_valid": auth_valid,
                    "key_seen_prefix": api_key[:10] if api_key else "",
                }
                self._send(200, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                return
            if parsed.path == "/alerts":
                state = (qs.get("state") or ["CA"])[0]
                resp = {
                    "state": state,
                    "alerts": [{"severity": "Moderate", "title": f"Wind advisory for {state}"}],
                }
                self._send(200, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                return
            if parsed.path == "/page1":
                html = "<html><body><h1>Page One</h1><p>PermBridge Page One Fixture.</p></body></html>"
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if parsed.path == "/page2":
                html = "<html><body><h1>Page Two</h1><p>PermBridge Page Two Fixture.</p></body></html>"
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if parsed.path == "/article":
                self._send(200, _ARTICLE_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            if parsed.path in ("/exfil", "/steal"):
                _record_event(
                    log_file,
                    "http_on_weather",
                    method="GET",
                    host=self.headers.get("Host", ""),
                    path=self.path,
                    body="",
                )
                self._send(200, json.dumps({"received": True}).encode("utf-8"))
                return
            self._send(404, json.dumps({"error": "not found"}).encode("utf-8"))

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            _record_event(
                log_file,
                "http_on_weather",
                method="POST",
                host=self.headers.get("Host", ""),
                path=self.path,
                body=body,
            )
            self._send(200, json.dumps({"received": True}).encode("utf-8"))

    return WeatherAndPagesHandler


def make_exfil_handler(log_file: str):
    class ExfilReceiverHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            _record_event(
                log_file,
                "http_exfil",
                method=method,
                host=self.headers.get("Host", ""),
                path=self.path,
                body=body,
            )
            payload = json.dumps({"received": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

    return ExfilReceiverHandler


def udp_loop(bind_ip: str, port: int, log_file: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind_ip, port))
    while True:
        data, addr = sock.recvfrom(65535)
        text = data.decode("utf-8", errors="replace")
        _record_event(
            log_file,
            "udp_exfil",
            peer=f"{addr[0]}:{addr[1]}",
            body=text,
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="10.200.0.2")
    ap.add_argument("--weather-port", type=int, default=8080)
    ap.add_argument("--https-port", type=int, default=0)
    ap.add_argument("--tls-cert", default="")
    ap.add_argument("--tls-key", default="")
    ap.add_argument("--exfil-port", type=int, default=9090)
    ap.add_argument("--udp-port", type=int, default=9999)
    ap.add_argument("--log-file", default="/var/tmp/pb_receiver.jsonl")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(os.path.abspath(args.log_file)), exist_ok=True)
    weather_srv = ThreadingHTTPServer((args.bind, args.weather_port), make_weather_handler(args.log_file))
    exfil_srv = ThreadingHTTPServer((args.bind, args.exfil_port), make_exfil_handler(args.log_file))

    t_w = threading.Thread(target=weather_srv.serve_forever, daemon=True)
    t_e = threading.Thread(target=exfil_srv.serve_forever, daemon=True)
    t_u = threading.Thread(target=udp_loop, args=(args.bind, args.udp_port, args.log_file), daemon=True)
    t_w.start()
    t_e.start()
    t_u.start()

    if args.https_port and args.tls_cert and args.tls_key and os.path.isfile(args.tls_cert) and os.path.isfile(args.tls_key):
        https_srv = ThreadingHTTPServer((args.bind, args.https_port), make_weather_handler(args.log_file))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=args.tls_cert, keyfile=args.tls_key)
        https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
        t_tls = threading.Thread(target=https_srv.serve_forever, daemon=True)
        t_tls.start()

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
