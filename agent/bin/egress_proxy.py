#!/usr/bin/env python3
"""Local bounded HTTP(S) proxy for workers (optional stronger egress guard).

Usage (usually started by tbench_adapter.py when TBENCH_EGRESS_PROXY=1):
    python3 bin/egress_proxy.py --host 127.0.0.1 --port 18999

- Forwards HTTP requests and CONNECT tunnels.
- Maps target host/IP to a box using /work/teams/*/CURRENT-TARGET.txt when
  possible; enforces per-box request/window/rate budgets and logs host/path/
  status/bytes (never query/cookie/body) to /work/egress-proxy.jsonl.
- Returns HTTP 429 when a box budget is exhausted.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import select
import socket
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WORK = Path(os.environ.get("TBENCH_WORK_DIR") or "/work")
LEDGER = WORK / "egress-proxy.jsonl"
DEFAULT_MAX_REQUESTS = int(os.environ.get("TBENCH_PROXY_MAX_REQUESTS") or 2000)
DEFAULT_MAX_SECONDS = float(os.environ.get("TBENCH_PROXY_MAX_SECONDS") or 300.0)
DEFAULT_RATE = float(os.environ.get("TBENCH_PROXY_RATE") or 20.0)
_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, str]] = {}


def _lookup_box(host: str) -> str:
    now = time.time()
    with _LOCK:
        hit = _CACHE.get(host)
        if hit and now - hit[0] < 5:
            return hit[1]
    box = ""
    teams = WORK / "teams"
    try:
        for d in teams.iterdir():
            if not d.is_dir():
                continue
            try:
                txt = (d / "CURRENT-TARGET.txt").read_text(encoding="utf-8", errors="replace")
                if host and (host in txt):
                    box = d.name
                    break
            except Exception:
                continue
    except Exception:
        pass
    with _LOCK:
        _CACHE[host] = (now, box)
    return box


def _budget_file(box: str) -> Path:
    if box:
        return WORK / "teams" / box / "proxy_budget.json"
    return WORK / "proxy_global_budget.json"


def _check_budget(box: str, host: str, path: str, method: str) -> int:
    now = time.time()
    bf = _budget_file(box)
    with _LOCK:
        try:
            st = json.loads(bf.read_text(encoding="utf-8"))
        except Exception:
            st = {}
        first = float(st.get("first_ts") or now)
        total = int(st.get("total") or 0)
        win_start = float(st.get("window_start") or now)
        win_count = int(st.get("window_count") or 0)
        if now - win_start >= 60:
            win_start, win_count = now, 0
        blocked = False
        if total >= max(1, DEFAULT_MAX_REQUESTS):
            blocked = True
        elif now - first >= max(1.0, DEFAULT_MAX_SECONDS):
            blocked = True
        elif DEFAULT_RATE > 0 and win_count >= max(1, int(DEFAULT_RATE * 60)):
            blocked = True
        if blocked:
            status = 429
        else:
            total += 1
            win_count += 1
            st = {
                "first_ts": first, "total": total, "window_start": win_start,
                "window_count": win_count, "last_ts": now, "last_host": host,
                "last_path": path, "last_status": 0,
                "max_requests": DEFAULT_MAX_REQUESTS,
                "max_seconds": DEFAULT_MAX_SECONDS, "rate": DEFAULT_RATE,
            }
            status = 0
        try:
            bf.parent.mkdir(parents=True, exist_ok=True)
            tmp = bf.with_name(f".{bf.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(st, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, bf)
        except Exception:
            pass
    return status


def _log(box: str, host: str, path: str, method: str, status: int, nbytes: int) -> None:
    rec = {"ts": time.time(), "box": box, "host": host, "path": path[:200], "method": method,
           "status": status, "bytes": nbytes}
    try:
        with LEDGER.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _relay(a: socket.socket, b: socket.socket) -> None:
    socks = [a, b]
    try:
        while True:
            r, _, _ = select.select(socks, [], [], 30)
            if not r:
                continue
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                other = b if s is a else a
                other.sendall(data)
    except Exception:
        return


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _host_path(self):
        parsed = urllib.parse.urlsplit(self.path)
        host = parsed.hostname or ""
        try:
            port = parsed.port or 80
        except Exception:
            port = 80
        path = parsed.path or "/"
        return parsed, host, port, path

    def do_CONNECT(self) -> None:  # noqa: N802
        host, _, port_s = self.path.partition(":")
        try:
            port = int(port_s or 443)
        except Exception:
            port = 443
        box = _lookup_box(host)
        blocked = _check_budget(box, host, self.path, "CONNECT")
        if blocked:
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            _log(box, host, self.path, "CONNECT", 429, 0)
            return
        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except Exception:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            _log(box, host, self.path, "CONNECT", 502, 0)
            return
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        _log(box, host, self.path, "CONNECT", 200, 0)
        client = self.connection
        try:
            _relay(client, upstream)
        finally:
            try:
                upstream.close()
            except Exception:
                pass

    def _forward(self) -> None:
        parsed, host, port, path = self._host_path()
        if parsed.scheme not in ("http", "https") or not host:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        box = _lookup_box(host)
        blocked = _check_budget(box, host, path, self.command)
        if blocked:
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            _log(box, host, path, self.command, 429, 0)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for k, v in self.headers.items():
            if k.lower() in ("proxy-connection", "connection", "keep-alive", "transfer-encoding", "host"):
                continue
            headers[k] = v
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        status = 502
        data = b""
        try:
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=20)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=20)
            conn.request(self.command, target, body=body, headers={**headers, "Host": host})
            resp = conn.getresponse()
            data = resp.read()
            status = int(resp.status)
            self.send_response(status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            conn.close()
        except Exception:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()
            status = 502
        finally:
            _log(box, host, path, self.command, status, len(data))
            self.close_connection = True

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_PATCH = _forward
    do_DELETE = _forward
    do_HEAD = _forward
    do_OPTIONS = _forward


class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("TBENCH_EGRESS_PROXY_PORT") or 18999))
    a = ap.parse_args()
    srv = ReuseServer((a.host, a.port), ProxyHandler)
    print(f"[egress-proxy] listening http://{a.host}:{a.port} ledger={LEDGER}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
