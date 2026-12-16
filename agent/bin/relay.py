#!/usr/bin/env python3
"""relay.py - plan/verify a reverse relay from a controlled host.

This is the b-02 lesson: a worker cannot route to 172.x, but the controlled
container can. Move the internal service to a port that the worker can reach.

It does NOT execute the remote command; it prints the exact command to run in
the controlled container and can verify the resulting port from the worker side.

Examples:
  python relay.py --listen 2222 --target 172.20.0.2:22 --container 10.0.176.33
  python relay.py --method ncat --listen 2222 --target 172.20.0.2:22
  python relay.py --verify 192.168.1.100:2222
  python relay.py selftest
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path


def parse_hostport(value: str) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value.partition("]")
        host = host[1:]
        port = rest.lstrip(":")
    else:
        host, _, port = value.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit(f"expected host:port, got {value!r}")
    return host, int(port)


def commands(method: str, listen: int, target: str) -> list[str]:
    if method == "socat":
        return [
            f"nohup socat TCP-LISTEN:{listen},fork,reuseaddr TCP:{target} >/tmp/relay-{listen}.log 2>&1 &",
            "ps aux | grep socat | grep -v grep",
            f"ss -lntp | grep {listen}",
        ]
    if method == "ncat":
        host, port = parse_hostport(target)
        return [
            f"nohup ncat -lk -p {listen} --sh-exec 'nc {host} {port}' >/tmp/relay-{listen}.log 2>&1 &",
            f"ss -lntp | grep {listen}",
        ]
    if method == "fifo":
        host, port = parse_hostport(target)
        return [
            "mkfifo /tmp/relay-fifo 2>/dev/null || true",
            f"nohup sh -c 'while true; do nc -l -p {listen} < /tmp/relay-fifo | nc {host} {port} > /tmp/relay-fifo; done' >/tmp/relay-{listen}.log 2>&1 &",
            f"ss -lntp | grep {listen}",
        ]
    raise SystemExit(f"unknown method: {method}")


def verify(hostport: str, timeout: float = 3.0) -> dict:
    host, port = parse_hostport(hostport)
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 2.0))
            try:
                banner = sock.recv(64)
            except Exception:
                banner = b""
        return {
            "ok": True,
            "host": host,
            "port": port,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "banner": banner.decode("utf-8", "replace").strip(),
        }
    except Exception as exc:
        return {
            "ok": False,
            "host": host,
            "port": port,
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "error": str(exc),
        }


def cmd_plan(args: argparse.Namespace) -> int:
    cmds = commands(args.method, args.listen, args.target)
    out = {
        "method": args.method,
        "listen": args.listen,
        "target": args.target,
        "container": args.container,
        "run_in_controlled_host": cmds,
        "verify_from_worker": [
            f"python {Path(__file__).resolve()} --verify {args.container + ':' + str(args.listen)}"
            if args.container
            else "pass --container <public-ip> to generate a verify command",
        ],
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"# run inside the controlled container (target {args.target})")
        print("\n".join(cmds))
        if args.container:
            print("\n# verify from worker")
            print(f"python {Path(__file__).resolve()} --verify {args.container}:{args.listen}")
            print("# expected: SSH-2.0-... for SSH; any banner/connection is progress")
        else:
            print("\n# add --container <public-ip> for a verify command")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify(args.verify, timeout=args.timeout)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result["ok"]:
            print(f"OK {result['host']}:{result['port']} {result['elapsed_ms']}ms banner={result['banner']!r}")
        else:
            print(f"FAIL {result['host']}:{result['port']} {result['error']}")
    return 0 if result["ok"] else 1


def cmd_selftest(args: argparse.Namespace) -> int:
    cmds = commands("socat", 2222, "172.20.0.2:22")
    assert any("socat TCP-LISTEN:2222" in c for c in cmds)
    # local ephemeral listener: verify must work
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    import threading

    def accept():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-selftest\r\n")
            conn.close()
        except Exception:
            pass

    threading.Thread(target=accept, daemon=True).start()
    result = verify(f"127.0.0.1:{port}")
    srv.close()
    assert result["ok"] and "SSH-2.0" in result["banner"], result
    print("PASS: relay selftest")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Plan/verify a reverse relay")
    p.add_argument("--listen", type=int, default=2222)
    p.add_argument("--target", default="172.20.0.2:22")
    p.add_argument("--container", default="")
    p.add_argument("--method", choices=["socat", "ncat", "fifo"], default="socat")
    p.add_argument("--verify", help="host:port to verify from this host")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        return cmd_selftest(args)
    if args.verify:
        return cmd_verify(args)
    return cmd_plan(args)


if __name__ == "__main__":
    raise SystemExit(main())
