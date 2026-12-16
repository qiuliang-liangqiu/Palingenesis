#!/usr/bin/env python3
"""cred.py - local credential references (no plaintext in board/notes).

This is a small, local credential broker:

  cred://<box>/<name>  ->  value + proto/host/port/user

The value is stored in one JSON file with mode 0600 on POSIX. It is still
plaintext at rest (no KMS), but it keeps secrets out of board/trace/notes and
gives workers a stable reference.

Examples:
  python cred.py add --name ssh-admin --value 'Pr0d#...' --proto ssh --host 10.0.0.1 --port 2222 --user admin
  python cred.py list
  python cred.py resolve cred://g-01/ssh-admin
  python cred.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def resolve_db(raw: str | None) -> Path:
    if raw:
        p = Path(raw).expanduser()
    else:
        env = os.environ.get("PI_CRED_DB", "").strip()
        if env:
            p = Path(env).expanduser()
        else:
            box = (os.environ.get("TEAM_BOX_DIR") or os.environ.get("PI_BOX_DIR") or "").strip()
            if box:
                p = Path(box).expanduser() / "credentials.json"
            else:
                p = Path.cwd() / ".pi-creds" / "credentials.json"
    return p if p.suffix.lower() == ".json" else p / "credentials.json"


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": 1, "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"cred: cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"cred: {path} is not an object")
    data.setdefault("version", 1)
    data.setdefault("entries", [])
    return data


def save(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(temp, 0o600)
    os.replace(temp, path)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def box_code() -> str:
    code = (os.environ.get("PI_BOX_CODE") or "").strip()
    if code:
        return code
    box = (os.environ.get("TEAM_BOX_DIR") or os.environ.get("PI_BOX_DIR") or "").strip()
    return Path(box).name if box else "local"


def default_ref(name: str) -> str:
    return f"cred://{box_code()}/{name}"


def find(data: dict[str, Any], ref: str) -> dict[str, Any] | None:
    for item in data.get("entries", []):
        if str(item.get("ref")) == ref:
            return item
    return None


def cmd_add(args: argparse.Namespace, path: Path) -> int:
    data = load(path)
    name = args.name.strip()
    if not name:
        raise SystemExit("cred: --name is required")
    ref = (args.ref or default_ref(name)).strip()
    if not ref.startswith("cred://"):
        ref = default_ref(ref)
    existing = find(data, ref)
    if existing and not args.update:
        raise SystemExit(f"cred: {ref} exists; use --update")
    entry = {
        "ref": ref,
        "name": name,
        "value": args.value,
        "proto": args.proto,
        "host": args.host,
        "port": args.port,
        "user": args.user,
        "created_at": existing.get("created_at") if existing else now_iso(),
        "updated_at": now_iso(),
    }
    if existing:
        existing.update(entry)
    else:
        data["entries"].append(entry)
    save(path, data)
    if args.json:
        print(json.dumps({**entry, "value": "***"}, ensure_ascii=False, indent=2))
    else:
        print(f"added {ref} ({args.proto or '-'} {args.user or '-'}@{args.host or '-'}:{args.port or '-'})")
    return 0


def mask(value: str) -> str:
    value = str(value or "")
    if len(value) <= 4:
        return "***"
    return value[:2] + "***" + value[-2:]


def cmd_list(args: argparse.Namespace, path: Path) -> int:
    data = load(path)
    rows = data.get("entries", [])
    if args.proto:
        rows = [r for r in rows if r.get("proto") == args.proto]
    if args.host:
        rows = [r for r in rows if args.host in str(r.get("host") or "")]
    if args.json:
        out = []
        for item in rows:
            copy = dict(item)
            if not args.show:
                copy["value"] = mask(copy.get("value", ""))
            out.append(copy)
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for item in rows:
            print(
                f"{item.get('ref'):42} {item.get('proto') or '-':6} "
                f"{item.get('user') or '-':12}@{item.get('host') or '-':18}:{str(item.get('port') or '-'):6} "
                f"{'***' if not args.show else item.get('value', '')}"
            )
    return 0


def cmd_resolve(args: argparse.Namespace, path: Path) -> int:
    data = load(path)
    entry = find(data, args.ref)
    if not entry:
        raise SystemExit(f"cred: not found: {args.ref}")
    if args.json:
        print(json.dumps(entry, ensure_ascii=False, indent=2))
    elif args.value_only:
        print(entry.get("value", ""))
    else:
        print(f"{entry.get('ref')} {entry.get('proto') or '-'} {entry.get('user') or '-'}@{entry.get('host') or '-'}:{entry.get('port') or '-'}")
        print(entry.get("value", ""))
    return 0


def cmd_delete(args: argparse.Namespace, path: Path) -> int:
    data = load(path)
    before = len(data.get("entries", []))
    data["entries"] = [r for r in data.get("entries", []) if r.get("ref") != args.ref]
    if len(data["entries"]) == before:
        raise SystemExit(f"cred: not found: {args.ref}")
    save(path, data)
    print(f"deleted {args.ref}")
    return 0


def _entry(path: Path, ref: str) -> dict[str, Any]:
    data = load(path)
    entry = find(data, ref)
    if not entry:
        raise SystemExit(f"cred: not found: {ref}")
    return entry


def cmd_http(args: argparse.Namespace, path: Path) -> int:
    try:
        import requests
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"cred: requests is not installed: {exc}") from exc
    entry = _entry(path, args.ref)
    value = str(entry.get("value") or "")
    user = args.user or str(entry.get("user") or "")
    headers = dict(args.header or [])
    kwargs: dict[str, Any] = {
        "timeout": args.timeout,
        "allow_redirects": not args.no_follow,
        "verify": not args.insecure,
    }
    if args.proxy:
        kwargs["proxies"] = {"http": args.proxy, "https": args.proxy}
    auth = args.auth
    if auth == "basic":
        kwargs["auth"] = (user, value)
    elif auth == "bearer":
        headers["Authorization"] = f"Bearer {value}"
    elif auth == "header":
        if not args.header_name:
            raise SystemExit("cred: --header-name is required for --auth header")
        headers[args.header_name] = value
    elif auth in ("form", "json"):
        fields = {args.user_field: user, args.pass_field: value}
        if auth == "form":
            kwargs["data"] = {**fields, **dict(args.field or [])}
        else:
            kwargs["json"] = {**fields, **dict(args.field or [])}
    else:
        raise SystemExit(f"cred: unknown auth mode: {auth}")
    kwargs["headers"] = {**headers, **dict(args.header or [])}
    try:
        resp = requests.request(args.method, args.url, **kwargs)
        body = resp.content[:args.max_body]
        text = body.decode("utf-8", "replace")
        if args.json:
            print(json.dumps({"status": resp.status_code, "url": resp.url, "len": len(resp.content), "body_preview": text[:2000]}, ensure_ascii=False, indent=2))
        else:
            print(f"{args.method} {args.url} -> {resp.status_code} ({len(resp.content)} bytes) ref={args.ref} auth={auth}")
            print(text[:2000])
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"cred http: {exc}", file=sys.stderr)
        return 2


def cmd_ssh(args: argparse.Namespace, path: Path) -> int:
    try:
        import paramiko
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"cred: paramiko is not installed: {exc}") from exc
    entry = _entry(path, args.ref)
    host = args.host or str(entry.get("host") or "")
    port = int(args.port or entry.get("port") or 22)
    user = args.user or str(entry.get("user") or "")
    if not host or not user:
        raise SystemExit("cred: host/user required (ref or flags)")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=str(entry.get("value") or ""), timeout=args.timeout, banner_timeout=args.timeout, auth_timeout=args.timeout)
        stdin, stdout, stderr = client.exec_command(args.command, timeout=args.command_timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        if args.json:
            print(json.dumps({"host": host, "port": port, "user": user, "stdout": out, "stderr": err, "ref": args.ref}, ensure_ascii=False, indent=2))
        else:
            print(f"ssh {user}@{host}:{port} ref={args.ref}")
            if out:
                print(out, end="" if out.endswith(chr(10)) else chr(10))
            if err:
                print(err, file=sys.stderr, end="" if err.endswith(chr(10)) else chr(10))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"cred ssh: {exc}", file=sys.stderr)
        return 2
    finally:
        client.close()


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="cred-selftest-"))
    try:
        path = root / "credentials.json"
        data = load(path)
        entry = {
            "ref": "cred://g-01/ssh-admin",
            "name": "ssh-admin",
            "value": "Pr0d#Secret",
            "proto": "ssh",
            "host": "10.0.0.1",
            "port": 2222,
            "user": "admin",
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }
        data["entries"].append(entry)
        save(path, data)
        loaded = load(path)
        assert find(loaded, "cred://g-01/ssh-admin")
        assert oct(path.stat().st_mode & 0o777) == "0o600" or os.name == "nt"
        print("PASS: cred selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Local credential references")
    p.add_argument("--db", help="credentials.json path (default: PI_CRED_DB / TEAM_BOX_DIR)")
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add")
    add.add_argument("--name", required=True)
    add.add_argument("--value", required=True)
    add.add_argument("--ref")
    add.add_argument("--proto", default="")
    add.add_argument("--host", default="")
    add.add_argument("--port", default="")
    add.add_argument("--user", default="")
    add.add_argument("--update", action="store_true")
    lst = sub.add_parser("list")
    lst.add_argument("--proto")
    lst.add_argument("--host")
    lst.add_argument("--show", action="store_true")
    res = sub.add_parser("resolve")
    res.add_argument("ref")
    res.add_argument("--value-only", action="store_true")
    delete = sub.add_parser("delete")
    delete.add_argument("ref")
    http = sub.add_parser("http")
    http.add_argument("--ref", required=True)
    http.add_argument("--url", required=True)
    http.add_argument("--method", default="GET")
    http.add_argument("--auth", choices=["basic", "bearer", "header", "form", "json"], default="basic")
    http.add_argument("--user")
    http.add_argument("--header", action="append", default=[])
    http.add_argument("--header-name")
    http.add_argument("--user-field", default="username")
    http.add_argument("--pass-field", default="password")
    http.add_argument("--field", action="append", default=[])
    http.add_argument("--timeout", type=float, default=15)
    http.add_argument("--no-follow", action="store_true")
    http.add_argument("--insecure", action="store_true")
    http.add_argument("--proxy")
    http.add_argument("--max-body", type=int, default=200000)
    ssh = sub.add_parser("ssh")
    ssh.add_argument("--ref", required=True)
    ssh.add_argument("--host")
    ssh.add_argument("--port", type=int)
    ssh.add_argument("--user")
    ssh.add_argument("--command", required=True)
    ssh.add_argument("--timeout", type=float, default=10)
    ssh.add_argument("--command-timeout", type=float, default=20)
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        return cmd_selftest(args)
    path = resolve_db(args.db)
    if args.command == "add":
        return cmd_add(args, path)
    if args.command == "list":
        return cmd_list(args, path)
    if args.command == "resolve":
        return cmd_resolve(args, path)
    if args.command == "delete":
        return cmd_delete(args, path)
    if args.command == "http":
        return cmd_http(args, path)
    if args.command == "ssh":
        return cmd_ssh(args, path)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
