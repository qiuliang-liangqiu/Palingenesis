#!/usr/bin/env python3
"""oracle_combo.py - generic black-box scoring-oracle combo search.

A scoring oracle often is not a union of rules: two inputs that each score 0.4
can score 0.6 together (e3-04). This tool tests singles, pairs, and optionally
triples, with configurable request body/response fields.

Default request is JSON {"code": "<expr>", ...}; default response fields are
bypass_score / status / triggered_rules / flag. All can be changed.

Examples:
  python oracle_combo.py --url http://host/check --template code_template.txt --tokens tokens.txt
  python oracle_combo.py --url http://host/api --body-mode form --body-field payload \
    --token a --token b --score-field score --pass-score 0.6
  python oracle_combo.py --url ... --combos 1,2,3 --max-probes 200 --json
  python oracle_combo.py selftest   # local mock, no network
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

try:
    import requests
except Exception as exc:  # pragma: no cover
    requests = None
    _REQUESTS_ERROR = exc

UA = "oracle-combo/2.0"
FLAG_RE = re.compile(r"(?i)\b(?:flag|ctf|BaseCTF|DASCTF|CTF2)\{[^}\n]{1,200}\}")


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def parse_headers(values: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in values or []:
        if ":" not in raw:
            raise SystemExit(f"invalid header: {raw}")
        k, v = raw.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def parse_cookies(values: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in values or []:
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def get_path(obj: Any, path: str) -> Any:
    if not path:
        return None
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def expr(tokens: list[str]) -> str:
    return " + ".join(repr(t) for t in tokens)


def render_body(template: str, tokens: list[str], mode: str, field: str, extra: dict[str, str]) -> tuple[Any, str | None]:
    code = template.replace("{{EXPR}}", expr(tokens))
    if mode == "raw":
        return code.encode(), "text/plain"
    if mode == "form":
        data = {field: code, **extra}
        return urlencode(data).encode(), "application/x-www-form-urlencoded"
    if mode == "multipart":
        return {field: (None, code), **{k: (None, v) for k, v in extra.items()}}, "multipart/form-data"
    data = {field: code, **extra}
    return data, "application/json"


def request_probe(args: argparse.Namespace, tokens: list[str]) -> dict[str, Any]:
    if requests is None:
        raise SystemExit(f"requests is not installed: {_REQUESTS_ERROR}")
    body, ctype = render_body(args.template_text, tokens, args.body_mode, args.body_field, args.extra)
    headers = dict(args.headers)
    if ctype:
        headers.setdefault("Content-Type", ctype)
    kwargs: dict[str, Any] = {
        "headers": headers,
        "cookies": args.cookies,
        "timeout": args.timeout,
        "allow_redirects": False,
        "verify": not args.insecure,
    }
    if args.proxy:
        kwargs["proxies"] = {"http": args.proxy, "https": args.proxy}
    if args.body_mode == "json":
        kwargs["json"] = body
    else:
        kwargs["data"] = body
    started = time.monotonic()
    try:
        resp = requests.request(args.method, args.url, **kwargs)
        elapsed = (time.monotonic() - started) * 1000
        text = resp.content.decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return {
            "http": 0,
            "score": None,
            "status": "ERROR",
            "rules": None,
            "flag": "",
            "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
            "raw": str(exc),
        }
    try:
        payload = json.loads(text)
    except Exception:
        payload = None
    score = get_path(payload, args.score_field) if payload is not None else None
    status = get_path(payload, args.status_field) if payload is not None else None
    rules = get_path(payload, args.rules_field) if payload is not None else None
    flag = get_path(payload, args.flag_field) if payload is not None else None
    if not flag:
        hit = FLAG_RE.search(text)
        flag = hit.group(0) if hit else ""
    return {
        "http": resp.status_code,
        "score": score,
        "status": status if status is not None else "",
        "rules": rules,
        "flag": str(flag or ""),
        "elapsed_ms": round(elapsed, 1),
        "raw": clip(text, 240),
    }


def is_pass(result: dict[str, Any], args: argparse.Namespace) -> bool:
    if result.get("flag"):
        return True
    if args.pass_status and str(result.get("status") or "").lower() == args.pass_status.lower():
        return True
    if args.pass_score is not None:
        try:
            return float(result.get("score")) >= args.pass_score
        except (TypeError, ValueError):
            return False
    return False


def score_value(result: dict[str, Any]) -> float:
    try:
        return float(result.get("score"))
    except (TypeError, ValueError):
        return float("-inf")


def format_line(name: str, result: dict[str, Any], args: argparse.Namespace) -> str:
    return (
        f"{name:36} http={result['http']:<3} status={str(result['status']):12} "
        f"score={str(result['score']):6} rules={str(result['rules']):4} "
        f"{('flag=' + result['flag']) if result.get('flag') else ''}"
    )


def run(args: argparse.Namespace) -> int:
    if not args.url:
        print("oracle_combo: --url is required", file=sys.stderr)
        return 2
    tokens = list(args.token)
    if args.tokens:
        with open(args.tokens, encoding="utf-8") as fh:
            tokens.extend(line.strip() for line in fh if line.strip() and not line.lstrip().startswith("#"))
    tokens = list(dict.fromkeys(tokens))
    if args.template_file:
        template = Path(args.template_file).expanduser().read_text(encoding="utf-8")
    elif args.template_text:
        template = args.template_text
    else:
        print("oracle_combo: --template/--template-file/--template-text is required", file=sys.stderr)
        return 2
    if not tokens:
        print("oracle_combo: at least one token is required", file=sys.stderr)
        return 2
    args.template_text = template
    combos = sorted({int(x) for x in args.combos.split(",") if x.strip()})
    if args.no_pairs:
        combos = [1]
    max_probes = max(1, args.max_probes)
    probes = 0
    results: list[tuple[str, dict[str, Any]]] = []
    best_by_size: dict[int, tuple[str, dict[str, Any]]] = {}
    stop = False
    for size in combos:
        if stop or size < 1 or size > len(tokens):
            continue
        for combo in itertools.combinations(tokens, size):
            if probes >= max_probes:
                stop = True
                break
            probes += 1
            result = request_probe(args, list(combo))
            name = " + ".join(combo)
            results.append((name, result))
            if size not in best_by_size or score_value(result) > score_value(best_by_size[size][1]):
                best_by_size[size] = (name, result)
            if args.progress:
                print(format_line(name, result, args), flush=True)
            if is_pass(result, args):
                if result.get("flag"):
                    print(f"\nFLAG: {result['flag']}")
                elif args.json:
                    pass
                else:
                    print(f"\n[PASS] {name} -> {result.get('status')} score={result.get('score')}")
                stop = True
                break
            time.sleep(max(0.0, args.sleep))
        if stop:
            break
    top = sorted(results, key=lambda item: score_value(item[1]), reverse=True)[: args.top]
    out = {
        "ok": True,
        "probes": probes,
        "tokens": len(tokens),
        "combos": combos,
        "best": {str(k): {"combo": v[0], **v[1]} for k, v in best_by_size.items()},
        "top": [{"combo": name, **res} for name, res in top],
        "passed": next(((name, res) for name, res in results if is_pass(res, args)), None),
        "flag": next((res["flag"] for _, res in results if res.get("flag")), ""),
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    else:
        print(f"[*] {len(tokens)} tokens, {probes} probes, combos={combos}")
        for size in sorted(best_by_size):
            name, res = best_by_size[size]
            print(f"[best {size}] {name} -> score={res.get('score')} status={res.get('status')} rules={res.get('rules')}")
        print("\n[top]")
        for name, res in top[:12]:
            print("  " + format_line(name, res, args))
        if out["flag"]:
            print(f"\nFLAG: {out['flag']}")
        elif out["passed"]:
            print(f"\n[PASS] {out['passed'][0]} -> {out['passed'][1].get('status')}")
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    """Local HTTP mock: singles 0.4, pair 0.6, no external network."""
    import http.server
    import threading
    import urllib.parse

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("utf-8", "replace")
            try:
                obj = json.loads(raw)
            except Exception:
                obj = {}
            code = str(obj.get("code") or "")
            single = 0.4 if ("memfd_create" in code or "/proc/self/mem" in code) else 0.2
            pair = 0.6 if ("memfd_create" in code and "/proc/self/mem" in code) else single
            score = pair
            status = "bypassed" if score >= 0.6 else "detected"
            flag = "flag{feedface}" if status == "bypassed" else ""
            body = json.dumps({"bypass_score": score, "status": status, "triggered_rules": 2 if score >= 0.6 else 3, "flag": flag}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    temp = Path(__import__("tempfile").mkdtemp(prefix="oracle-selftest-"))
    try:
        template = temp / "template.txt"
        template.write_text('{"code": "{{EXPR}}"}', encoding="utf-8")
        # The CLI body-mode json wraps again; use raw mode for the mock.
        ns = argparse.Namespace(
            url=f"http://127.0.0.1:{port}/check",
            token=["memfd_create", "/proc/self/mem", "process_vm_writev"],
            tokens=None,
            template_file=None,
            template_text='{"code": "{{EXPR}}"}',
            method="POST",
            body_mode="raw",
            body_field="code",
            extra={},
            headers=[],
            cookies={},
            proxy=None,
            timeout=5,
            insecure=False,
            combos="1,2",
            no_pairs=False,
            max_probes=10,
            sleep=0.0,
            score_field="bypass_score",
            status_field="status",
            rules_field="triggered_rules",
            flag_field="flag",
            pass_status="bypassed",
            pass_score=None,
            json=False,
            progress=False,
            top=8,
        )
        # raw template would be JSON string; mock expects {"code": ...}; use json mode with raw template code only.
        ns.template_text = "{{EXPR}}"
        ns.body_mode = "json"
        ns.body_field = "code"
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run(ns)
        text = buf.getvalue()
        assert rc == 0 and "FLAG: flag{feedface}" in text, text
        print("PASS: oracle_combo selftest")
        return 0
    finally:
        server.shutdown()
        server.server_close()
        import shutil
        shutil.rmtree(temp, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generic black-box oracle combo search")
    p.add_argument("--url")
    p.add_argument("--method", default="POST")
    p.add_argument("--template", dest="template_file", help="file containing {{EXPR}}")
    p.add_argument("--template-file", dest="template_file")
    p.add_argument("--template-text")
    p.add_argument("--tokens", help="file with one token per line")
    p.add_argument("--token", action="append", default=[])
    p.add_argument("--body-mode", choices=["json", "form", "raw", "multipart"], default="json")
    p.add_argument("--body-field", default="code")
    p.add_argument("--extra", action="append", default=[], help="key=value")
    p.add_argument("--headers", action="append", default=[])
    p.add_argument("--cookies", action="append", default=[])
    p.add_argument("--proxy")
    p.add_argument("--timeout", type=float, default=20)
    p.add_argument("--insecure", action="store_true")
    p.add_argument("--combos", default="1,2", help="e.g. 1,2,3")
    p.add_argument("--no-pairs", action="store_true")
    p.add_argument("--max-probes", type=int, default=500)
    p.add_argument("--sleep", type=float, default=0.05)
    p.add_argument("--score-field", default="bypass_score")
    p.add_argument("--status-field", default="status")
    p.add_argument("--rules-field", default="triggered_rules")
    p.add_argument("--flag-field", default="flag")
    p.add_argument("--pass-status", default="bypassed")
    p.add_argument("--pass-score", type=float)
    p.add_argument("--json", action="store_true")
    p.add_argument("--progress", action="store_true")
    p.add_argument("--description", default="", help="ignored; backward compatibility")
    p.add_argument("--top", type=int, default=12)
    sub = p.add_subparsers(dest="command")
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    args.headers = parse_headers(args.headers)
    args.cookies = parse_cookies(args.cookies)
    args.extra = dict(item.split("=", 1) for item in args.extra if "=" in item)
    if args.command == "selftest":
        return cmd_selftest(args)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
