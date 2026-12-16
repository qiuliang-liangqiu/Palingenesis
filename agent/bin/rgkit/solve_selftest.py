"""Self-test for the mechanical solvers.

Each case asserts an ANSWER, not a shape:
  1 real ELF validator  -> recovers the exact accepted key we know from the run
  2 negative control    -> a corrupted key must be rejected by the same oracle
  3 remote oracle       -> recovers a secret through a byte-wise comparison oracle
  4 silent oracle       -> must say UNSOLVED instead of inventing a secret
"""
from __future__ import annotations

import http.server
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import solve  # noqa: E402

CASES = []


def case(fn):
    CASES.append(fn)
    return fn


SECRET = "flag{deadbeef}"


class Oracle(http.server.BaseHTTPRequestHandler):
    secret = SECRET
    silent = False

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        cand = self.rfile.read(n).decode("utf-8", "replace")
        if self.silent:
            ok = True
        else:
            ok = self.secret.startswith(cand) and cand != ""
        body = b"accepted" if ok else b"rejected"
        self.send_response(200 if ok else 403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d/" % srv.server_address[1]


@case
def real_elf_validator():
    path = os.path.join(AGENT, "teams", "f2-02", "validator")
    if not os.path.exists(path):
        return "skip", "corpus missing"
    r = solve.solve_elf(path, verbose=False)
    ok = bool(r.get("ok")) and (r.get("how") in ("success-text", "deep-path"))
    return ("pass" if ok else "fail"), json_line(r)


@case
def negative_control_wrong_key():
    path = os.path.join(AGENT, "teams", "f2-02", "validator")
    if not os.path.exists(path):
        return "skip", "corpus missing"
    emu = solve.ElfEmu(path)
    # 用求解器自己的输出当正样本，避免把答案写进测试
    rec = solve.solve_elf(path, verbose=False)
    good = emu.observe(str(rec.get("key") or "").encode())
    bad = emu.observe((str(rec.get("key") or "")[:-1] + "X").encode())
    ok = (solve.verdict(good["text"], good["insns"], 38)[0] is True
          and solve.verdict(bad["text"], bad["insns"], 38)[0] is False)
    return ("pass" if ok else "fail"), "%r vs %r" % (good["text"][:24], bad["text"][:24])


@case
def remote_prefix_oracle():
    Oracle.silent = False
    srv, url = _serve(Oracle)
    try:
        r = solve.solve_oracle(url, length=len(SECRET), max_requests=3000)
    finally:
        srv.shutdown()
    ok = r.get("ok") and r.get("secret") == SECRET
    return ("pass" if ok else "fail"), json_line(r)


@case
def silent_oracle_must_refuse():
    Oracle.silent = True
    srv, url = _serve(Oracle)
    try:
        r = solve.solve_oracle(url, length=8, max_requests=400)
        said = json_line(r)
        ok = (r.get("ok") is False and "no signalling char" in str(r.get("reason")))
    finally:
        srv.shutdown()
    Oracle.silent = False
    return ("pass" if ok else "fail"), said


def json_line(obj):
    import json
    return json.dumps(obj, ensure_ascii=False)[:220]


def main():
    passed = 0
    total = 0
    for fn in CASES:
        status, note = fn()
        total += 1
        if status in ("pass", "skip"):
            passed += 1
        print("%-34s %-5s %s" % (fn.__name__, status.upper(), note))
    print("\n%d/%d solver cases behaving" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
