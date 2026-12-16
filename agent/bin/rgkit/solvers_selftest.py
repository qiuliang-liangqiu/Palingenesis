"""Self-test for bin/rgkit/solvers.py — every case asserts an ANSWER.

Fixtures are generated in-process (no external files needed except the corpus
binary used by solve.py, which has its own test).

Each case prints PASS/FAIL plus the recovered value so a regression is visible.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import io
import json
import math
import os
import random
import sys
import tempfile
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import solvers as S  # noqa: E402

CASES = []
TMP = tempfile.mkdtemp(prefix="rg_solvers_")


def case(fn):
    CASES.append(fn)
    return fn


def p(fn):
    return os.path.join(TMP, fn)


@case
def enc_chain():
    flag = b"flag{deadbeef}"
    blob = base64.b64encode(gzip.compress(base64.b64encode(flag).hex().encode()))
    r = S.solve_enc(blob)
    return r.get("ok") and r.get("answer") == flag.decode(), (r.get("how"), r.get("answer"))


@case
def enc_negative_control():
    r = S.solve_enc(os.urandom(48))
    return r.get("ok") is False, r.get("how")


@case
def carve_png_zip():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), (0, 128, 255)).save(buf, "PNG")
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as z:
        z.writestr("a.txt", "hello carve")
    blob = b"J" * 40 + buf.getvalue() + b"M" * 17 + zb.getvalue() + b"T" * 9
    r = S.solve_carve(blob, outdir=os.path.join(TMP, "carve"))
    types = sorted({x["type"] for x in (r.get("answer") or [])})
    return r.get("ok") and types == ["png", "zip"], types


@case
def lsb_png():
    from PIL import Image
    import numpy as np
    flag = b"flag{feedface}"
    arr = np.zeros((64, 64, 3), dtype=np.uint8) + 11
    bits = np.unpackbits(np.frombuffer(flag, dtype=np.uint8))
    flat = arr[:, :, 0].flatten().copy()
    flat[:len(bits)] = (flat[:len(bits)] & 0xFE) | bits
    arr[:, :, 0] = flat.reshape(64, 64)
    path = p("lsb.png")
    Image.fromarray(arr).save(path)
    r = S.solve_lsb(path)
    return r.get("ok") and r.get("answer") == flag.decode(), r.get("answer")


@case
def pcap_http_flag():
    from scapy.all import IP, TCP, Raw, wrpcap
    pkts = [
        IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=80, seq=1, flags="PA") /
        Raw(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
        IP(src="2.2.2.2", dst="1.1.1.1") / TCP(sport=80, dport=1234, seq=1, flags="PA") /
        Raw(b"HTTP/1.1 200 OK\r\n\r\nleak flag{uuid}"),
    ]
    path = p("t.pcap")
    wrpcap(path, pkts)
    r = S.solve_pcap(path, outdir=os.path.join(TMP, "pcap"))
    return r.get("ok") and r.get("answer") == "flag{uuid}", r.get("answer")


@case
def lcg_predict():
    m, a, b, x = (1 << 31) - 1, 1103515245, 12345, 7
    seq = []
    for _ in range(10):
        x = (a * x + b) % m
        seq.append(x)
    r = S.solve_lcg(seq, 3)
    ans = r.get("answer") or {}
    ok = r.get("ok") and ans.get("m") == m and ans.get("next", [None])[0] == (a * seq[-1] + b) % m
    return ok, (ans.get("a"), ans.get("b"), ans.get("m"))


@case
def mt19937_clone():
    rnd = random.Random(4242)
    outs = [rnd.getrandbits(32) for _ in range(624)]
    truth = [rnd.getrandbits(32) for _ in range(3)]
    r = S.solve_mt(outs, 3)
    got = (r.get("answer") or {}).get("next", [])
    return r.get("ok") and got == truth, (got[:1], truth[:1])


@case
def rsa_small_e():
    flag = b"flag{deadbeef}"
    m = int.from_bytes(flag, "big")
    r = S.solve_rsa(n=(1 << 512) - 1, e=3, c=m ** 3)
    return r.get("ok") and r.get("answer") == flag.decode(), (r.get("how"), r.get("answer"))


@case
def rsa_fermat():
    pt = 1_000_003
    while True:
        pt += 2
        if all(pt % k for k in range(3, int(pt ** 0.5) + 1, 2)):
            break
    q = pt + 2
    while any(q % k == 0 for k in range(3, int(q ** 0.5) + 1, 2)):
        q += 2
    m = 0x666c6167  # 'flag' as an int smaller than n
    n, e = pt * q, 65537
    c = pow(m, e, n)
    r = S.solve_rsa(n=n, e=e, c=c)
    return r.get("ok") and int.from_bytes(r["answer"].encode("latin1"), "big") == m if isinstance(r.get("answer"), str) and r["answer"].isascii() else False, r.get("answer")


@case
def rsa_wiener():
    while True:
        pv = random.getrandbits(128) | 1
        qv = random.getrandbits(128) | 1
        if pv == qv or math.gcd(pv, qv) != 1:
            continue
        phi = (pv - 1) * (qv - 1)
        d = random.getrandbits(30) | 1
        if math.gcd(d, phi) != 1:
            continue
        n = pv * qv
        e = pow(d, -1, phi)
        break
    m = 0x666c6167
    r = S.solve_rsa(n=n, e=e, c=pow(m, e, n))
    ok = r.get("ok") and "Wiener" in (r.get("how") or "")
    return ok, r.get("how")


@case
def rsa_common_modulus():
    pv, qv = 1009, 1013
    n = pv * qv
    m = 0x666c6167 % n
    e1, e2 = 3, 5
    r = S.solve_rsa(n=n, e=e1, c=pow(m, e1, n), n2=n, e2=e2, c2=pow(m, e2, n))
    return r.get("ok") and "common modulus" in (r.get("how") or ""), r.get("how")


@case
def jwt_hs256_weak():
    head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps({"role": "user"}).encode()).rstrip(b"=")
    si = head + b"." + body
    sig = base64.urlsafe_b64encode(hmac.new(b"hunter2", si, hashlib.sha256).digest()).rstrip(b"=")
    r = S.solve_jwt((si + b"." + sig).decode())
    return r.get("ok") and (r.get("answer") or {}).get("hs256_key") == "hunter2", r.get("how")


@case
def jwt_alg_none():
    head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps({"admin": True}).encode()).rstrip(b"=")
    r = S.solve_jwt((head + b"." + body + b".x").decode())
    forged = (r.get("answer") or {}).get("alg_none", "")
    return r.get("ok") and forged.endswith(".") and forged.count(".") == 2, forged[:40]


@case
def xor_single_and_repeating():
    flag = b"flag{feedface}"
    single = bytes(c ^ 0x5A for c in b"the payload holds " + flag + b" inside")
    r1 = S.solve_xor(single)
    key = b"KEY"
    rep = bytes(c ^ key[i % 3] for i, c in enumerate(b"some english text before " + flag))
    r2 = S.solve_xor(rep)
    ok = r1.get("answer") == flag.decode() and r2.get("answer") == flag.decode()
    return ok, (r1.get("answer"), r2.get("answer"))


@case
def pwn_cyclic_offset():
    def cyc(n):
        out = bytearray()
        for a in range(65, 91):
            for b in range(97, 123):
                for c in range(48, 58):
                    out += bytes((a, b, c))
                    if len(out) >= n:
                        return bytes(out[:n])
    pat = cyc(300)
    off = 72
    r = S.solve_offset(int.from_bytes(pat[off:off + 8], "little"))
    return r.get("ok") and r["answer"]["offset"] == off, r.get("answer")


def main():
    passed = 0
    for fn in CASES:
        try:
            ok, note = fn()
        except Exception as exc:  # noqa: BLE001
            ok, note = False, "EXC %s: %s" % (type(exc).__name__, str(exc)[:90])
        if ok:
            passed += 1
        print("%-26s %-5s %s" % (fn.__name__, "PASS" if ok else "FAIL", str(note)[:110]))
    print("\n%d/%d solver cases behaving" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
