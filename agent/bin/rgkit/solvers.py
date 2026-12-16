"""Broad mechanical solvers: answers, not advice.

Scope is deliberately per-domain, because a benchmark set mixes web, binary,
crypto and forensics:

    enc     recursive decode chain (base64/hex/url/rot13/gzip/zlib/bz2/zstd/uu)
    carve   magic-based file carving out of a blob
    lsb     PNG/BMP LSB bit-plane extraction (channels x bits x order x traversal)
    pcap    TCP stream reassembly + HTTP object extraction + secret scan
    prng    LCG parameter recovery / MT19937 state clone
    rsa     small-e root, Fermat, Wiener, common modulus
    jwt     alg=none, HS256 weak-key crack, kid injection payloads
    xor     single-byte + repeating-key recovery (hamming), crib drag

Every solver returns {"ok":bool, "answer":..., "how":..., "evidence":[...]}.
No solver is allowed to guess: when the signal is absent it must say so.
"""
from __future__ import annotations

import base64
import bz2
import gzip
import hashlib
import io
import json
import math
import os
import re
import struct
import urllib.parse
import zlib

FLAG_RE = re.compile(r"(?:flag|FLAG|ctf|CTF)[{][^}]{3,200}[}]", re.I)
FLAG_B = re.compile(rb"(?:flag|FLAG|ctf|CTF)[{][^}]{3,200}[}]", re.I)
TEXT_RE = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{8,}")

ANSWER_KEYS = ("ok", "answer", "how", "evidence")


def _res(ok, answer=None, how="", evidence=None):
    return {"ok": bool(ok), "answer": answer, "how": how, "evidence": evidence or []}


def _printable(b: bytes) -> float:
    if not b:
        return 0.0
    good = sum(1 for c in b if 9 <= c <= 13 or 32 <= c <= 126)
    return good / len(b)


# --------------------------------------------------------------------- enc
def _enc_steps():
    def b64(b):
        pad = b + b"=" * (-len(b) % 4)
        return base64.b64decode(pad, validate=False)

    def b32(b):
        pad = b + b"=" * (-len(b) % 8)
        return base64.b32decode(pad.upper(), casefold=True)

    def b16(b):
        s = re.sub(rb"[^0-9a-fA-F]", b"", b)
        return bytes.fromhex(s.decode()) if len(s) % 2 == 0 and s else b""

    def url(b):
        return urllib.parse.unquote_to_bytes(b.decode("latin1"))

    def rot13(b):
        import codecs
        return codecs.decode(b.decode("latin1"), "rot13").encode("latin1")

    def gz(b):
        return gzip.decompress(b)

    def zl(b):
        return zlib.decompress(b)

    def zl_raw(b):
        return zlib.decompress(b, -15)

    def bz(b):
        return bz2.decompress(b)

    def zstd(b):
        import zstandard
        return zstandard.ZstdDecompressor().decompress(b, max_output_size=64 << 20)

    def uu(b):
        import binascii
        return binascii.a2b_uu(b)

    def utf16(b):
        return b.decode("utf-16-le", "ignore").encode("utf-8")

    return [("base64", b64), ("base32", b32), ("hex", b16), ("url", url),
            ("rot13", rot13), ("gzip", gz), ("zlib", zl), ("deflate-raw", zl_raw),
            ("bzip2", bz), ("zstd", zstd), ("uu", uu), ("utf16le", utf16)]


def solve_enc(data: bytes, depth: int = 6, node_budget: int = 600):
    """Bounded DFS over decode transforms; success = flag-shaped output.

    Printable-ratio alone cannot decide (base64 output is already printable), so
    the search is: try every transform, recurse on plausible ones, and return the
    first chain whose output contains a flag. Reporting the chain keeps it
    reproducible by hand.
    """
    steps = _enc_steps()
    seen = {data}
    nodes = [0]

    def plausible(out, src):
        if len(out) < 6 or len(out) > 8 << 20:
            return False
        if out in seen:
            return False
        # accept binary too (compressed payloads are binary); the node budget
        # and dedup are what keep this from exploding
        return True

    def dfs(blob, chain, left):
        m = FLAG_B.search(blob)
        if m:
            return chain, blob, m.group(0).decode("latin1")
        if left == 0 or nodes[0] > node_budget:
            return None
        for name, fn in steps:
            if nodes[0] > node_budget:
                return None
            try:
                out = fn(blob)
            except Exception:
                continue
            nodes[0] += 1
            if not plausible(out, blob):
                continue
            seen.add(out)
            r = dfs(out, chain + [name], left - 1)
            if r:
                return r
        return None

    hit = dfs(data, [], depth)
    if hit:
        chain, blob, flag = hit
        return _res(True, flag, " -> ".join(chain) or "plaintext",
                    ["nodes=%d len=%d" % (nodes[0], len(blob))])
    # no flag: return the most text-like decode we saw, explicitly unresolved
    best = None
    for name, fn in steps:
        try:
            out = fn(data)
        except Exception:
            continue
        sc = _printable(out)
        if out and (best is None or sc > best[1]):
            best = (name, sc, out)
    return _res(False, best[2][:300].decode("latin1") if best else None,
                "no flag within depth %d (%d transforms tried)" % (depth, nodes[0]),
                ["best=%s score=%.2f" % (best[0], best[1])] if best else [])


# ------------------------------------------------------------------- carve
MAGICS = [
    ("png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    ("jpg", b"\xff\xd8\xff", b"\xff\xd9"),
    ("gif", b"GIF8", b"\x3b"),
    ("zip", b"PK\x03\x04", b"PK\x05\x06"),
    ("gzip", b"\x1f\x8b\x08", None),
    ("pdf", b"%PDF-", b"%%EOF"),
    ("elf", b"\x7fELF", None),
    ("sqlite", b"SQLite format 3\x00", None),
    ("7z", b"7z\xbc\xaf\x27\x1c", None),
    ("rar", b"Rar!\x1a\x07", None),
    ("pcap", b"\xd4\xc3\xb2\xa1", None),
    ("pcapng", b"\x0a\x0d\x0d\x0a", None),
]


def solve_carve(blob: bytes, outdir=None, min_size=64):
    found = []
    for name, magic, end in MAGICS:
        start = 0
        while True:
            i = blob.find(magic, start)
            if i < 0:
                break
            j = -1
            if end:
                k = blob.find(end, i + len(magic))
                if k >= 0:
                    j = k + len(end)
            if j < 0:
                # unknown length: cut at the next magic of a different type
                nxt = len(blob)
                for _, m2, _ in MAGICS:
                    if m2 == magic:
                        continue
                    k = blob.find(m2, i + len(magic))
                    if k > 0:
                        nxt = min(nxt, k)
                j = nxt
            if j - i >= min_size:
                found.append({"type": name, "off": i, "size": j - i,
                              "sha256": hashlib.sha256(blob[i:j]).hexdigest()[:16],
                              "data": blob[i:j]})
            start = i + 1
    out = []
    if outdir:
        os.makedirs(outdir, exist_ok=True)
    for f in found:
        p = None
        if outdir:
            p = os.path.join(outdir, "%s_%08x.%s" % (f["type"], f["off"], f["type"]))
            with open(p, "wb") as fh:
                fh.write(f["data"])
        out.append({"type": f["type"], "off": f["off"], "size": f["size"],
                    "sha256": f["sha256"], "path": p})
    return _res(bool(out), out, "magic scan", ["types=%s" % ",".join(sorted({f['type'] for f in out}))])


# --------------------------------------------------------------------- lsb
def solve_lsb(path, min_text=16):
    """Try channel/bit/order/traversal combos; keep planes that yield text."""
    try:
        from PIL import Image
        import numpy as np
    except Exception as exc:  # noqa: BLE001
        return _res(False, None, "PIL/numpy unavailable: %s" % exc)
    img = Image.open(path).convert("RGBA")
    arr = np.array(img)
    hits = []
    for ch, cname in enumerate("RGBA"):
        for bit in range(3):
            for order in ("lsb", "msb"):
                for trav in ("row", "col"):
                    plane = (arr[:, :, ch] >> bit) & 1
                    if trav == "col":
                        plane = plane.T
                    bits = plane.flatten()
                    if order == "lsb":
                        bits = bits[: (len(bits) // 8) * 8].reshape(-1, 8)[:, ::-1]
                    else:
                        bits = bits[: (len(bits) // 8) * 8].reshape(-1, 8)
                    data = np.packbits(bits).tobytes()
                    m = FLAG_B.search(data)
                    if m:
                        hits.append({"ch": cname, "bit": bit, "order": order, "trav": trav,
                                     "flag": m.group(0).decode("latin1"), "score": 1.0})
                        continue
                    txt = b"".join(TEXT_RE.findall(data))
                    if len(txt) >= min_text:
                        hits.append({"ch": cname, "bit": bit, "order": order, "trav": trav,
                                     "text": txt[:160].decode("latin1"),
                                     "score": round(len(txt) / max(1, len(data)), 3)})
    hits.sort(key=lambda h: -h["score"])
    flag = next((h["flag"] for h in hits if h.get("flag")), None)
    return _res(bool(flag or hits), flag or (hits[0]["text"] if hits else None),
                "lsb scan (%d candidates)" % len(hits), hits[:6])


# -------------------------------------------------------------------- pcap
def solve_pcap(path, outdir=None):
    """Reassemble TCP streams, extract HTTP bodies, scan for flags/creds."""
    try:
        from scapy.all import rdpcap, TCP, IP, Raw  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return _res(False, None, "scapy unavailable: %s" % exc)
    from scapy.all import rdpcap, TCP, IP
    pkts = rdpcap(path)
    streams = {}
    for p in pkts:
        if IP not in p or TCP not in p:
            continue
        ip, tcp = p[IP], p[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            continue
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        streams.setdefault(key, []).append((tcp.seq, payload))
    objs, hits = [], []
    for key, segs in streams.items():
        segs.sort(key=lambda s: s[0])
        blob = b"".join(s[1] for s in segs)
        for m in FLAG_B.finditer(blob):
            hits.append({"stream": "%s:%d->%s:%d" % key,
                         "flag": m.group(0).decode("latin1")})
        for m in re.finditer(rb"(?i)(authorization|password|passwd|token|secret)[^\r\n]{0,120}",
                             blob):
            hits.append({"stream": "%s:%d->%s:%d" % key,
                         "cred": m.group(0).decode("latin1", "replace")[:160]})
        if blob[:4] in (b"HTTP", b"GET ", b"POST") or b"HTTP/1." in blob[:200]:
            body = blob.split(b"\r\n\r\n", 1)
            if len(body) == 2 and body[1]:
                objs.append({"stream": "%s:%d->%s:%d" % key, "body_len": len(body[1]),
                             "body_head": body[1][:80].decode("latin1", "replace")})
                if outdir:
                    os.makedirs(outdir, exist_ok=True)
                    p = os.path.join(outdir, "http_%d.bin" % len(objs))
                    open(p, "wb").write(body[1])
                    objs[-1]["path"] = p
    flag = next((h["flag"] for h in hits if "flag" in h), None)
    return _res(bool(flag or hits or objs), flag or hits or objs,
                "%d streams, %d http bodies" % (len(streams), len(objs)), hits[:8])


# -------------------------------------------------------------------- prng
def solve_lcg(values, count=6):
    """Recover a,b,m of x_{n+1}=a*x_n+b mod m from outputs, then predict."""
    v = [int(x) for x in values]
    if len(v) < 6:
        return _res(False, None, "need >=6 LCG outputs")
    diffs = [v[i + 1] - v[i] for i in range(len(v) - 1)]
    zeros = []
    for i in range(len(diffs) - 2):
        num = abs(diffs[i + 2] * diffs[i] - diffs[i + 1] * diffs[i + 1])
        if num:
            zeros.append(num)
    if not zeros:
        return _res(False, None, "degenerate sequence")
    m = 0
    for z in zeros:
        m = math.gcd(m, z)
    if m < 2:
        return _res(False, None, "modulus not recoverable")
    a = (diffs[1] * pow(diffs[0], -1, m)) % m if math.gcd(diffs[0], m) == 1 else None
    if a is None:
        return _res(False, None, "a not invertible mod m")
    b = (v[1] - a * v[0]) % m
    nxt = [(a * v[-1] + b) % m]
    for _ in range(count - 1):
        nxt.append((a * nxt[-1] + b) % m)
    return _res(True, {"a": a, "b": b, "m": m, "next": nxt},
                "gcd of consecutive determinants", ["m_bits=%d" % m.bit_length()])


def _mt_untemper(y):
    """Invert the MT19937 tempering (bit-wise, iterating against the input)."""
    y &= 0xFFFFFFFF

    def undo_right(v, shift):
        x = v
        for _ in range(5):
            x = v ^ (x >> shift)
        return x & 0xFFFFFFFF

    def undo_left(v, shift, mask):
        x = v
        for _ in range(5):
            x = v ^ ((x << shift) & mask)
        return x & 0xFFFFFFFF

    y = undo_right(y, 18)
    y = undo_left(y, 15, 0xEFC60000)
    y = undo_left(y, 7, 0x9D2C5680)
    y = undo_right(y, 11)
    return y & 0xFFFFFFFF


class MT19937:
    def __init__(self, mt):
        self.mt = list(mt)
        self.i = 624

    def gen(self):
        if self.i >= 624:
            for k in range(624):
                y = (self.mt[k] & 0x80000000) | (self.mt[(k + 1) % 624] & 0x7FFFFFFF)
                self.mt[k] = self.mt[(k + 397) % 624] ^ (y >> 1) ^ (0x9908B0DF if y & 1 else 0)
            self.i = 0
        y = self.mt[self.i]
        self.i += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & 0xFFFFFFFF


def solve_mt(outputs, count=6):
    outs = [int(x) & 0xFFFFFFFF for x in outputs]
    if len(outs) < 624:
        return _res(False, None, "need >=624 consecutive 32-bit outputs")
    mt = [_mt_untemper(x) for x in outs[:624]]
    g = MT19937(mt)
    pred = [g.gen() for _ in range(count)]
    if len(outs) >= 625:
        return _res(pred[0] == outs[624], {"next": pred},
                    "untemper+clone", ["check=%s" % (pred[0] == outs[624])])
    return _res(True, {"next": pred}, "untemper+clone", ["no check value"])


# --------------------------------------------------------------------- rsa
def _iroot(n, k):
    if n < 0:
        return None
    if n < 2:
        return n
    # guard: 2^k already exceeds n -> the only integer root can be 1
    if k > n.bit_length():
        return 1 if n == 1 else None
    x = int(round(n ** (1.0 / k)))
    for d in (x - 2, x - 1, x, x + 1, x + 2):
        if d > 0 and d ** k == n:
            return d
    lo, hi = 0, 1 << ((n.bit_length() // k) + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < n:
            lo = mid + 1
        else:
            hi = mid
    return lo if lo ** k == n else None


def _fermat(n):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(1 << 20):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def _wiener(e, n):
    def conv(cf):
        p0, q0, p1, q1 = 0, 1, 1, 0
        for x in cf:
            p0, p1 = p1, x * p1 + p0
            q0, q1 = q1, x * q1 + q0
        return p1, q1

    def cf(num, den):
        while den:
            q = num // den
            yield q
            num, den = den, num - q * den

    seq = list(cf(e, n))
    for i in range(2, len(seq) + 1):
        k, d = conv(seq[:i])
        if k == 0:
            continue
        if (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = math.isqrt(disc)
        if r * r == disc and (s + r) % 2 == 0:
            return (s + r) // 2, (s - r) // 2, d
    return None


def _egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def solve_rsa(n=None, e=None, c=None, n2=None, e2=None, c2=None, p=None, q=None):
    """Ordered attack chain; returns the first one that yields readable plaintext."""
    out = []
    if p and q and e and c:
        d = pow(e, -1, (p - 1) * (q - 1))
        m = pow(c, d, p * q)
        return _res(True, _iof(m), "phi from given p,q", out)
    if n and e and c:
        r = _iroot(c, e)
        if r is not None:
            return _res(True, _iof(r), "small-e exact root", ["e=%d" % e])
        for k in range(1, 40):
            r = _iroot(c + k * n, e)
            if r is not None:
                return _res(True, _iof(r), "small-e +k*n root (k=%d)" % k, out)
        f = _fermat(n)
        if f:
            phi = (f[0] - 1) * (f[1] - 1)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                return _res(True, _iof(pow(c, d, n)), "Fermat factorisation", ["p=%d" % f[0]])
            out.append("Fermat factors found but e not invertible mod phi")
        w = _wiener(e, n)
        if w:
            return _res(True, _iof(pow(c, w[2], n)), "Wiener (small d)", ["d=%d" % w[2]])
        out.append("no local attack applied")
    if n and e and c and n2 and e2 and c2 and n == n2:
        g, a, b = _egcd(e, e2)
        if g == 1:
            m = (pow(c, a, n) * pow(c2, b, n)) % n
            return _res(True, _iof(m), "common modulus (Bezout)", out)
    return _res(False, None, "; ".join(out) or "need parameters", [])


def _iof(m):
    if m is None:
        return None
    b = m.to_bytes(max(1, (m.bit_length() + 7) // 8), "big")
    return b.decode("utf-8", "replace") if _printable(b) > 0.7 else hex(m)


# --------------------------------------------------------------------- jwt
WEAK_KEYS = ["secret", "key", "password", "123456", "admin", "jwt", "changeme",
             "hunter2", "supersecret", "test", "dev", "private"]


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def solve_jwt(token, wordlist=None, target_check=None):
    import hmac
    parts = token.strip().split(".")
    if len(parts) < 2:
        return _res(False, None, "not a JWT")
    def dec(p):
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    try:
        head, body = dec(parts[0]), dec(parts[1])
    except Exception as exc:  # noqa: BLE001
        return _res(False, None, "cannot decode: %s" % exc)
    out = {"header": head, "payload": body}
    # alg=none
    forged = (_b64u(json.dumps({**head, "alg": "none"}).encode()) + b"." +
              _b64u(json.dumps(body).encode()) + b".")
    out["alg_none"] = forged.decode()
    # HS256 weak key
    keys = list(WEAK_KEYS)
    if wordlist and os.path.exists(wordlist):
        keys += [l.strip() for l in open(wordlist, encoding="utf-8", errors="replace") if l.strip()]
    signing_input = (parts[0] + "." + parts[1]).encode()
    sig = b""
    if len(parts) > 2:
        try:
            sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        except Exception:
            sig = b""
    for k in keys:
        mac = hmac.new(k.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(mac, sig):
            out["hs256_key"] = k
            return _res(True, out, "HS256 weak key from wordlist", ["key=%r" % k])
    # kid injection payloads (for the model to use against the live target)
    out["kid_payloads"] = ["../../../../dev/null", "/dev/null", "'||1||'", "../../../etc/passwd"]
    return _res(True, out, "decoded only (no key recovered)", ["tried %d keys" % len(keys)])


# --------------------------------------------------------------------- xor
def solve_xor(data: bytes, crib=None):
    def english(b):
        freq = b" etaoinshrdlucmfwypvbgkqjxz.," + bytes([10])
        return sum(1 for c in b if c in freq) - 3 * sum(1 for c in b if c and c < 32 or c > 126)

    best = None
    for k in range(1, 256):
        score = english(bytes(x ^ k for x in data[:512]))
        if best is None or score > best[1]:
            best = (k, score)
    single = bytes(x ^ best[0] for x in data) if best else b""
    res = {"single_byte": {"key": best[0] if best else None,
                           "text": single[:200].decode("latin1")}}
    if FLAG_B.search(single):
        return _res(True, FLAG_B.search(single).group(0).decode(), "single-byte XOR",
                    ["key=%d" % best[0]])
    # repeating key, pass 1: crib-derived key search (works on short data where
    # hamming distance has too few samples). Any offset, any key length.
    for crib in (b"flag{", b"FLAG{", b"ctf{", b"CTF{"):
        for klen in range(1, 33):
            for off in range(0, min(len(data) - len(crib), 4096) + 1):
                keyb = bytearray(klen)
                for i in range(klen):
                    keyb[i] = 0
                okb = True
                for i, c in enumerate(crib):
                    pos = (off + i) % klen
                    kb = data[off + i] ^ c
                    if keyb[pos] and keyb[pos] != kb:
                        okb = False
                        break
                    keyb[pos] = kb
                if not okb or 0 in keyb[:1] and klen > 1:
                    continue
                rep = bytes(data[i] ^ keyb[i % klen] for i in range(len(data)))
                m = FLAG_B.search(rep)
                if m:
                    return _res(True, m.group(0).decode("latin1"),
                                "repeating-key XOR via crib (klen=%d off=%d)" % (klen, off),
                                [{"key": bytes(keyb).decode("latin1")}])

    # repeating key, pass 2: hamming distance
    def ham(a, b):
        return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
    cands = []
    for klen in range(2, 41):
        blocks = [data[i:i + klen] for i in range(0, min(len(data), klen * 8), klen)]
        if len(blocks) < 4:
            continue
        d = sum(ham(blocks[i], blocks[i + 1]) for i in range(len(blocks) - 1)) / (len(blocks) - 1) / klen
        cands.append((d, klen))
    cands.sort()
    bestk = None
    for d, klen in cands[:3]:
        key = bytes(max(range(256), key=lambda kk: english(
            bytes(data[i] ^ kk for i in range(j, min(len(data), j + 24 * klen), klen))))
            for j in range(klen))
        rep = bytes(data[i] ^ key[i % klen] for i in range(len(data)))
        res["repeating"] = {"key_len": klen, "key": key.decode("latin1"),
                            "text": rep[:200].decode("latin1")}
        m = FLAG_B.search(rep)
        if m:
            return _res(True, m.group(0).decode(), "repeating-key XOR (len=%d)" % klen, [res])
        if bestk is None:
            bestk = (d, klen)
    if crib:
        for off in range(0, min(len(data), 4096)):
            key = bytes(data[off + i] ^ crib[i] for i in range(len(crib)))
            if len(set(key)) <= 3:
                return _res(True, {"crib_off": off, "key": key.decode("latin1")},
                            "crib drag", [res])
    return _res(False, res, "no flag from XOR attempts", [])


# ---------------------------------------------------------------- pwn offset
def solve_offset(crash_value, upto=4096):
    """Cyclic-pattern offset from a smashed return address (pwn, mechanical)."""
    def cyc(n):
        out = bytearray()
        for a in range(ord("A"), ord("Z") + 1):
            for b in range(ord("a"), ord("z") + 1):
                for c in range(ord("0"), ord("9") + 1):
                    out += bytes((a, b, c))
                    if len(out) >= n:
                        return bytes(out[:n])
        return bytes(out[:n])

    pat = cyc(upto)
    if isinstance(crash_value, str):
        crash_value = int(crash_value, 16) if crash_value.lower().startswith("0x") else int(crash_value)
    for width in (8, 4):
        raw = (crash_value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
        idx = pat.find(raw[:4])
        if idx >= 0:
            return _res(True, {"offset": idx, "pattern": pat[idx:idx + 8].decode("latin1"),
                               "width": width},
                        "cyclic pattern lookup", ["pattern upto=%d" % upto])
    return _res(False, None, "value not found in cyclic pattern (check endianness/width)",
                ["crash=0x%x" % crash_value])


# ---------------------------------------------------------------------- CLI
MODES = {"enc", "carve", "lsb", "pcap", "prng", "rsa", "jwt", "xor"}


def main(argv):
    if len(argv) < 3 or argv[1] not in MODES:
        print("usage: solvers.py <%s> <arg> [--out DIR]" % "|".join(sorted(MODES)))
        return 2
    mode, arg = argv[1], argv[2]
    out = argv[argv.index("--out") + 1] if "--out" in argv else None
    if mode in ("enc", "carve", "lsb", "pcap", "xor"):
        data = open(arg, "rb").read() if os.path.exists(arg) else arg.encode()
    if mode == "enc":
        r = solve_enc(data)
    elif mode == "carve":
        r = solve_carve(data, out)
    elif mode == "lsb":
        r = solve_lsb(arg)
    elif mode == "pcap":
        r = solve_pcap(arg, out)
    elif mode == "prng":
        nums = [int(x) for x in re.findall(r"-?\d+", open(arg, encoding="utf-8").read() if os.path.exists(arg) else arg)]
        r = solve_mt(nums) if len(nums) >= 624 else solve_lcg(nums)
    elif mode == "rsa":
        kw = json.loads(open(arg, encoding="utf-8").read() if os.path.exists(arg) else arg)
        r = solve_rsa(**kw)
    elif mode == "jwt":
        r = solve_jwt(arg)
    else:
        r = solve_xor(data)
    print(json.dumps(r, ensure_ascii=False, indent=1, default=str))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv))
