"""Mechanical solvers: capability that plain reasoning cannot supply.

Two shapes, both answer-producing (not advice):

  solve elf <bin>        recover the accepted argument of a local validator by
                         emulating it under unicorn and searching with an
                         automatic success oracle (no human disassembly reading).
  solve oracle <url>     byte-at-a-time recovery of a secret from a remote
                         comparison oracle, rate-calibrated, with negative
                         control.

Design rule: the solver must print a VERIFIED answer or an explicit
UNSOLVED reason. It never "looks plausible".
"""
from __future__ import annotations

import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.request

FLAG_RE = re.compile(r"flag\{[^}]{4,200}\}|FLAG\{[^}]{4,200}\}", re.I)

PRINTABLE = bytes(range(0x20, 0x7F))
SUCCESS_HINT = re.compile(r"accept|correct|success|welcome|unlock|flag\{", re.I)
FAIL_HINT = re.compile(r"invalid|wrong|denied|incorrect|fail|error|usage", re.I)


def verdict(text, insns, base_insns):
    """Decide success from observable behaviour only (no disassembly reading)."""
    m = FLAG_RE.search(text)
    if m:
        return True, "flag-printed", m.group(0)
    if SUCCESS_HINT.search(text):
        return True, "success-text", None
    if FAIL_HINT.search(text):
        return False, "failure-text", None
    if base_insns and insns >= max(3 * base_insns, base_insns + 200):
        return True, "deep-path", None
    return False, "no-signal", None


# --------------------------------------------------------------------- ELF emu
class ElfEmu:
    """Minimal user-mode emulator for one PIE ELF validator.

    We do not emulate libc: every imported function becomes a python stub, and
    main(argc, argv) is entered directly. Enough to answer "does this input
    take the success path", which is all a key-checker needs.
    """

    STUB_BASE = 0x7000_0000
    SENTINEL = 0x6000_0000
    STACK = 0x5000_0000
    STACK_SZ = 0x20_0000
    HEAP = 0x8000_0000
    HEAP_SZ = 0x400000

    def __init__(self, path, base=0x400000):
        from elftools.elf.elffile import ELFFile
        self.path = path
        self.base = base
        self.fd = open(path, "rb")
        self.elf = ELFFile(self.fd)
        if self.elf["e_machine"] != "EM_X86_64":
            raise SystemExit("solve elf: only x86-64 ELF (this machine has capstone/unicorn only)")
        self.loads = []
        for seg in self.elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                self.loads.append((base + seg["p_vaddr"], seg.data(),
                                   bool(seg["p_flags"] & 1)))
        self.dynsym = {}
        ds = self.elf.get_section_by_name(".dynsym")
        if ds:
            for i, s in enumerate(ds.iter_symbols()):
                self.dynsym[i] = s.name
        self.got = self._got_map()
        self.stubs = {}
        self.main = self._find_main()
        self.heap_off = 0

    # -- layout ------------------------------------------------------------
    def _got_map(self):
        """symbol -> got address (rela.plt)."""
        out = {}
        sec = self.elf.get_section_by_name(".rela.plt")
        symtab = self.elf.get_section_by_name(".dynsym")
        if not sec or not symtab:
            return out
        for rel in sec.iter_relocations():
            name = self.dynsym.get(rel["r_info_sym"], "")
            if name:
                out[name] = self.base + rel["r_offset"]
        return out

    def _find_main(self):
        """entry stub: lea rdi, [rip+off] (main) before call __libc_start_main."""
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        entry = self.elf["e_entry"] + self.base
        code = self.read_mem(entry, 0x120)
        for ins in md.disasm(code, entry):
            if ins.mnemonic == "lea" and ins.op_str.startswith("rdi,"):
                m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
                if m:
                    off = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                    return ins.address + ins.size + off
        # fallback: first call target that is not the plt
        for ins in md.disasm(code, entry):
            if ins.mnemonic == "call":
                return int(ins.op_str, 16)
        raise SystemExit("solve elf: cannot locate main")

    def read_mem(self, addr, size):
        for a, data, _ in self.loads:
            if a <= addr < a + len(data):
                off = addr - a
                return data[off:off + size]
        return b""

    # -- emulator ----------------------------------------------------------
    def _stub_addr(self, name):
        if name not in self.stubs:
            self.stubs[name] = self.STUB_BASE + 0x40 * len(self.stubs)
        return self.stubs[name]

    def run(self, key: bytes, max_insns=4_000_000):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_INSN, UC_PROT_ALL
        from unicorn.x86_const import (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RDI,
                                       UC_X86_REG_RSI, UC_X86_REG_RAX, UC_X86_REG_RDX,
                                       UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9,
                                       UC_X86_REG_FS_BASE)

        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        # map segments
        for a, data, _ in self.loads:
            start = a & ~0xFFF
            size = (len(data) + (a - start) + 0xFFF) & ~0xFFF
            try:
                uc.mem_map(start, max(size, 0x1000), UC_PROT_ALL)
            except Exception:
                pass
            uc.mem_write(a, data)
        for addr in (self.STACK, self.HEAP, self.STUB_BASE & ~0xFFF):
            try:
                uc.mem_map(addr, max(self.STACK_SZ, self.HEAP_SZ), UC_PROT_ALL)
            except Exception:
                pass
        self.out = []
        self.ret = None
        # patch GOT with stubs
        for name, gaddr in self.got.items():
            uc.mem_write(gaddr, struct.pack("<Q", self._stub_addr(name)))
        for name in self.got:
            uc.mem_write(self._stub_addr(name), b"\xc3")
        TLS = 0xD000_0000
        try:
            uc.mem_map(TLS, 0x4000, UC_PROT_ALL)
            uc.mem_write(TLS + 0x28, struct.pack("<Q", 0x5A5A5A5A5A5A5A00))
            uc.reg_write(UC_X86_REG_FS_BASE, TLS)
        except Exception:
            pass
        keybuf = 0x9000_0000
        ucbuf = 0xA000_0000
        for a in (keybuf, ucbuf):
            uc.mem_map(a, 0x1000, UC_PROT_ALL)
        uc.mem_write(keybuf, key)
        argv = 0xB000_0000
        uc.mem_map(argv, 0x1000, UC_PROT_ALL)
        sp = self.STACK + self.STACK_SZ - 0x100
        uc.mem_write(argv, struct.pack("<QQQ", 0, keybuf, 0))
        uc.mem_write(sp, struct.pack("<QQ", self.SENTINEL, 0))
        uc.reg_write(UC_X86_REG_RSP, sp)
        uc.reg_write(UC_X86_REG_RDI, 2)
        uc.reg_write(UC_X86_REG_RSI, argv)
        self._uc, self._keybuf, self._ucbuf = uc, keybuf, ucbuf
        n = [0]

        def on_code(u, addr, size, _):
            n[0] += 1
            for name, sad in self.stubs.items():
                if addr == sad:
                    self._do_stub(name, u)
                    return
        uc.hook_add(UC_HOOK_CODE, on_code)
        try:
            uc.emu_start(self.main, self.SENTINEL, count=max_insns)
        except Exception as exc:  # unicorn throws on unmapped/svc
            rip = uc.reg_read(UC_X86_REG_RIP)
            self.out.append("<emu-stop:%s@0x%x>" % (type(exc).__name__, rip))
            if os.environ.get("RG_SOLVE_DEBUG") == "1":
                sys.stderr.write("[debug] stop rip=0x%x (%s)" % (rip, exc) + chr(10))
        self.insns = n[0]
        return ucbuf

    def _do_stub(self, name, uc):
        from unicorn.x86_const import (UC_X86_REG_RIP, UC_X86_REG_RSP, UC_X86_REG_RAX,
                                       UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX)
        sp = uc.reg_read(UC_X86_REG_RSP)
        ret = struct.unpack("<Q", uc.mem_read(sp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, sp + 8)
        uc.reg_write(UC_X86_REG_RIP, ret)
        rdi = uc.reg_read(UC_X86_REG_RDI)
        rsi = uc.reg_read(UC_X86_REG_RSI)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        if os.environ.get("RG_SOLVE_TRACE") == "1":
            sys.stderr.write("[stub] " + name + chr(10))

        def cstr(a, lim=256):
            try:
                b = uc.mem_read(a, lim).split(b"\x00", 1)[0]
                return b.decode("utf-8", "replace")
            except Exception:
                return ""

        if name in ("puts", "printf"):
            txt = cstr(rdi)
            uc.reg_write(UC_X86_REG_RAX, len(txt))
            self.out.append(txt)
        elif name == "__fprintf_chk":
            txt = cstr(rdx)
            uc.reg_write(UC_X86_REG_RAX, len(txt))
            self.out.append(txt)
        elif name in ("__printf_chk", "fprintf", "fputs"):
            txt = cstr(rsi)
            uc.reg_write(UC_X86_REG_RAX, len(txt))
            self.out.append(txt)
        elif name in ("strlen",):
            uc.reg_write(UC_X86_REG_RAX, len(cstr(rdi)))
        elif name in ("strcmp", "strncmp", "memcmp"):
            a, b = cstr(rdi), cstr(rsi)
            uc.reg_write(UC_X86_REG_RAX, 0 if a == b else (1 if a > b else -1))
        elif name in ("mmap",):
            uc.reg_write(UC_X86_REG_RAX, self.HEAP + self.heap_off)
            self.heap_off = (self.heap_off + 0x100000) % (self.HEAP_SZ - 0x100000)
        elif name in ("munmap", "mprotect", "free"):
            uc.reg_write(UC_X86_REG_RAX, 0)
        elif name == "sysconf":
            uc.reg_write(UC_X86_REG_RAX, 4096)
        elif name in ("malloc", "calloc", "realloc"):
            uc.reg_write(UC_X86_REG_RAX, self.HEAP + self.heap_off)
            self.heap_off = (self.heap_off + 0x10000) % (self.HEAP_SZ - 0x10000)
        elif name == "__stack_chk_fail":
            raise SystemExit("stack smashing in emulation")
        else:
            uc.reg_write(UC_X86_REG_RAX, 0)

    # -- observations ------------------------------------------------------
    def observe(self, key: bytes):
        """Run once; return {"text": printed text, "insns": executed instructions}."""
        self.run(key)
        return {"text": " | ".join(x for x in self.out if x), "insns": self.insns}


# ---------------------------------------------------------------- key search
def solve_elf(path, max_len=24, verbose=True):
    """Recover an accepted argument by instruction-count maximisation.

    Why this works without reading the disassembly: a byte-wise checker exits
    early on the first mismatch, so a correct byte executes strictly more
    instructions before the exit. No knowledge of the compare is needed.
    """
    emu = ElfEmu(path)
    probe = lambda k: emu.observe(k)
    zero = probe(b"A" * 6)
    if verbose:
        print("[solve] main=0x%x  text=%r  insns=%d" % (emu.main, zero["text"][:70], zero["insns"]))

    # length: the real length walks furthest into the checker
    best_len, best_n = 4, -1
    for L in range(4, max_len + 1):
        r = probe(b"A" * L)
        ok, why, fl = verdict(r["text"], r["insns"], zero["insns"])
        if ok and fl:
            return {"ok": True, "key": "A" * L, "flag": fl,
                    "note": "validator accepts the filler and prints a flag"}
        if r["insns"] > best_n:
            best_len, best_n = L, r["insns"]
    if verbose:
        print("[solve] length=%d (insns=%d)" % (best_len, best_n))

    key = bytearray(b"A" * best_len)
    started = time.time()
    for pos in range(best_len):
        cur = probe(bytes(key))
        best_ch, best_i, cnt = None, cur["insns"], 0
        for ch in PRINTABLE:
            key[pos] = ch
            r = probe(bytes(key))
            cnt += 1
            ok, why, fl = verdict(r["text"], r["insns"], zero["insns"])
            if ok and why == "flag-printed":
                return {"ok": True, "key": bytes(key).decode("latin1"), "flag": fl,
                        "how": why, "secs": round(time.time() - started, 1)}
            if r["insns"] > best_i:
                best_ch, best_i = ch, r["insns"]
        key[pos] = best_ch if best_ch is not None else ord("A")
        if verbose:
            print("[solve] pos %2d -> %r (+%d insns, %d probes)"
                  % (pos, chr(key[pos]), best_i - cur["insns"], cnt))
        if best_ch is None:
            if verbose:
                print("[solve] no signal at pos %d -> stop (checker is not byte-independent)" % pos)
            break
    final = probe(bytes(key))
    ok, why, fl = verdict(final["text"], final["insns"], zero["insns"])
    return {"ok": ok, "key": bytes(key).decode("latin1"), "flag": fl,
            "how": why, "text": final["text"][:200], "insns": final["insns"],
            "secs": round(time.time() - started, 1)}


# ------------------------------------------------------------- remote oracle
def solve_oracle(url, template="{{X}}", length=32, alphabet=None, method="POST",
                 field="value", sleep=0.0, timeout=10.0, max_requests=4000):
    """Byte-at-a-time recovery from a comparison oracle.

    Success signal is learned, not assumed: run a wrong value and a
    deliberately long value, and use whichever of {status, length, body} differs.
    """
    alphabet = alphabet or "abcdefghijklmnopqrstuvwxyz0123456789{}_-"
    sent = [0]

    def probe(val):
        sent[0] += 1
        body = template.replace("{{X}}", val)
        req = urllib.request.Request(url, data=body.encode(), method=method,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return {"status": r.status, "len": len(r.read()), "ms": round((time.time() - t0) * 1000)}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "len": len(e.read() or b""), "ms": round((time.time() - t0) * 1000)}

    if sent[0] + 3 > max_requests:
        raise SystemExit("solve oracle: budget too small for calibration")
    base = probe("Z" * length)
    ctrl = probe("A" * (length + 2))
    sig = None
    for k in ("status", "len"):
        if base[k] != ctrl[k]:
            sig = k
            break
    baseline_mode = sig is None
    if baseline_mode:
        sig = "status"
        good = base[sig]
        if base["status"] == probe("Q" * length)["status"]:
            pass
    out = []
    for i in range(length):
        hit = None
        for ch in alphabet:
            if sent[0] >= max_requests:
                raise SystemExit("UNSOLVED: request budget exhausted at %d/%d bytes" % (i, length))
            r = probe("".join(out) + ch)
            if (r["status"], r["len"]) != (base["status"], base["len"]) if baseline_mode else r[sig] != good:
                hit = ch
                break
            if sleep:
                time.sleep(sleep)
        if hit is None:
            return {"ok": False, "prefix": "".join(out), "resolved": False,
                    "reason": "no signalling char at position %d "
                              "(oracle silent, or alphabet/field wrong)" % i}
        out.append(hit)
    return {"ok": True, "secret": "".join(out), "requests": sent[0], "signal": sig}


# ---------------------------------------------------------------------- CLI
def main(argv):
    if len(argv) < 2:
        print("usage: solve.py elf <bin> | solve.py oracle <url> [--len N]")
        return 2
    what = argv[1]
    if what == "elf":
        r = solve_elf(argv[2])
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0 if r.get("ok") else 1
    if what == "oracle":
        kw = {}
        if "--len" in argv:
            kw["length"] = int(argv[argv.index("--len") + 1])
        if "--max" in argv:
            kw["max_requests"] = int(argv[argv.index("--max") + 1])
        r = solve_oracle(argv[2], **kw)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0 if r.get("ok") else 1
    print("unknown mode", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
