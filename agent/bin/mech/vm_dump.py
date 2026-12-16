#!/usr/bin/env python3
"""Emulate a self-contained checker/VM routine and dump the plaintext it hides.

Target shape (f2-05 style): a validator takes an access code, then a VM routine
decrypts a blob into memory but prints '.' per byte instead of the bytes. Running
the binary gives dots; emulating the routine and scanning memory gives the flag.

Usage:
    vm_dump.py --elf validator [--entry 0x12b0] [--arg 0x...] [--argstr <ACCESS_CODE>]
               [--until <STOP_ADDR>] [--max-insns 20000000] [--watch <BUF_ADDR>:128]

Notes:
  * PT_LOAD segments are mapped with p_memsz (so .bss is writable/readable).
  * For --argstr the argv[1] string is written into the stack and argv is built
    so `main(argc, argv)` sees it (SysV 64-bit and cdecl 32-bit layouts).
  * After the run every mapped page is scanned for printable runs >= 16 chars
    that contain "flag{" (case-insensitive); the watch range is always printed.
"""
from __future__ import annotations

import argparse
import re
import sys

try:
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UC_HOOK_CODE
    from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_RSP
except ImportError as exc:  # pragma: no cover
    sys.exit("need pyelftools + unicorn: %s" % exc)

PRINTABLE = re.compile(rb"[ -~]{16,}")
FLAGISH = re.compile(rb"[A-Za-z0-9_]{2,24}\{[ -~]{3,90}?\}")


def load_elf(path: str):
    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        is64 = elf.elfclass == 64
        segs = []
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            segs.append((seg["p_vaddr"], seg.data(), seg["p_memsz"]))
        entry = elf.header["e_entry"]
    return is64, segs, entry


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--entry", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--until", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--max-insns", type=int, default=20_000_000)
    ap.add_argument("--watch", default="")
    ap.add_argument("--arg", type=lambda x: int(x, 0), default=None)
    ap.add_argument("--argstr", default="")
    ap.add_argument("--stack-size", type=lambda x: int(x, 0), default=0x40000)
    a = ap.parse_args()

    is64, segs, elf_entry = load_elf(a.elf)
    entry = a.entry if a.entry is not None else elf_entry
    uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)

    ranges = []
    for vaddr, data, memsz in segs:
        page = vaddr & ~0xFFF
        size = ((vaddr - page) + max(memsz, len(data)) + 0xFFF) & ~0xFFF
        try:
            uc.mem_map(page, size)
        except Exception:
            pass
        if data:
            uc.mem_write(vaddr, data)
        ranges.append((page, size))

    wordsz = 8 if is64 else 4
    top = 0x7FFF0000
    base = top - a.stack_size
    uc.mem_map(base & ~0xFFF, (a.stack_size + 0x2000) & ~0xFFF)
    sp = top - 0x200

    argv: list[int] = []
    if a.argstr:
        sbytes = a.argstr.encode() + b"\x00"
        sp -= len(sbytes)
        uc.mem_write(sp, sbytes)
        argv.append(sp)
    if a.arg is not None:
        sp -= wordsz
        uc.mem_write(sp, a.arg.to_bytes(wordsz, "little"))
        argv.append(sp)
    argv.insert(0, 0x0)  # argv[0]
    for w in reversed(argv):
        sp -= wordsz
        uc.mem_write(sp, w.to_bytes(wordsz, "little"))
    argc = len(argv)
    sp -= wordsz
    uc.mem_write(sp, argc.to_bytes(wordsz, "little"))
    sp -= wordsz
    uc.mem_write(sp, (0).to_bytes(wordsz, "little"))  # return address -> unmapped
    uc.reg_write(UC_X86_REG_RSP if is64 else UC_X86_REG_ESP, sp)

    insn = {"n": 0}

    def hook(uc_, address, size, _):
        insn["n"] += 1
        if a.until and address == a.until:
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    print("[vm_dump] elf=%s entry=0x%x sp=0x%x argc=%d" % (a.elf, entry, sp, argc), flush=True)
    try:
        uc.emu_start(entry, 0, count=a.max_insns)
    except Exception as exc:
        print("[vm_dump] stopped: %s (insns=%d)" % (exc, insn["n"]), flush=True)
    else:
        print("[vm_dump] done insns=%d" % insn["n"], flush=True)

    if a.watch:
        rng, _, size = a.watch.partition(":")
        start = int(rng, 0)
        n = int(size or "128", 0)
        try:
            print("[watch 0x%x] %r" % (start, bytes(uc.mem_read(start, n))))
        except Exception as exc:
            print("[watch] read failed: %s" % exc)

    hits = 0
    for page, size in ranges:
        try:
            live = bytes(uc.mem_read(page, size))
        except Exception:
            continue
        for m in PRINTABLE.finditer(live):
            s = m.group(0)
            if b"flag{" in s.lower() or FLAGISH.search(s):
                print("[FLAG?] 0x%x %r" % (page + m.start(), s[:120]))
                hits += 1
    print("[vm_dump] candidates: %d" % hits)
    return 0 if hits else 1


if __name__ == "__main__":
    raise SystemExit(main())
