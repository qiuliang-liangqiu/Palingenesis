#!/usr/bin/env python3
"""rgkit.envcheck - know your environment before you plan (and stop losing time to it).

Absorbs the recurring, expensive surprises:
  * no native objdump/gdb/r2/ghidra on Windows -> RE only via python libs
  * WSL not installed / needs admin -> cannot fall back to Linux tooling
  * console is GBK -> printing Chinese/emoji from python raises UnicodeEncodeError
  * PATH has only the WindowsApps python3 stub

Commands
    python bin/rgkit.py env            # human table
    python bin/rgkit.py env --json
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

PY_LIBS = ["capstone", "elftools", "unicorn", "keystone", "pwn", "requests",
           "Crypto", "z3", "angr", "yara"]
TOOLS = ["objdump", "readelf", "nm", "gdb", "r2", "radare2", "ghidra", "java",
         "curl", "nc", "ncat", "socat", "ssh", "sshpass", "python3", "git",
         "wsl", "docker", "qemu-system-x86_64", "checksec", "patchelf",
         "binwalk", "exiftool", "tshark", "ffuf", "nuclei", "sqlmap"]


def libs():
    out = {}
    for m in PY_LIBS:
        try:
            __import__(m)
            out[m] = "ok"
        except Exception as e:  # noqa: BLE001
            out[m] = "missing (%s)" % type(e).__name__
    return out


def tools():
    out = {}
    for t in TOOLS:
        out[t] = shutil.which(t) or ""
    return out


def wsl():
    exe = shutil.which("wsl")
    if not exe:
        return {"installed": False}
    try:
        p = subprocess.run([exe, "-l", "-q"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=20)
        distros = [d.strip() for d in (p.stdout or "").replace("\0", "").splitlines() if d.strip()]
        return {"installed": True, "distros": distros, "rc": p.returncode}
    except Exception as e:  # noqa: BLE001
        return {"installed": True, "error": type(e).__name__}


def ssh_hosts():
    p = os.path.expanduser("~/.ssh/config")
    if not os.path.exists(p):
        return []
    hosts = []
    try:
        for line in open(p, encoding="utf-8", errors="replace"):
            m = line.strip().split()
            if len(m) >= 2 and m[0].lower() == "host":
                hosts.append(m[1])
    except Exception:
        pass
    return hosts


def encoding():
    probe = "中文编码探针"
    info = {"stdout": getattr(sys.stdout, "encoding", None),
            "fs": sys.getfilesystemencoding(),
            "preferred": os.environ.get("PYTHONIOENCODING")}
    try:
        print(probe, end="")
        print("\r", end="")
        info["console_ok"] = True
    except Exception as e:  # noqa: BLE001
        info["console_ok"] = False
        info["error"] = type(e).__name__
    info["advice"] = ("" if info["console_ok"]
                      else "prefix every command with PYTHONIOENCODING=utf-8")
    return info


def run(as_json=False):
    rep = {"python": sys.version.split()[0], "exe": sys.executable,
           "cwd": os.getcwd(), "libs": libs(), "tools": tools(),
           "wsl": wsl(), "ssh_hosts": ssh_hosts(), "encoding": encoding()}
    have = [k for k, v in rep["tools"].items() if v]
    miss = [k for k, v in rep["tools"].items() if not v]
    rep["verdict"] = {
        "re_route": ("python-libs" if not all(rep["tools"].get(t) for t in
                                              ("objdump", "gdb", "r2"))
                     else "native"),
        "linux_route": ("wsl" if rep["wsl"].get("distros") else
                        ("ssh" if rep["ssh_hosts"] else "none")),
        "tools_present": len(have), "tools_missing": len(miss),
        "missing_critical": [t for t in ("curl", "python3") if not rep["tools"].get(t)],
    }
    if as_json:
        return json.dumps(rep, ensure_ascii=False, indent=1)
    v = rep["verdict"]
    lines = ["python %s  (%s)" % (rep["python"], rep["exe"]),
             "RE route : %s   (objdump=%s gdb=%s r2=%s)" % (
                 v["re_route"], rep["tools"]["objdump"] or "-",
                 rep["tools"]["gdb"] or "-", rep["tools"]["r2"] or "-"),
             "linux     : %s   wsl=%s ssh_hosts=%s" % (
                 v["linux_route"],
                 ",".join(rep["wsl"].get("distros") or []) or "-",
                 ",".join(rep["ssh_hosts"][:4]) or "-"),
             "py libs   : " + ", ".join("%s=%s" % (k, "ok" if s == "ok" else "X")
                                        for k, s in rep["libs"].items()),
             "tools     : %d present, %d missing%s" % (
                 v["tools_present"], v["tools_missing"],
                 ("" if not v["missing_critical"] else
                  "  CRITICAL: " + ",".join(v["missing_critical"]))),
             "encoding  : stdout=%s fs=%s %s" % (
                 rep["encoding"]["stdout"], rep["encoding"]["fs"],
                 rep["encoding"]["advice"])]
    if v["re_route"] == "python-libs":
        lines.append("note: no native RE tools -> use capstone+pyelftools+unicorn "
                     "(see bin/rgkit/README.md 'RE without Linux')")
    return "\n".join(lines)


if __name__ == "__main__":
    print(run("--json" in sys.argv))
