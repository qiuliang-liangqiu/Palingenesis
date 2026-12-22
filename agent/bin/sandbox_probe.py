#!/usr/bin/env python3
"""Probe container isolation capabilities (mount/net namespace, iptables, bwrap).

Writes JSON to /work/sandbox-capabilities.json (or --out). Used by the adapter to
select the strongest available worker sandbox tier without failing the run.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

WORK = Path(os.environ.get("TBENCH_WORK_DIR") or "/work")


def _run(cmd: list[str], timeout: float = 5.0) -> bool:
    try:
        p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
        return p.returncode == 0
    except Exception:
        return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(WORK / "sandbox-capabilities.json"))
    a = ap.parse_args()
    cap_eff = ""
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("CapEff:"):
                cap_eff = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    data = {
        "ts": time.time(),
        "euid": os.geteuid() if hasattr(os, "geteuid") else None,
        "cap_eff": cap_eff,
        "unshare_mount": shutil.which("unshare") is not None and _run(["unshare", "-m", "true"]),
        "unshare_net": shutil.which("unshare") is not None and _run(["unshare", "-n", "true"]),
        "unshare_user": shutil.which("unshare") is not None and _run(["unshare", "-Ur", "true"]),
        "iptables": shutil.which("iptables") is not None and _run(["iptables", "-L"], timeout=4.0),
        "nft": shutil.which("nft") is not None and _run(["nft", "list", "ruleset"], timeout=4.0),
        "bwrap": shutil.which("bwrap") is not None,
        "proxy": shutil.which("socat") is not None or shutil.which("ncat") is not None,
    }
    data["tier"] = (
        "net_mount_ns" if data["unshare_mount"] and data["unshare_net"] and (data["iptables"] or data["nft"])
        else "mount_ns" if data["unshare_mount"] or data["unshare_user"]
        else "process_proxy_only"
    )
    out = Path(a.out)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass
    print(json.dumps(data, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
