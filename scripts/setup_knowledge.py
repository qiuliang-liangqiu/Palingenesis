#!/usr/bin/env python3
"""Download public feeds and rebuild the large offline knowledge databases.

Outputs (under <agent-dir>/knowledge/):
  - threat-kb.db : CWE / CAPEC / MITRE ATT&CK / OSV
  - cve.db       : NVD 2015+ (FTS5), enriched with Exploit-Index PoC links,
                   EPSS, CISA KEV and a 0-100 risk score when available

Usage:
  python scripts/setup_knowledge.py --agent-dir ~/.pi/agent
  python scripts/setup_knowledge.py --only threat
  python scripts/setup_knowledge.py --only cve
  python scripts/setup_knowledge.py --force
  python scripts/setup_knowledge.py --feeds-dir /path/to/cache   # reuse local feeds

Feeds are cached under <agent-dir>/knowledge/.feeds/ so re-runs are cheap.
Stdlib only. Downloads come from official/public sources; mirrors are fallbacks.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import re
import shutil
import sqlite3
import sys
import time
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0 (pi-workbench knowledge setup)"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
GH_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/?$")
GIST_RE = re.compile(r"^https://gist\.github\.com/[A-Za-z0-9_.-]+/[0-9a-fA-F]+/?$")

OSV_ECOSYSTEMS = ["PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist"]

THREAT_FEEDS = {
    "cwe": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "capec": "https://capec.mitre.org/data/xml/capec_latest.xml",
    "enterprise": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "mobile": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
    "ics": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
}

MIRRORS = [
    "https://raw.githubusercontent.com/",
    "https://ghfast.top/https://raw.githubusercontent.com/",
    "https://gh-proxy.com/https://raw.githubusercontent.com/",
]

EI_FILES = {
    "CVE_list.json": (99384832, "https://raw.githubusercontent.com/SecureWithUmer/Exploit-Index/main/data/CVE_list.json"),
    "kev.json": (100000, "https://raw.githubusercontent.com/SecureWithUmer/Exploit-Index/main/data/kev.json"),
    "epss.json": (10000000, "https://raw.githubusercontent.com/SecureWithUmer/Exploit-Index/main/data/epss.json"),
}


def log(msg):
    print("[knowledge] " + str(msg), flush=True)


def _download_once(url, dest, timeout=120):
    req = urllib.request.Request(url, headers=UA)
    tmp = str(dest) + ".part"
    with urllib.request.urlopen(req, timeout=timeout) as r, open(tmp, "wb") as fh:
        while True:
            buf = r.read(1 << 20)
            if not buf:
                break
            fh.write(buf)
    os.replace(tmp, dest)


def download(urls, dest, min_size=0, retries=3, timeout=120):
    """Download to dest, trying each url/mirror; skip if cached and large enough."""
    dest = Path(dest)
    if dest.exists() and dest.stat().st_size >= min_size and dest.stat().st_size > 0:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(retries):
        for u in urls:
            try:
                log("download %s" % u)
                _download_once(u, dest, timeout=timeout)
                if min_size and dest.stat().st_size < min_size:
                    raise IOError("short file %d < %d" % (dest.stat().st_size, min_size))
                return True
            except Exception as exc:
                log("  failed: %s" % str(exc)[:100])
                time.sleep(1)
    return False


def raw_mirrors(path):
    # path is relative to raw.githubusercontent.com/<owner>/<repo>/<branch>/
    base = "https://raw.githubusercontent.com/" + path
    rest = path.split("/", 4)
    tail = "/".join(rest[3:]) if len(rest) > 3 else path
    return [base,
            "https://ghfast.top/" + base,
            "https://gh-proxy.com/" + base]


def lname(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(el, name):
    for c in el:
        if lname(c.tag) == name:
            return "".join(c.itertext()).strip()
    return ""


def find_all(el, name):
    return [c for c in el.iter() if lname(c.tag) == name]


def parse_cwe(path):
    z = zipfile.ZipFile(path)
    name = [n for n in z.namelist() if n.endswith(".xml")][0]
    root = ET.fromstring(z.read(name))
    out = []
    for w in [e for e in root.iter() if lname(e.tag) == "Weakness"]:
        wid = w.get("ID") or ""
        if not wid.isdigit():
            continue
        mits = []
        for m in find_all(w, "Mitigation"):
            t = (child_text(m, "Description") or "".join(m.itertext())).strip()
            if t:
                mits.append(re.sub(r"\s+", " ", t)[:500])
        dets = []
        for d in find_all(w, "Detection_Method"):
            t = (child_text(d, "Description") or "".join(d.itertext())).strip()
            if t and t.lower() != "none":
                dets.append(re.sub(r"\s+", " ", t)[:300])
        rel = [r.get("CWE_ID") for r in find_all(w, "Related_Weakness") if r.get("CWE_ID")]
        out.append((wid, w.get("Name") or "", w.get("Abstraction") or "", w.get("Status") or "",
                    child_text(w, "Description"), child_text(w, "Extended_Description")[:4000],
                    "\n".join(dict.fromkeys(mits))[:3000], "\n".join(dict.fromkeys(dets))[:2000],
                    "\n".join(dict.fromkeys(t[:300] for t in [child_text(c, "Note") for c in find_all(w, "Consequence")] if t))[:1500],
                    ",".join(sorted(set(rel)))))
    return out


def parse_capec(path):
    root = ET.parse(path).getroot()
    out = []
    for a in [e for e in root.iter() if lname(e.tag) == "Attack_Pattern"]:
        aid = a.get("ID") or ""
        if not aid.isdigit():
            continue
        wl = [r.get("CWE_ID") for r in find_all(a, "Related_Weakness") if r.get("CWE_ID")]
        mits = []
        for m in find_all(a, "Mitigation"):
            t = re.sub(r"\s+", " ", "".join(m.itertext()).strip())
            if t:
                mits.append(t[:400])
        exs = []
        for e in find_all(a, "Example"):
            t = re.sub(r"\s+", " ", "".join(e.itertext()).strip())
            if t:
                exs.append(t[:300])
        rel = [r.get("Attack_Pattern_ID") for r in find_all(a, "Related_Attack_Pattern") if r.get("Attack_Pattern_ID")]
        out.append((aid, a.get("Name") or "", a.get("Abstraction") or "", a.get("Status") or "",
                    child_text(a, "Description"), child_text(a, "Extended_Description")[:4000],
                    child_text(a, "Likelihood_Of_Attack"), child_text(a, "Typical_Severity"),
                    ",".join(sorted(set(wl))), "\n".join(dict.fromkeys(mits))[:2500],
                    "\n".join(dict.fromkeys(exs))[:2000], ",".join(sorted(set(rel)))))
    return out


def parse_attack(files):
    out = {}
    for path, domain in files:
        if not os.path.exists(path):
            continue
        try:
            doc = json.load(open(path, encoding="utf-8"))
        except Exception as exc:
            log("skip attack feed %s: %s" % (os.path.basename(path), exc))
            continue
        objs = doc.get("objects", []) if isinstance(doc, dict) else doc
        by_id = {o.get("id"): o for o in objs if isinstance(o, dict)}
        mitigs = {}
        for o in objs:
            if isinstance(o, dict) and o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
                coa = by_id.get(o.get("source_ref")) or {}
                if coa.get("name"):
                    mitigs.setdefault(o.get("target_ref"), []).append(coa.get("name"))
        for o in objs:
            if not isinstance(o, dict) or o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext_id = ""
            for r in o.get("external_references") or []:
                if r.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                    ext_id = r.get("external_id") or ""
                    break
            if not ext_id:
                continue
            tactics = ",".join(sorted({p.get("phase_name", "") for p in o.get("kill_chain_phases") or [] if p.get("phase_name")}))
            row = (ext_id, o.get("name") or "", domain, (o.get("description") or "")[:5000], tactics,
                   ",".join(o.get("x_mitre_platforms") or []), (o.get("x_mitre_detection") or "")[:2000],
                   "; ".join(sorted(set(mitigs.get(o.get("id"), []))))[:2500])
            if ext_id in out and out[ext_id][2] != domain:
                old = out[ext_id]
                out[ext_id] = (old[0], old[1], old[2] + "," + domain, old[3], old[4], old[5], old[6], old[7])
            else:
                out[ext_id] = row
    return list(out.values())


def parse_osv(zips):
    rows = []
    seen = set()
    for path in zips:
        try:
            z = zipfile.ZipFile(path)
        except Exception as exc:
            log("skip OSV feed %s: %s" % (os.path.basename(path), exc))
            continue
        n = 0
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                d = json.loads(z.read(name))
            except Exception:
                continue
            oid = d.get("id") or ""
            if not oid or oid in seen:
                continue
            seen.add(oid)
            ec, pkgs, fixed = set(), set(), set()
            for a in d.get("affected") or []:
                p = a.get("package") or {}
                if p.get("ecosystem"):
                    ec.add(p["ecosystem"])
                if p.get("name"):
                    pkgs.add(p["name"])
                for r in a.get("ranges") or []:
                    for ev in r.get("events") or []:
                        if ev.get("fixed"):
                            fixed.add(ev["fixed"])
            sev = ["%s:%s" % (s.get("type", ""), s.get("score", "")) for s in d.get("severity") or []]
            refs = [r.get("url") for r in d.get("references") or [] if r.get("url")]
            rows.append((oid, ",".join(sorted(ec)), ",".join(sorted(pkgs))[:500],
                         (d.get("summary") or "")[:500], (d.get("details") or "")[:4000],
                         ",".join(sorted(d.get("aliases") or [])), ";".join(sev)[:300],
                         d.get("published") or "", ",".join(sorted(fixed))[:500],
                         json.dumps(refs[:6], ensure_ascii=False)))
            n += 1
        log("osv %s: %d" % (os.path.basename(path), n))
    return rows


def build_threat_db(agent_dir, feeds, force=False):
    kdir = Path(agent_dir) / "knowledge"
    kdir.mkdir(parents=True, exist_ok=True)
    db = kdir / "threat-kb.db"
    if db.exists() and not force:
        no = sqlite3.connect(db)
        try:
            ok = no.execute("select count(*) from cwe").fetchone()[0] > 100
        except Exception:
            ok = False
        no.close()
        if ok:
            log("threat-kb.db exists (%s), skipping (use --force)" % db)
            return True
    tdir = Path(feeds) / "threat"
    tdir.mkdir(parents=True, exist_ok=True)
    osvdir = tdir / "osv"
    osvdir.mkdir(parents=True, exist_ok=True)

    ok = True
    # small/medium feeds
    ok &= download([THREAT_FEEDS["cwe"]], tdir / "cwec_latest.xml.zip", 1000000)
    ok &= download([THREAT_FEEDS["capec"]], tdir / "capec_latest.xml", 1000000)
    for name in ("enterprise", "mobile", "ics"):
        p = "mitre-attack/attack-stix-data/master/%s-attack/%s-attack.json" % (name, name)
        ok &= download(raw_mirrors(p), tdir / (name + "-attack.json"), 100000)
    for eco in OSV_ECOSYSTEMS:
        u = "https://osv-vulnerabilities.storage.googleapis.com/%s/all.zip" % eco
        ok &= download([u], osvdir / (eco + ".zip"), 100000)
    if not ok:
        log("some threat feeds failed to download; building with available files")
    if not (tdir / "cwec_latest.xml.zip").exists() or not (tdir / "capec_latest.xml").exists():
        log("CWE/CAPEC feeds unavailable; cannot build threat-kb.db")
        return False

    cwe = parse_cwe(str(tdir / "cwec_latest.xml.zip"))
    capec = parse_capec(str(tdir / "capec_latest.xml"))
    attack = parse_attack([
        (str(tdir / "enterprise-attack.json"), "enterprise"),
        (str(tdir / "mobile-attack.json"), "mobile"),
        (str(tdir / "ics-attack.json"), "ics"),
    ])
    osv = parse_osv([str(osvdir / (e + ".zip")) for e in OSV_ECOSYSTEMS])
    tmp = str(db) + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    con = sqlite3.connect(tmp)
    con.executescript("""
    CREATE TABLE cwe(id TEXT PRIMARY KEY, name TEXT, abstraction TEXT, status TEXT, description TEXT,
        extended TEXT, mitigations TEXT, detection TEXT, consequences TEXT, related TEXT);
    CREATE VIRTUAL TABLE cwe_fts USING fts5(id, name, description, extended, content='cwe', content_rowid='rowid');
    CREATE TABLE capec(id TEXT PRIMARY KEY, name TEXT, abstraction TEXT, status TEXT, description TEXT,
        extended TEXT, likelihood TEXT, severity TEXT, weaknesses TEXT, mitigations TEXT, examples TEXT, related TEXT);
    CREATE VIRTUAL TABLE capec_fts USING fts5(id, name, description, extended, content='capec', content_rowid='rowid');
    CREATE TABLE attack(id TEXT PRIMARY KEY, name TEXT, domain TEXT, description TEXT, tactics TEXT,
        platforms TEXT, detection TEXT, mitigations TEXT);
    CREATE VIRTUAL TABLE attack_fts USING fts5(id, name, description, detection, content='attack', content_rowid='rowid');
    CREATE TABLE osv(id TEXT PRIMARY KEY, ecosystem TEXT, packages TEXT, summary TEXT, details TEXT,
        aliases TEXT, severity TEXT, published TEXT, fixed_versions TEXT, refs TEXT);
    CREATE VIRTUAL TABLE osv_fts USING fts5(id, summary, details, packages, content='osv', content_rowid='rowid');
    """)
    con.executemany("INSERT INTO cwe VALUES (?,?,?,?,?,?,?,?,?,?)", cwe)
    con.executemany("INSERT INTO capec VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", capec)
    con.executemany("INSERT INTO attack VALUES (?,?,?,?,?,?,?,?)", attack)
    con.executemany("INSERT INTO osv VALUES (?,?,?,?,?,?,?,?,?,?)", osv)
    for t in ("cwe", "capec", "attack", "osv"):
        con.execute("INSERT INTO %s_fts(%s_fts) VALUES('rebuild')" % (t, t))
    con.commit()
    con.execute("VACUUM")
    con.commit()
    con.close()
    os.replace(tmp, db)
    log("threat-kb.db written: cwe=%d capec=%d attack=%d osv=%d (%.1f MB)" % (
        len(cwe), len(capec), len(attack), len(osv), os.path.getsize(db) / 1e6))
    return len(cwe) > 0 and len(capec) > 0


def _derive_sev(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def merge_exploit_index(agent_dir, src_dir, cve_db):
    ei = Path(src_dir)
    clean = ei / "CVE_list.json"
    if not clean.exists():
        return False
    try:
        data = json.load(open(clean, encoding="utf-8"))
    except Exception as exc:
        log("cannot parse Exploit-Index: %s" % exc)
        return False
    kev = {}
    epss_raw = {}
    for name, target in (("kev.json", kev), ("epss.json", epss_raw)):
        p = ei / name
        if p.exists():
            try:
                target.update(json.load(open(p, encoding="utf-8")))
            except Exception:
                pass
    repo_freq = {}
    for rec in data.values():
        for it in (rec.get("github") or []):
            u = (it.get("url") or "") if isinstance(it, dict) else ""
            m = GH_RE.match(u)
            if m:
                k = (m.group(1) + "/" + m.group(2)).lower()
                repo_freq[k] = repo_freq.get(k, 0) + 1
    con = sqlite3.connect(cve_db)
    cur = con.cursor()
    cols = {r[1] for r in cur.execute("PRAGMA table_info(cves)")}
    for col, typ in [("epss", "REAL"), ("epss_pct", "REAL"), ("kev", "INTEGER DEFAULT 0"),
                     ("kev_vendor", "TEXT"), ("kev_product", "TEXT"), ("kev_name", "TEXT"),
                     ("risk", "REAL"), ("risk_tier", "TEXT"), ("exploit_github", "TEXT"),
                     ("exploit_nuclei", "TEXT"), ("exploit_edb", "TEXT"), ("exploit_msf", "TEXT"),
                     ("exploit_vulhub", "TEXT"), ("github_count", "INTEGER DEFAULT 0"),
                     ("github_nonagg", "INTEGER DEFAULT 0"), ("github_verified", "INTEGER DEFAULT 0"),
                     ("github_verified_nonagg", "INTEGER DEFAULT 0"),
                     ("has_exploit_index", "INTEGER DEFAULT 0")]:
        if col not in cols:
            cur.execute("ALTER TABLE cves ADD COLUMN %s %s" % (col, typ))
    con.commit()
    today = time.strftime("%Y-%m-%d")
    updated = inserted = 0
    for cid, rec in data.items():
        if not CVE_RE.match(cid):
            continue
        desc = (rec.get("description") or "").strip()
        try:
            cvss = float(rec.get("cvss")) if rec.get("cvss") is not None else None
        except Exception:
            cvss = None
        seen = set()
        gh = []
        for it in (rec.get("github") or []):
            if not isinstance(it, dict):
                continue
            u = (it.get("url") or "").strip()
            m = GH_RE.match(u)
            if not m and not GIST_RE.match(u):
                continue
            key = (m.group(1) + "/" + m.group(2)).lower() if m else u
            if key in seen:
                continue
            seen.add(key)
            tier = str(it.get("trust_tier") or "Unknown")
            try:
                sc = int(it.get("safety_score") or 0)
            except Exception:
                sc = 0
            agg = bool(m and repo_freq.get(key, 0) >= 200)
            gh.append({"u": "https://github.com/" + key if m else u, "t": tier, "s": sc, "a": agg})
        gh.sort(key=lambda x: (x["a"], x["t"] != "Verified", -x["s"]))
        urls = [x["u"] for x in gh[:12]]
        gh_nonagg = sum(1 for x in gh if not x["a"])
        gh_ver = sum(1 for x in gh if x["t"] == "Verified")
        gh_ver_nonagg = sum(1 for x in gh if x["t"] == "Verified" and not x["a"])
        nuc = sorted({str(r).strip() for r in (rec.get("nuclei") or []) if str(r).strip()})
        edb = sorted({str(r).strip() for r in (rec.get("edb") or []) if str(r).strip()})
        msf = sorted({str(r).strip() for r in (rec.get("msf") or []) if str(r).strip()})
        vul = sorted({str(r).strip() for r in (rec.get("vulhub") or []) if str(r).strip()})
        k = kev.get(cid) if isinstance(kev.get(cid), dict) else None
        e = epss_raw.get(cid) if isinstance(epss_raw.get(cid), dict) else None
        ep = ep_pct = None
        if e:
            try:
                ep = float(e.get("epss"))
                ep_pct = float(e.get("percentile"))
            except Exception:
                ep = ep_pct = None
        risk = 35.0 if k else 0.0
        if ep is not None and ep_pct is not None:
            risk += 30 * (0.5 * ep_pct + 0.5 * min(1.0, ep / 0.3))
        if cvss is not None:
            risk += 15 * cvss / 10.0
        if gh:
            risk += 5 + min(4, len(gh) - 1)
        if msf:
            risk += 6
        if nuc:
            risk += 3
        if edb:
            risk += 2
        if vul:
            risk += 1
        risk = round(min(100.0, risk), 1)
        tier_r = "critical" if risk >= 65 else "high" if risk >= 45 else "medium" if risk >= 25 else "low"
        vals = [ep, ep_pct, 1 if k else 0, (k or {}).get("vendorProject"), (k or {}).get("product"),
                (k or {}).get("vulnerabilityName"), risk, tier_r,
                json.dumps(urls, ensure_ascii=False), json.dumps(nuc, ensure_ascii=False),
                json.dumps(edb, ensure_ascii=False), json.dumps(msf, ensure_ascii=False),
                json.dumps(vul, ensure_ascii=False), len(gh), gh_nonagg, gh_ver, gh_ver_nonagg, 1]
        row = cur.execute("SELECT cvss_score, description, year FROM cves WHERE cve_id=?", (cid,)).fetchone()
        if row:
            sets = ["epss=?", "epss_pct=?", "kev=?", "kev_vendor=?", "kev_product=?", "kev_name=?",
                    "risk=?", "risk_tier=?", "exploit_github=?", "exploit_nuclei=?", "exploit_edb=?",
                    "exploit_msf=?", "exploit_vulhub=?", "github_count=?", "github_nonagg=?",
                    "github_verified=?", "github_verified_nonagg=?", "has_exploit_index=?"]
            v = list(vals)
            if (row[0] is None or row[0] == 0) and cvss is not None:
                sets.append("cvss_score=?"); v.append(cvss)
            if not (row[1] or "").strip() and desc:
                sets.append("description=?"); v.append(desc)
            v.append(cid)
            cur.execute("UPDATE cves SET " + ",".join(sets) + " WHERE cve_id=?", v)
            updated += 1
        else:
            year = int(cid.split("-")[1])
            cur.execute("INSERT OR IGNORE INTO cves(cve_id,product,cvss_score,cvss_severity,year,description,poc_ref) VALUES (?,?,?,?,?,?,?)",
                        (cid, (k or {}).get("product") or "", cvss, _derive_sev(cvss) if cvss is not None else "", year, desc, ""))
            sets = ["epss=?", "epss_pct=?", "kev=?", "kev_vendor=?", "kev_product=?", "kev_name=?",
                    "risk=?", "risk_tier=?", "exploit_github=?", "exploit_nuclei=?", "exploit_edb=?",
                    "exploit_msf=?", "exploit_vulhub=?", "github_count=?", "github_nonagg=?",
                    "github_verified=?", "github_verified_nonagg=?", "has_exploit_index=?"]
            cur.execute("UPDATE cves SET " + ",".join(sets) + " WHERE cve_id=?", list(vals) + [cid])
            inserted += 1
        if (updated + inserted) % 20000 == 0:
            con.commit()
    con.commit()
    cur.execute("INSERT INTO cves_fts(cves_fts) VALUES('rebuild')")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_cves_risk ON cves(risk)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves(kev)")
    con.commit()
    con.execute("VACUUM")
    con.commit()
    n = cur.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    con.close()
    log("exploit-index merged into cve.db: updated=%d inserted=%d total=%d" % (updated, inserted, n))
    return True


def build_cve_db(agent_dir, feeds, force=False, with_ei=True):
    kdir = Path(agent_dir) / "knowledge"
    kdir.mkdir(parents=True, exist_ok=True)
    db = kdir / "cve.db"
    feeds = Path(feeds)
    nvddir = feeds / "nvd"
    nvddir.mkdir(parents=True, exist_ok=True)
    map_path = kdir / "nuclei-cve-map.json"
    cve_fts = Path(agent_dir) / "bin" / "rgkit" / "cve_fts.py"
    if not cve_fts.exists():
        cve_fts = Path(__file__).resolve().parent.parent / "agent" / "bin" / "rgkit" / "cve_fts.py"
    cur_year = time.localtime().tm_year
    ok = True
    for y in range(2015, cur_year + 1):
        p = nvddir / ("nvdcve-2.0-%d.json.gz" % y)
        if not download(["https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%d.json.gz" % y], p, 100000):
            log("NVD feed %d failed" % y)
            ok = False
    if not ok and not any(nvddir.glob("nvdcve-2.0-*.json.gz")):
        return False
    if force or not db.exists():
        cmd = [sys.executable, str(cve_fts), "build-nvd", "--feeds", str(nvddir), "--db", str(db), "--map", str(map_path)]
        log("building cve.db from NVD ...")
        import subprocess
        rc = subprocess.call(cmd)
        if rc != 0:
            return False
    else:
        log("cve.db exists (%s), skipping NVD rebuild (use --force)" % db)
    if with_ei:
        eidir = feeds / "exploit-index"
        eidir.mkdir(parents=True, exist_ok=True)
        for fname, (minsize, url) in EI_FILES.items():
            ok2 = download(raw_mirrors(url.replace("https://raw.githubusercontent.com/", "")), eidir / fname, minsize)
            if not ok2:
                log("Exploit-Index %s unavailable; continuing without it" % fname)
        if (eidir / "CVE_list.json").exists():
            merge_exploit_index(agent_dir, eidir, db)
        else:
            log("Exploit-Index not downloaded; cve.db remains NVD-only")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agent-dir", default=os.path.expanduser("~/.pi/agent"))
    ap.add_argument("--feeds-dir", default="")
    ap.add_argument("--only", default="all", choices=["all", "threat", "cve"])
    ap.add_argument("--force", action="store_true", help="rebuild even if the DB already exists")
    ap.add_argument("--no-exploit-index", action="store_true")
    a = ap.parse_args()
    agent_dir = os.path.abspath(os.path.expanduser(a.agent_dir))
    feeds = a.feeds_dir or os.environ.get("PI_KNOWLEDGE_FEEDS") or os.path.join(agent_dir, "knowledge", ".feeds")
    ok = True
    if a.only in ("all", "threat"):
        ok &= build_threat_db(agent_dir, feeds, a.force)
    if a.only in ("all", "cve"):
        ok &= build_cve_db(agent_dir, feeds, a.force, not a.no_exploit_index)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
