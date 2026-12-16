#!/usr/bin/env python3
"""vulndb.py - local offline vulnerability knowledge base.

Sources (all public, no API key):
  exploitdb   files_exploits.csv (10MB)        -> exploit index       (searchsploit -w)
  kev         CISA Known Exploited Vulnerabilities                        (~1.5MB)
  epss        FIRST EPSS current scores                                   (~3MB)
  nvd         NVD CVE 2.0 feeds, selected years                           (~25MB/y)
  nuclei      projectdiscovery/nuclei-templates YAML                      (~100MB)
  osv         OSV per-ecosystem all.zip (PyPI/Go/Maven/crates/NuGet/...)  (4-40MB each)

Usage:
  python vulndb.py update [--only kev,epss,exploitdb,nvd,nuclei,osv]
                          [--nvd-years 2023,2024,2025] [--osv-ecosystems PyPI,Go]
  python vulndb.py stats
  python vulndb.py cve CVE-2021-4034 [--json]
  python vulndb.py search pwnkit [--limit 10]
  python vulndb.py exploit apache 2.4.49 [--limit 10]
  python vulndb.py pkg PyPI jinja2 2.10 [--json]
  python vulndb.py pkg npm lodash 4.17.0        (npm not downloaded by default -> online OSV)
"""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sqlite3
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

ROOT = Path(os.path.expanduser("~")) / ".pi" / "agent" / "vulndb"
RAW = ROOT / "raw"
DB = ROOT / "vulndb.sqlite"
UA = "vulndb/1.0 (+local)"

URLS = {
    "exploitdb": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://epss.cyentia.com/epss_scores-current.csv.gz",
    "nuclei": "https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main",
    "nvd": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz",
    "osv": "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip",
}

DEFAULT_NVD_YEARS = "2023,2024,2025,modified"
DEFAULT_OSV = "PyPI,Go,Maven,crates.io,NuGet,Packagist"


# ---------------------------------------------------------------- utilities
def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def http_download(url: str, dest: Path, retries: int = 3) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
                total = int(r.headers.get("Content-Length") or 0)
                done = 0
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    done += len(chunk)
                    if total and done % (20 << 20) < (1 << 20):
                        log(f"    {dest.name}: {done/1e6:.0f}/{total/1e6:.0f} MB")
            tmp.replace(dest)
            log(f"  ok {dest.name} ({dest.stat().st_size/1e6:.1f} MB)")
            return dest
        except Exception as e:  # noqa: BLE001
            log(f"  ! {url} attempt {attempt}: {e}")
            time.sleep(3 * attempt)
    # curl fallback (some CDNs break python's TLS stack; curl negotiates fine)
    try:
        r = subprocess.run(["curl", "-sSL", "--retry", "3", "-o", str(tmp), url],
                           capture_output=True, text=True, timeout=600)
        if r.returncode == 0 and tmp.exists() and tmp.stat().st_size > 0:
            tmp.replace(dest)
            log(f"  ok(curl) {dest.name} ({dest.stat().st_size/1e6:.1f} MB)")
            return dest
    except Exception as e:  # noqa: BLE001
        log(f"  ! curl fallback: {e}")
    raise SystemExit(f"download failed: {url}")


def conn() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def ensure_schema(c: sqlite3.Connection) -> None:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS cve(
            id TEXT PRIMARY KEY, published TEXT, modified TEXT,
            score REAL, severity TEXT, descr TEXT, cwe TEXT,
            products TEXT, refs TEXT);
        CREATE TABLE IF NOT EXISTS kev(
            cve TEXT PRIMARY KEY, name TEXT, ransomware TEXT, added TEXT);
        CREATE TABLE IF NOT EXISTS epss(
            cve TEXT PRIMARY KEY, score REAL, pct REAL);
        CREATE INDEX IF NOT EXISTS cve_score ON cve(score);
        CREATE TABLE IF NOT EXISTS exploits(
            rid INTEGER PRIMARY KEY, edb INTEGER, file TEXT, descr TEXT, date TEXT,
            author TEXT, type TEXT, platform TEXT, verified INTEGER,
            codes TEXT, tags TEXT);
        CREATE TABLE IF NOT EXISTS nuclei(
            path TEXT PRIMARY KEY, name TEXT, severity TEXT, cves TEXT, tags TEXT);
        CREATE TABLE IF NOT EXISTS osv(
            vid TEXT, ecosystem TEXT, pkg TEXT, summary TEXT, aliases TEXT,
            severity TEXT, published TEXT, ranges TEXT,
            PRIMARY KEY(vid, ecosystem, pkg));
        CREATE INDEX IF NOT EXISTS osv_pkg ON osv(ecosystem, pkg);
        """
    )
    cols = [r[1] for r in c.execute("PRAGMA table_info(cve)")]
    for old in ("epss", "epss_pct", "kev", "kev_name", "ransomware"):
        if old in cols:
            try:
                c.execute(f"ALTER TABLE cve DROP COLUMN {old}")
            except sqlite3.OperationalError:
                pass
    c.execute("DELETE FROM cve WHERE coalesce(descr,'')='' AND score IS NULL")
    # FTS tables are content-less mirrors rebuilt on ingest.
    for t in ("cve_fts", "exploit_fts", "nuclei_fts"):
        c.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS {t} USING fts5(payload)")
    c.commit()


def set_meta(c, k, v):
    c.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


# ---------------------------------------------------------------- ingest
def ingest_exploitdb(c: sqlite3.Connection) -> None:
    path = ROOT / "exploitdb" / "files_exploits.csv"
    if not path.exists():
        http_download(URLS["exploitdb"], path)
    cols = [r[1] for r in c.execute("PRAGMA table_info(exploits)")]
    if cols and "edb" not in cols:          # old layout -> rebuild
        c.execute("DROP TABLE exploits")
        c.execute("DROP TABLE IF EXISTS exploit_fts")
    c.executescript("""
        CREATE TABLE IF NOT EXISTS exploits(
            rid INTEGER PRIMARY KEY, edb INTEGER, file TEXT, descr TEXT, date TEXT,
            author TEXT, type TEXT, platform TEXT, verified INTEGER,
            codes TEXT, tags TEXT);
        CREATE VIRTUAL TABLE IF NOT EXISTS exploit_fts USING fts5(payload);
    """)
    c.execute("DELETE FROM exploits")
    c.execute("DELETE FROM exploit_fts")
    n = 0
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            codes = row.get("codes") or ""
            desc = (row.get("description") or "").strip()
            try:
                rid = int(row.get("id") or 0)
            except ValueError:
                continue
            cur = c.execute(
                "INSERT INTO exploits(edb,file,descr,date,author,type,platform,verified,codes,tags) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (rid, row.get("file"), desc, row.get("date_published"),
                 row.get("author"), row.get("type"), row.get("platform"),
                 1 if str(row.get("verified")).lower() == "1" else 0,
                 codes, row.get("tags")),
            )
            c.execute("INSERT INTO exploit_fts(rowid,payload) VALUES(?,?)",
                      (cur.lastrowid, f"{desc} {codes} {row.get('tags') or ''} {row.get('platform') or ''}"))
            n += 1
    c.commit()
    set_meta(c, "exploitdb_updated", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
    log(f"  exploitdb: {n} entries")


def ingest_kev_epss(c: sqlite3.Connection) -> None:
    kev_path = ROOT / "kev.json"
    if not kev_path.exists():
        http_download(URLS["kev"], kev_path)
    data = json.loads(kev_path.read_text(encoding="utf-8", errors="replace"))
    rows = data.get("vulnerabilities", [])
    c.execute("DELETE FROM kev")
    c.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?)",
                  [(v.get("cveID"), v.get("vulnerabilityName"),
                    v.get("knownRansomwareCampaignUse"), v.get("dateAdded")) for v in rows])
    c.commit()
    log(f"  kev: {len(rows)} CVE")

    epss_path = ROOT / "epss.csv.gz"
    if not epss_path.exists():
        http_download(URLS["epss"], epss_path)
    c.execute("DELETE FROM epss")
    batch = []
    with gzip.open(epss_path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#") or line.startswith("cve,"):
                continue
            p = line.strip().split(",")
            if len(p) < 3:
                continue
            try:
                batch.append((p[0], float(p[1]), float(p[2])))
            except ValueError:
                continue
            if len(batch) >= 20000:
                c.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?)", batch)
                batch.clear()
    if batch:
        c.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?)", batch)
    c.commit()
    log(f"  epss: {c.execute('SELECT count(*) FROM epss').fetchone()[0]} scores")


_NVD_PRODUCT = re.compile(r"cpe:2\.3:[aoh]?:([^:]+):([^:]+)")


def _walk_cpe(node, out: set, depth=0):
    if depth > 12:
        return
    for m in node.get("cpeMatch", []) or []:
        mm = _NVD_PRODUCT.match(m.get("criteria", ""))
        if mm:
            out.add(f"{mm.group(1)}:{mm.group(2)}")
    for ch in (node.get("children") or []) + (node.get("nodes") or []):
        _walk_cpe(ch, out, depth + 1)


def ingest_nvd(c: sqlite3.Connection, years: list[str]) -> None:
    total = 0
    for y in years:
        gz = RAW / f"nvdcve-2.0-{y}.json.gz"
        if not gz.exists():
            http_download(URLS["nvd"].format(y=y), gz)
        with gzip.open(gz, "rt", encoding="utf-8", errors="replace") as f:
            feed = json.load(f)
        batch = []
        for item in feed.get("vulnerabilities", []):
            cve = item.get("cve") or {}
            cid = cve.get("id")
            if not cid:
                continue
            descr = next((d.get("value") for d in cve.get("descriptions", [])
                          if d.get("lang") == "en"), "") or ""
            metrics = cve.get("metrics") or {}
            score, sev = None, None
            for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    d = metrics[key][0].get("cvssData") or {}
                    score = d.get("baseScore")
                    sev = d.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                    break
            cwes = sorted({w.get("value") for wk in (cve.get("weaknesses") or [])
                           for w in wk.get("description", []) if w.get("value")})
            prods: set = set()
            for cfg in cve.get("configurations", []) or []:
                _walk_cpe(cfg, prods)
            refs = [r.get("url") for r in cve.get("references", []) or [] if r.get("url")]
            batch.append((
                cid, cve.get("published"), cve.get("lastModified"), score, sev, descr,
                ",".join(x for x in cwes if x != "NVD-CWE-noinfo")[:300],
                ",".join(sorted(prods)[:40])[:2000], json.dumps(refs[:12]),
            ))
        c.executemany(
            """INSERT INTO cve(id,published,modified,score,severity,descr,cwe,products,refs)
               VALUES(?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                 published=excluded.published, modified=excluded.modified,
                 score=excluded.score, severity=excluded.severity,
                 descr=excluded.descr, cwe=excluded.cwe,
                 products=excluded.products, refs=excluded.refs""",
            batch,
        )
        total += len(batch)
        c.commit()
        set_meta(c, f"nvd_{y}", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
        log(f"  nvd {y}: {len(batch)} cve (feed total {total})")
    log("  rebuilding cve_fts ...")
    c.execute("DELETE FROM cve_fts")
    c.execute("INSERT INTO cve_fts(rowid,payload) SELECT rowid, "
              "coalesce(id,'')||' '||coalesce(descr,'')||' '||coalesce(products,'')||' '||coalesce(cwe,'') FROM cve")
    c.commit()
    log("  cve_fts rebuilt")


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def ingest_nuclei(c: sqlite3.Connection) -> None:
    dest = ROOT / "nuclei-templates"
    zpath = RAW / "nuclei-templates.zip"
    if not dest.exists():
        if not zpath.exists():
            http_download(URLS["nuclei"], zpath)
        log("  extracting nuclei templates ...")
        tmp = ROOT / "_nuclei_tmp"
        if tmp.exists():
            shutil.rmtree(tmp)
        with zipfile.ZipFile(zpath) as z:
            z.extractall(tmp)
        inner = next(tmp.iterdir())
        inner.rename(dest)
        shutil.rmtree(tmp, ignore_errors=True)
    c.execute("DELETE FROM nuclei")
    c.execute("DELETE FROM nuclei_fts")
    n = 0
    for p in dest.rglob("*.yaml"):
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(p.relative_to(dest)).replace("\\", "/")
        cves = sorted({m.upper() for m in _CVE_RE.findall(rel + " " + txt[:4000])})
        if not cves:
            continue
        name = re.search(r"^name:\s*(.+)$", txt, re.M)
        sev = re.search(r"^\s*severity:\s*(.+)$", txt, re.M)
        tags = re.search(r"^tags:\s*(.+)$", txt, re.M)
        c.execute("INSERT OR REPLACE INTO nuclei VALUES(?,?,?,?,?)",
                  (rel, name.group(1).strip() if name else "",
                   sev.group(1).strip().strip('"\'') if sev else "",
                   ",".join(cves), tags.group(1).strip() if tags else ""))
        c.execute("INSERT INTO nuclei_fts(rowid,payload) VALUES(last_insert_rowid(),?)",
                  (f"{rel} {' '.join(cves)} {name.group(1) if name else ''} "
                   f"{tags.group(1) if tags else ''}",))
        n += 1
    c.commit()
    set_meta(c, "nuclei_updated", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
    log(f"  nuclei: {n} CVE templates")


def ingest_osv(c: sqlite3.Connection, ecosystems: list[str]) -> None:
    for eco in ecosystems:
        zpath = RAW / f"osv-{eco}.zip"
        outdir = ROOT / "osv" / eco
        if not outdir.exists():
            if not zpath.exists():
                http_download(URLS["osv"].format(eco=eco), zpath)
            log(f"  extracting osv {eco} ...")
            tmp = ROOT / "osv" / f"_{eco}_tmp"
            if tmp.exists():
                shutil.rmtree(tmp)
            with zipfile.ZipFile(zpath) as z:
                z.extractall(tmp)
            tmp.rename(outdir)
        c.execute("DELETE FROM osv WHERE ecosystem=?", (eco,))
        n = 0
        for p in outdir.rglob("*.json"):
            try:
                d = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except Exception:  # noqa: BLE001
                continue
            vid = d.get("id") or p.stem
            summary = d.get("summary") or (d.get("details") or "")[:400]
            sev = ""
            for s in d.get("severity", []) or []:
                sev = str(s.get("score", ""))
                break
            aliases = ",".join(d.get("aliases", []) or [])
            for aff in d.get("affected", []) or []:
                pkg = (aff.get("package") or {})
                if (pkg.get("ecosystem") or "") != eco:
                    continue
                name = pkg.get("name") or ""
                ranges = []
                for r in aff.get("ranges", []) or []:
                    evs = r.get("events", []) or []
                    intro, fixed = None, None
                    for e in evs:
                        if "introduced" in e:
                            intro = e["introduced"]
                        elif "fixed" in e:
                            fixed = e["fixed"]
                            ranges.append([intro, fixed])
                            intro = None
                    if intro is not None:
                        ranges.append([intro, None])
                versions = aff.get("versions") or []
                c.execute("INSERT OR REPLACE INTO osv VALUES(?,?,?,?,?,?,?,?)",
                          (vid, eco, name, summary[:600], aliases, sev,
                           d.get("published") or "",
                           json.dumps({"ranges": ranges, "versions": versions[:200]})))
                n += 1
        c.commit()
        set_meta(c, f"osv_{eco}", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
        log(f"  osv {eco}: {n} (vuln,pkg) rows")


# ---------------------------------------------------------------- query
def fts_query(terms) -> str:
    """Quote each term so '-', ':' and FTS operators are treated literally."""
    parts = []
    for t in terms:
        t = t.replace('"', " ").strip()
        if t:
            parts.append(f'"{t}"')
    return " AND ".join(parts)


def _fmt_cve(c: sqlite3.Connection, cid: str) -> dict:
    cur = c.execute("SELECT id,published,score,severity,cwe,descr,products,refs "
                    "FROM cve WHERE upper(id)=?", (cid.upper(),))
    row = cur.fetchone()
    out = {"cve": cid.upper()}
    if row:
        out.update(dict(zip(["id", "published", "score", "severity", "cwe",
                             "descr", "products", "refs"], row)))
        out["refs"] = json.loads(out["refs"] or "[]")
        out["products"] = [x for x in (out["products"] or "").split(",") if x][:20]
    k = c.execute("SELECT name,ransomware FROM kev WHERE cve=?", (cid.upper(),)).fetchone()
    out["kev"], out["kev_name"], out["ransomware"] = (1 if k else 0,
                                                      k[0] if k else None,
                                                      k[1] if k else None)
    e = c.execute("SELECT score,pct FROM epss WHERE cve=?", (cid.upper(),)).fetchone()
    out["epss"], out["epss_pct"] = (e if e else (None, None))

    # exact CVE token match (avoid CVE-2024-3400 matching CVE-2024-34001)
    cand = c.execute(
        "SELECT edb,file,descr,platform,type,codes FROM exploits "
        "WHERE upper(codes) LIKE ? ORDER BY verified DESC LIMIT 40", (f"%{cid.upper()}%",)
    ).fetchall()
    out["exploits"] = []
    for r in cand:
        toks = {t.strip().upper() for t in (r[5] or "").replace(";", ",").split(",")}
        if cid.upper() in toks:
            out["exploits"].append(dict(zip(["edb_id", "file", "descr", "platform", "type", "codes"], r)))
    out["exploits"] = out["exploits"][:8]
    nu = c.execute("SELECT path,name,severity FROM nuclei "
                   "WHERE ','||cves||',' LIKE ? LIMIT 8", (f"%,{cid.upper()},%",)).fetchall()
    out["nuclei"] = [dict(zip(["path", "name", "severity"], r)) for r in nu]
    oc = c.execute("SELECT vid,pkg,summary,aliases FROM osv "
                   "WHERE vid=? OR ','||aliases||',' LIKE ? LIMIT 8",
                   (cid.upper(), f"%,{cid.upper()},%")).fetchall()
    out["osv"] = [dict(zip(["id", "pkg", "summary", "aliases"], r)) for r in oc]
    return out


def cmd_cve(args) -> int:
    c = conn()
    ensure_schema(c)
    r = _fmt_cve(c, args.cve_id)
    if args.json:
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return 0
    if not r.get("id"):
        print(f"{r['cve']}: not in local NVD feeds (try: python vulndb.py update --nvd-years {r['cve'][4:8]})")
    else:
        print(f"\n{r['id']}  {r['published'] or ''}")
        if r["score"]:
            print(f"  CVSS {r['score']} {r['severity'] or ''}  CWE {r['cwe'] or '-'}")
        if r["kev"]:
            print(f"  !! KEV (CISA 已知在野利用)  {r['kev_name']}  ransomware={r['ransomware']}")
        if r["epss"] is not None:
            print(f"  EPSS {r['epss']:.4f} (pct {r['epss_pct']:.3f})")
        print(f"\n  {r['descr']}\n")
        if r["products"]:
            print("  products:", ", ".join(r["products"]))
    if r["exploits"]:
        print(f"\n  exploitdb ({len(r['exploits'])}):")
        for e in r["exploits"]:
            print(f"    EDB-{e['edb_id']:<7} {e['platform'] or '':<12} {e['descr'][:90]}")
            print(f"      {e['file']}")
    if r["nuclei"]:
        print(f"\n  nuclei templates ({len(r['nuclei'])}):")
        for n in r["nuclei"]:
            print(f"    [{n['severity'] or '?'}] {n['path']}")
    if r["osv"]:
        print(f"\n  osv ({len(r['osv'])}):")
        for o in r["osv"]:
            print(f"    {o['id']} {o['pkg']}  {o['summary'][:90]}")
    if r.get("refs"):
        print("\n  refs:")
        for u in r["refs"][:8]:
            print("   ", u)
    return 0


def cmd_search(args) -> int:
    c = conn()
    ensure_schema(c)
    q = fts_query(args.terms)
    lim = args.limit
    print(f"\n== cve (nvd) ==")
    try:
        rows = c.execute(
            "SELECT id,score,severity,substr(descr,1,110) FROM cve_fts f JOIN cve ON cve.rowid=f.rowid "
            "WHERE cve_fts MATCH ? ORDER BY cve.score DESC LIMIT ?",
            (q, lim)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    for r in rows:
        print(f"  {r[0]:<16} {str(r[1] or '-'):>4} {r[2] or '':<9} {r[3]}")
    print("\n== exploitdb ==")
    try:
        rows = c.execute(
            "SELECT e.edb,e.platform,e.descr FROM exploit_fts f JOIN exploits e ON e.rowid=f.rowid "
            "WHERE exploit_fts MATCH ? LIMIT ?", (q, lim)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    for r in rows:
        print(f"  EDB-{r[0]:<7} {r[1] or '':<12} {r[2][:100]}")
    print("\n== nuclei ==")
    try:
        rows = c.execute(
            "SELECT n.severity,n.path,n.cves FROM nuclei_fts f JOIN nuclei n ON n.rowid=f.rowid "
            "WHERE nuclei_fts MATCH ? LIMIT ?", (q, lim)).fetchall()
    except sqlite3.OperationalError:
        rows = []
    for r in rows:
        print(f"  [{r[0] or '?'}] {r[1]}  {r[2]}")
    return 0


def cmd_exploit(args) -> int:
    c = conn()
    ensure_schema(c)
    q = fts_query(args.terms)
    rows = c.execute(
        "SELECT e.edb,e.file,e.descr,e.platform,e.type,e.verified FROM exploit_fts f "
        "JOIN exploits e ON e.rowid=f.rowid WHERE exploit_fts MATCH ? "
        "ORDER BY e.verified DESC, e.edb DESC LIMIT ?", (q, args.limit)).fetchall()
    for r in rows:
        print(f"EDB-{r[0]:<7} {'V' if r[5] else ' '} {r[3] or '':<14} {r[4] or '':<10} {r[2][:90]}")
        print(f"          {r[1]}")
    if not rows:
        print("no match (try fewer words / '*')")
    return 0


def _ver_key(v: str):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-+_]", v or "")]


def _affected(ver: str, info: dict) -> bool:
    if not ver:
        return True
    if ver in (info.get("versions") or []):
        return True
    k = _ver_key(ver)
    for intro, fixed in info.get("ranges") or []:
        try:
            if intro not in (None, "0") and k < _ver_key(intro):
                continue
            if fixed and k >= _ver_key(fixed):
                continue
            return True
        except TypeError:
            return True
    return False


def cmd_pkg(args) -> int:
    c = conn()
    ensure_schema(c)
    rows = c.execute("SELECT vid,pkg,summary,aliases,severity,ranges FROM osv "
                     "WHERE ecosystem=? AND lower(pkg)=lower(?)", (args.ecosystem, args.name)).fetchall()
    hits = []
    for r in rows:
        info = json.loads(r[5] or "{}")
        if _affected(args.version or "", info):
            hits.append({"id": r[0], "package": r[1], "summary": r[2], "aliases": r[3],
                         "severity": r[4], "fixed": sorted({f for _, f in info.get("ranges") or [] if f})})
    if not hits and args.online:
        url = "https://api.osv.dev/v1/query"
        body = json.dumps({"package": {"name": args.name, "ecosystem": args.ecosystem},
                           **({"version": args.version} if args.version else {})}).encode()
        try:
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                vulns = json.load(r).get("vulns", [])
            for v in vulns:
                hits.append({"id": v.get("id"), "package": args.name,
                             "summary": (v.get("summary") or "")[:200],
                             "aliases": ",".join(v.get("aliases") or []),
                             "severity": "", "fixed": [], "source": "osv.dev"})
        except Exception as e:  # noqa: BLE001
            print(f"online fallback failed: {e}")
    if args.json:
        print(json.dumps({"ecosystem": args.ecosystem, "package": args.name,
                          "version": args.version, "vulns": hits}, indent=2, ensure_ascii=False))
        return 0
    print(f"{args.ecosystem}:{args.name} {args.version or '(any)'} -> {len(hits)} vuln(s)")
    for h in hits:
        print(f"  {h['id']:<18} {h['summary'][:90]}")
        if h.get("aliases"):
            print(f"    aliases: {h['aliases']}  fixed: {','.join(h.get('fixed') or []) or '?'}")
    return 0


def cmd_fetch(args) -> int:
    """Download the exploit source for an EDB id (index is local, code comes from gitlab)."""
    c = conn()
    ensure_schema(c)
    row = c.execute("SELECT file,descr FROM exploits WHERE edb=?", (args.edb_id,)).fetchone()
    if not row or not row[0]:
        print(f"EDB-{args.edb_id}: not in local index")
        return 1
    url = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/" + row[0]
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    if args.out:
        Path(args.out).write_bytes(data)
        print(f"EDB-{args.edb_id}: {row[1][:90]}")
        print(f"  -> {args.out} ({len(data)} bytes)")
    else:
        sys.stdout.write(data.decode("utf-8", "replace"))
    return 0


def cmd_stats(args) -> int:
    c = conn()
    ensure_schema(c)
    q = lambda s: (c.execute(s).fetchone() or [0])[0]  # noqa: E731
    print(f"db: {DB}  ({DB.stat().st_size/1e6:.0f} MB)" if DB.exists() else "db: empty")
    print(f"  cve rows     : {q('SELECT count(*) FROM cve')}")
    print(f"  kev flagged  : {q('SELECT count(*) FROM kev')}")
    print(f"  epss scores  : {q('SELECT count(*) FROM epss')}")
    print(f"  exploits     : {q('SELECT count(*) FROM exploits')}")
    print(f"  nuclei(cve)  : {q('SELECT count(*) FROM nuclei')}")
    print(f"  osv rows     : {q('SELECT count(*) FROM osv')}")
    print("  meta:")
    for k, v in c.execute("SELECT k,v FROM meta ORDER BY k"):
        print(f"    {k:<16} {v}")
    for name in ("nuclei-templates", "osv", "exploitdb"):
        p = ROOT / name
        if p.exists():
            size = sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
            print(f"  {name:<15} {size/1e6:.0f} MB")
    return 0


def cmd_update(args) -> int:
    only = {s.strip() for s in (args.only or "kev,epss,exploitdb,nvd").split(",") if s.strip()}
    years = [y.strip() for y in (args.nvd_years or DEFAULT_NVD_YEARS).split(",") if y.strip()]
    ecos = [e.strip() for e in (args.osv_ecosystems or DEFAULT_OSV).split(",") if e.strip()]
    RAW.mkdir(parents=True, exist_ok=True)
    c = conn()
    ensure_schema(c)
    log(f"update: {sorted(only)}  nvd_years={years}  osv={ecos}")
    if "exploitdb" in only:
        ingest_exploitdb(c)
    if "kev" in only or "epss" in only:
        ingest_kev_epss(c)
    if "nvd" in only:
        ingest_nvd(c, years)
    if "nuclei" in only:
        ingest_nuclei(c)
    if "osv" in only:
        ingest_osv(c, ecos)
    c.commit()
    c.execute("VACUUM")
    set_meta(c, "updated", time.strftime("%Y-%m-%dT%H:%M:%SZ"))
    c.commit()
    log("done")
    return cmd_stats(args)


def main() -> int:
    ap = argparse.ArgumentParser(description="local offline vulnerability knowledge base")
    sub = ap.add_subparsers(dest="cmd", required=True)

    u = sub.add_parser("update", help="download + ingest sources")
    u.add_argument("--only", help="kev,epss,exploitdb,nvd,nuclei,osv")
    u.add_argument("--nvd-years", help=f"default {DEFAULT_NVD_YEARS}")
    u.add_argument("--osv-ecosystems", help=f"default {DEFAULT_OSV}")
    u.set_defaults(func=cmd_update)

    s = sub.add_parser("stats")
    s.set_defaults(func=cmd_stats)

    cv = sub.add_parser("cve")
    cv.add_argument("cve_id")
    cv.add_argument("--json", action="store_true")
    cv.set_defaults(func=cmd_cve)

    se = sub.add_parser("search")
    se.add_argument("terms", nargs="+")
    se.add_argument("--limit", type=int, default=8)
    se.set_defaults(func=cmd_search)

    ex = sub.add_parser("exploit")
    ex.add_argument("terms", nargs="+")
    ex.add_argument("--limit", type=int, default=15)
    ex.set_defaults(func=cmd_exploit)

    fe = sub.add_parser("fetch")
    fe.add_argument("edb_id", type=int)
    fe.add_argument("-o", "--out")
    fe.set_defaults(func=cmd_fetch)

    pk = sub.add_parser("pkg")
    pk.add_argument("ecosystem")
    pk.add_argument("name")
    pk.add_argument("version", nargs="?", default="")
    pk.add_argument("--json", action="store_true")
    pk.add_argument("--online", action="store_true", default=True)
    pk.add_argument("--no-online", dest="online", action="store_false")
    pk.set_defaults(func=cmd_pkg)

    a = ap.parse_args()
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
