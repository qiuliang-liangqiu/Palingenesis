#!/usr/bin/env python3
"""Offline CVE FTS5 index + PoC linkage.

Build:  python bin/rgkit/cve_fts.py build  --index knowledge/cve-index.json --db knowledge/cve.db
Query:  python bin/rgkit/cve_fts.py query  --db knowledge/cve.db --q "SmartBI OR SpringBoot"
        (prints rows + a ready-to-copy `ACTION nuclei <url> -t <poc>` line)

poc_ref is the canonical nuclei template path; the file only exists if the
template pack is mounted at /root/nuclei-templates on the target container.
"""
import argparse
import json
import os
import re
import sqlite3
import sys

POC_ROOT = "/opt/nuclei-templates"


def _default_db():
    env = os.environ.get("CVE_DB")
    if env:
        return env
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    candidates = [
        os.path.join(root, "knowledge", "cve.db"),
        "/opt/agent/knowledge/cve.db",
        "knowledge/cve.db",
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return candidates[0]


DEFAULT_DB = _default_db()


def load_map(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return {}


def build(index_path, db_path, map_path="", force=False):
    data = json.load(open(index_path, encoding="utf-8"))
    cmap = load_map(map_path) if map_path else {}
    if os.path.exists(db_path) and not force:
        try:
            old = sqlite3.connect(db_path).execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        except Exception:
            old = 0
        if old > 5000:
            print("refuse: %s already holds %d CVEs (use --force to rebuild from the curated index)"
                  % (db_path, old), file=sys.stderr)
            return 2
    if os.path.exists(db_path):
        os.remove(db_path)
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    con = sqlite3.connect(db_path)
    con.executescript(
        """
        CREATE TABLE cves (
            cve_id TEXT PRIMARY KEY,
            product TEXT,
            cvss_score REAL,
            cvss_severity TEXT,
            year INTEGER,
            description TEXT,
            poc_ref TEXT
        );
        CREATE VIRTUAL TABLE cves_fts USING fts5(
            cve_id, product, description, content='cves', content_rowid='rowid'
        );
        """
    )
    rows = []
    for product, info in data.get("products", {}).items():
        for c in info.get("cves", []):
            cid = c.get("id")
            if not cid:
                continue
            score = float(c.get("cvss") or 0)
            sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            year = int(cid.split("-")[1]) if len(cid.split("-")) > 1 and cid.split("-")[1].isdigit() else 0
            rel = cmap.get(cid.upper())
            poc = ("%s/%s" % (POC_ROOT, rel.replace(chr(92), "/"))) if rel else ""
            rows.append((cid, product, score, sev, year, c.get("summary", ""), poc))
    con.executemany("INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?,?)", rows)
    con.execute("INSERT INTO cves_fts(cves_fts) VALUES('rebuild')")
    con.commit()
    n = con.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    con.close()
    print(json.dumps({"db": db_path, "cves": n, "poc_root": POC_ROOT}, indent=1))


def parse_query(q):
    terms = [t.strip() for t in re.split(r"\bOR\b", q, flags=re.I) if t.strip()]
    terms = [re.sub(r"[^\w./-]", "", t) for t in terms]
    return " OR ".join('"%s"' % t for t in terms if t) or '""'


def query(db_path, q, limit=6):
    if not os.path.exists(db_path):
        raise SystemExit("cve db not found: %s (build it with: cve_fts.py build-nvd)" % db_path)
    con = sqlite3.connect(db_path)
    cols = {r[1] for r in con.execute("PRAGMA table_info(cves)")}
    enhanced = {"risk", "kev", "epss", "github_nonagg", "exploit_github"} <= cols
    match = parse_query(q)
    if enhanced:
        sql = """
            SELECT c.cve_id, c.cvss_score, c.cvss_severity, c.year,
                   substr(c.description, 1, 260), c.poc_ref, c.product,
                   c.risk, c.kev, c.epss, c.github_nonagg, c.exploit_github
            FROM cves_fts f
            JOIN cves c ON c.cve_id = f.cve_id
            WHERE cves_fts MATCH ?
            ORDER BY (c.poc_ref IS NOT NULL AND c.poc_ref != '') DESC,
                     COALESCE(c.risk, 0) DESC, COALESCE(c.cvss_score, 0) DESC
            LIMIT ?
        """
    else:
        sql = """
            SELECT c.cve_id, c.cvss_score, c.cvss_severity, c.year,
                   substr(c.description, 1, 260), c.poc_ref, c.product,
                   NULL, 0, NULL, 0, NULL
            FROM cves_fts f
            JOIN cves c ON c.cve_id = f.cve_id
            WHERE cves_fts MATCH ?
            ORDER BY (c.poc_ref IS NOT NULL AND c.poc_ref != '') DESC, c.cvss_score DESC
            LIMIT ?
        """
    try:
        rows = con.execute(sql, (match, limit)).fetchall()
    except sqlite3.OperationalError as exc:
        con.close()
        raise SystemExit("query failed (%s); is %s an FTS5 db?" % (exc, db_path))
    con.close()
    out = []
    for (cid, score, sev, year, desc, poc, product, risk, kev, epss, gh, gh_raw) in rows:
        gh_url = None
        try:
            arr = json.loads(gh_raw) if gh_raw else []
            if isinstance(arr, list) and arr:
                first = arr[0]
                gh_url = first.get("url") if isinstance(first, dict) else str(first)
        except Exception:
            gh_url = None
        out.append({"cve_id": cid, "cvss": score, "severity": sev, "year": year,
                    "product": product, "poc_ref": poc, "summary": desc,
                    "risk": risk, "kev": bool(kev), "epss": epss,
                    "github_nonagg": gh, "github_sample": gh_url})
    return out


def _cpe_product(v):
    for conf in v.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                c = m.get("criteria", "")
                parts = c.split(":")
                if len(parts) > 4:
                    return "%s:%s" % (parts[3], parts[4])
    return ""


def _score(v):
    metrics = v.get("metrics", {}) or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []) or []:
            d = m.get("cvssData", {}) or {}
            if d.get("baseScore"):
                return float(d["baseScore"]), (d.get("baseSeverity") or "").lower()
    for m in metrics.get("cvssMetricV2", []) or []:
        d = m.get("cvssData", {}) or {}
        if d.get("baseScore"):
            sev = m.get("baseSeverity") or ""
            return float(d["baseScore"]), str(sev).lower()
    return 0.0, ""


def build_nvd(feed_dir, db_path, map_path=""):
    import glob
    import gzip
    cmap = load_map(map_path) if map_path else {}
    if os.path.exists(db_path):
        os.remove(db_path)
    con = sqlite3.connect(db_path)
    con.executescript(
        """
        CREATE TABLE cves (cve_id TEXT PRIMARY KEY, product TEXT, cvss_score REAL,
            cvss_severity TEXT, year INTEGER, description TEXT, poc_ref TEXT);
        CREATE VIRTUAL TABLE cves_fts USING fts5(
            cve_id, product, description, content='cves', content_rowid='rowid');
        """
    )
    feeds = sorted(glob.glob(os.path.join(feed_dir, "nvdcve-2.0-*.json.gz")))
    if not feeds:
        print("no NVD feeds under %s (expected nvdcve-2.0-YYYY.json.gz)" % feed_dir, file=sys.stderr)
        con.close()
        return 2
    total = 0
    for path in feeds:
        try:
            data = json.load(gzip.open(path, "rt", encoding="utf-8"))
        except Exception as e:
            print("skip %s: %s" % (path, e), file=sys.stderr)
            continue
        rows = []
        for item in data.get("vulnerabilities", []):
            c = item.get("cve", {}) or {}
            cid = (c.get("id") or "").upper()
            if not cid.startswith("CVE-"):
                continue
            desc = ""
            for d in c.get("descriptions", []) or []:
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            score, sev = _score(c)
            if not sev:
                sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            year = int(cid.split("-")[1]) if cid.split("-")[1].isdigit() else 0
            rel = cmap.get(cid)
            poc = ("%s/%s" % (POC_ROOT, rel.replace(chr(92), "/"))) if rel else ""
            rows.append((cid, _cpe_product(c), score, sev, year, desc, poc))
        con.executemany("INSERT OR REPLACE INTO cves VALUES (?,?,?,?,?,?,?)", rows)
        con.commit()
        total += len(rows)
        print("%s: %d" % (os.path.basename(path), len(rows)), file=sys.stderr)
    con.execute("INSERT INTO cves_fts(cves_fts) VALUES('rebuild')")
    con.commit()
    n = con.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    withpoc = con.execute("SELECT COUNT(*) FROM cves WHERE poc_ref != ''").fetchone()[0]
    con.close()
    print(json.dumps({"db": db_path, "cves": n, "with_poc": withpoc}, indent=1))
    return 0


def scan(db_path, q, url, limit=3, timeout=60, dry=False):
    """One-step CVE check: FTS5 lookup -> matched template -> nuclei run."""
    import subprocess
    rows = query(db_path, q, limit)
    if not rows:
        print("no CVE match for %r" % q)
        return 1
    tried = hits = 0
    for r in rows:
        tpl = r.get("poc_ref") or ""
        if not tpl:
            continue
        cmd = ["nuclei", "-duc", "-silent", "-pt", "http", "-u", url, "-t", tpl]
        print("CVE %s (%.1f %s) %s" % (r["cve_id"], r["cvss"], r["severity"], r["summary"][:70]))
        print("  template: %s" % tpl)
        if dry:
            print("  DRY: %s" % " ".join(cmd))
            tried += 1
            continue
        if not os.path.exists(tpl):
            print("  (template missing on this host; mount or use --dry)")
            continue
        try:
            pr = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            print("  nuclei not found in PATH")
            return 2
        except subprocess.TimeoutExpired:
            print("  nuclei timeout (%ss)" % timeout)
            continue
        tried += 1
        out = (pr.stdout or "").strip()
        if out:
            hits += 1
            print("  HIT:")
            for line in out.splitlines()[:6]:
                print("   ", line[:200])
        else:
            print("  no hit (rc=%s); read the YAML and craft manually if the version matches" % pr.returncode)
        if hits:
            break
    print("scanned %d template(s), hits=%d" % (tried, hits))
    return 0 if hits else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--index", default="knowledge/cve-index.json")
    b.add_argument("--db", default="knowledge/cve.db")
    b.add_argument("--map", default="knowledge/nuclei-cve-map.json")
    b.add_argument("--force", action="store_true")
    q = sub.add_parser("query")
    n = sub.add_parser("build-nvd")
    n.add_argument("--feeds", default="vendor/nvd")
    n.add_argument("--db", default=DEFAULT_DB)
    n.add_argument("--map", default="knowledge/nuclei-cve-map.json")
    q.add_argument("--db", default=DEFAULT_DB)
    q.add_argument("--q", required=True)
    q.add_argument("--limit", type=int, default=6)
    q.add_argument("--json", action="store_true")
    sc = sub.add_parser("scan")
    sc.add_argument("--db", default=DEFAULT_DB)
    sc.add_argument("--q", required=True)
    sc.add_argument("--url", required=True)
    sc.add_argument("--limit", type=int, default=3)
    sc.add_argument("--timeout", type=int, default=60)
    sc.add_argument("--dry", action="store_true")
    a = ap.parse_args()
    if a.cmd == "build-nvd":
        return build_nvd(a.feeds, a.db, a.map)
    if a.cmd == "scan":
        return scan(a.db, a.q, a.url, a.limit, a.timeout, a.dry)
    if a.cmd == "build":
        return build(a.index, a.db, a.map, a.force)
    rows = query(a.db, a.q, a.limit)
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    for r in rows:
        print("%-16s %.1f %-8s %s  %s" % (r["cve_id"], r["cvss"] or 0, r["severity"], r["product"], r["summary"][:80]))
        extra = []
        if r.get("risk"):
            extra.append("risk=%.1f" % r["risk"])
        if r.get("kev"):
            extra.append("KEV")
        if r.get("epss") is not None:
            extra.append("epss=%.3f" % r["epss"])
        if r.get("github_nonagg"):
            extra.append("gh_nonagg=%d" % r["github_nonagg"])
        if extra:
            print("    [" + " ".join(extra) + "]")
        if r["poc_ref"]:
            print("    [PoC: ACTION nuclei <url> -t %s]" % r["poc_ref"])
        if r.get("github_sample"):
            print("    [GH: %s]" % r["github_sample"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
