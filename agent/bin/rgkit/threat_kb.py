#!/usr/bin/env python3
"""Offline threat KB query helper (CWE / CAPEC / ATT&CK / OSV).

Usage:
  python threat_kb.py stats
  python threat_kb.py query --q "SQL injection" [--table all|cwe|capec|attack|osv] [--limit 3]
"""
import argparse
import json
import os
import re
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
DB = os.environ.get("THREAT_KB", os.path.join(ROOT, "knowledge", "threat-kb.db"))


def match_query(q):
    terms = [t.strip() for t in re.split(r"\bOR\b", q, flags=re.I) if t.strip()]
    terms = [re.sub(r"[^\w./+-]", " ", t).strip() for t in terms]
    out = []
    for t in terms:
        if not t:
            continue
        if " " in t:
            out.append('"%s"' % t.replace('"', ""))
        else:
            out.append('"%s"' % t.replace('"', ""))
    return " OR ".join(out) or '""'


def run(db, q, table="all", limit=3):
    if not os.path.exists(db):
        raise SystemExit("db not found: %s" % db)
    con = sqlite3.connect(db)
    m = match_query(q)
    res = {}
    try:
        if table in ("all", "cwe"):
            res["cwe"] = [dict(id=r[0], name=r[1], description=r[2][:260], extended=r[3][:260], related=r[4])
                          for r in con.execute("""SELECT c.id,c.name,c.description,c.extended,c.related FROM cwe_fts f
                              JOIN cwe c ON c.id=f.id WHERE cwe_fts MATCH ? ORDER BY rank LIMIT ?""", (m, limit))]
        if table in ("all", "capec"):
            res["capec"] = [dict(id=r[0], name=r[1], description=r[2][:260], weaknesses=r[3])
                            for r in con.execute("""SELECT c.id,c.name,c.description,c.weaknesses FROM capec_fts f
                                JOIN capec c ON c.id=f.id WHERE capec_fts MATCH ? ORDER BY rank LIMIT ?""", (m, limit))]
        if table in ("all", "attack"):
            res["attack"] = [dict(id=r[0], name=r[1], tactics=r[2], description=r[3][:260], detection=r[4][:160], mitigations=r[5][:160])
                             for r in con.execute("""SELECT c.id,c.name,c.tactics,c.description,c.detection,c.mitigations
                                 FROM attack_fts f JOIN attack c ON c.id=f.id WHERE attack_fts MATCH ? ORDER BY rank LIMIT ?""", (m, limit))]
        if table in ("all", "osv"):
            res["osv"] = [dict(id=r[0], ecosystem=r[1], packages=r[2][:80], summary=r[3][:220],
                               fixed=r[4][:120], published=r[5], aliases=r[6][:80])
                          for r in con.execute("""SELECT c.id,c.ecosystem,c.packages,c.summary,c.fixed_versions,c.published,c.aliases
                              FROM osv_fts f JOIN osv c ON c.id=f.id WHERE osv_fts MATCH ? ORDER BY rank LIMIT ?""", (m, limit))]
    except sqlite3.OperationalError as exc:
        con.close()
        raise SystemExit("query failed: %s" % exc)
    con.close()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=DB)
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("stats")
    st.add_argument("--db", default=argparse.SUPPRESS)
    q = sub.add_parser("query")
    q.add_argument("--db", default=argparse.SUPPRESS)
    q.add_argument("--q", required=True)
    q.add_argument("--table", default="all", choices=["all", "cwe", "capec", "attack", "osv"])
    q.add_argument("--limit", type=int, default=3)
    q.add_argument("--json", action="store_true")
    a = ap.parse_args()
    dbp = getattr(a, "db", None) or DB
    if a.cmd == "stats":
        con = sqlite3.connect(dbp)
        out = {t: con.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] for t in ("cwe", "capec", "attack", "osv")}
        print(json.dumps(out, indent=1))
        return 0
    res = run(dbp, a.q, a.table, a.limit)
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0
    for tbl, rows in res.items():
        print("== " + tbl)
        for r in rows:
            if tbl == "cwe":
                print(" CWE-%s %s\n   %s" % (r["id"], r["name"], r["description"][:200]))
            elif tbl == "capec":
                print(" CAPEC-%s %s [%s]\n   %s" % (r["id"], r["name"], r["weaknesses"], r["description"][:200]))
            elif tbl == "attack":
                print(" %s %s [%s]\n   %s\n   detection: %s" % (r["id"], r["name"], r["tactics"], r["description"][:200], r["detection"][:120]))
            else:
                print(" %s [%s] %s\n   pkgs=%s fixed=%s" % (r["id"], r["ecosystem"], r["summary"][:180], r["packages"], r["fixed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
