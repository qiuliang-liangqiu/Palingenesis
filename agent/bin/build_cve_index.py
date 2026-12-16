#!/usr/bin/env python3
"""Build the offline CVE index (knowledge/CVE-INDEX.md + knowledge/cve-index.json).

Source: CIRCL CVE search API (no key, public). One request per product.
Usage:
  python bin/build_cve_index.py [--max-per-product 20] [--out knowledge]
"""
import argparse
import json
import os
import time
import urllib.parse
import urllib.request

PAIRS = [
    ("GeoServer", "osgeo", "geoserver"),
    ("Apache OFBiz", "apache", "ofbiz"),
    ("Jenkins", "jenkins", "jenkins"),
    ("Grafana", "grafana", "grafana"),
    ("Gradio", "gradio", "gradio"),
    ("Langflow", "langflow", "langflow"),
    ("1Panel", "fit2cloud", "1panel"),
    ("ComfyUI", "comfyanonymous", "comfyui"),
    ("Dify", "langgenius", "dify"),
    ("HugeGraph", "apache", "hugegraph"),
    ("vm2", "vm2", "vm2"),
    ("Apache Shiro", "apache", "shiro"),
    ("Fastjson", "alibaba", "fastjson"),
    ("WebLogic", "oracle", "weblogic_server"),
    ("Spring Framework", "vmware", "spring_framework"),
    ("Spring Boot", "vmware", "spring_boot"),
    ("Nginx", "nginx", "nginx"),
    ("Redis", "redis", "redis"),
    ("MinIO", "minio", "minio"),
    ("JumpServer", "fit2cloud", "jumpserver"),
    ("ThinkPHP", "thinkphp", "thinkphp"),
    ("Laravel", "laravel", "laravel"),
    ("WordPress", "wordpress", "wordpress"),
    ("phpMyAdmin", "phpmyadmin", "phpmyadmin"),
    ("Nexus Repository", "sonatype", "nexus_repository_manager"),
    ("Harbor", "linuxfoundation", "harbor"),
    ("GitLab", "gitlab", "gitlab"),
    ("Confluence", "atlassian", "confluence_server"),
    ("Jira", "atlassian", "jira"),
    ("Zabbix", "zabbix", "zabbix"),
    ("Apache Solr", "apache", "solr"),
    ("Kibana", "elastic", "kibana"),
    ("RabbitMQ", "vmware", "rabbitmq"),
    ("MongoDB", "mongodb", "mongodb"),
    ("MySQL", "oracle", "mysql"),
    ("PostgreSQL", "postgresql", "postgresql"),
    ("Apache Tomcat", "apache", "tomcat"),
    ("Apache Struts", "apache", "struts"),
    ("Log4j", "apache", "log4j"),
    ("Apache HTTP Server", "apache", "http_server"),

    ("Kubernetes", "kubernetes", "kubernetes"),
    ("Docker", "docker", "docker"),
    ("etcd", "etcd-io", "etcd"),
    ("Consul", "hashicorp", "consul"),
    ("Kafka", "apache", "kafka"),
    ("ZooKeeper", "apache", "zookeeper"),
    ("Elasticsearch", "elastic", "elasticsearch"),
    ("ClickHouse", "clickhouse", "clickhouse"),
    ("Prometheus", "prometheus", "prometheus"),
    ("ArgoCD", "argoproj", "argo_cd"),
    ("Rancher", "rancher", "rancher"),
    ("Istio", "istio", "istio"),
    ("Envoy", "envoyproxy", "envoy"),
    ("Traefik", "traefik", "traefik"),
    ("SonarQube", "sonarsource", "sonarqube"),
    ("TeamCity", "jetbrains", "teamcity"),
    ("Bamboo", "atlassian", "bamboo"),
    ("Subversion", "apache", "subversion"),
    ("Git", "git", "git"),
    ("Ansible", "ansible", "ansible"),
    ("Terraform", "hashicorp", "terraform"),
    ("Vault", "hashicorp", "vault"),
    ("XStream", "xstream", "xstream"),
    ("Jackson", "fasterxml", "jackson-databind"),
    ("Hessian", "caucho", "hessian"),
    ("Groovy", "apache", "groovy"),
    ("SnakeYAML", "snakeyaml", "snakeyaml"),
    ("Commons-Collections", "apache", "commons_collections"),
    ("Commons-Beanutils", "apache", "commons_beanutils"),
    ("Jetty", "eclipse", "jetty"),
    ("Undertow", "redhat", "undertow"),
    ("Netty", "netty", "netty"),
    ("MyBatis", "mybatis", "mybatis"),
    ("Druid", "alibaba", "druid"),
    ("Drupal", "drupal", "drupal"),
    ("Joomla", "joomla", "joomla"),
    ("Discuz", "discuz", "discuz"),
    ("DedeCMS", "dedecms", "dedecms"),
    ("PHPCMS", "phpcms", "phpcms"),
    ("EmpireCMS", "empirecms", "empirecms"),
    ("SeaCMS", "seacms", "seacms"),
    ("Typecho", "typecho", "typecho"),
    ("Exchange", "microsoft", "exchange_server"),
    ("SharePoint", "microsoft", "sharepoint"),
    ("Citrix ADC", "citrix", "citrix_adc"),
    ("FortiOS", "fortinet", "fortios"),
    ("Pulse Secure", "ivanti", "pulse_secure"),
    ("OpenSSH", "openbsd", "openssh"),
    ("sudo", "sudo", "sudo"),
    ("polkit", "polkit", "polkit"),
    ("glibc", "gnu", "glibc"),
    ("bash", "gnu", "bash"),
    ("OpenSSL", "openssl", "openssl"),
    ("PHP", "php", "php"),
    ("Python", "python", "python"),
    ("Node.js", "nodejs", "nodejs"),
    ("Django", "djangoproject", "django"),
    ("Flask", "palletsprojects", "flask"),
    ("FastAPI", "tiangolo", "fastapi"),
    ("Rails", "rubyonrails", "rails"),
    ("WebSphere", "ibm", "websphere_application_server"),
    ("JBoss", "redhat", "jboss_enterprise_application_server"),
    ("ColdFusion", "adobe", "coldfusion"),
    ("泛微 e-cology", "weaver", "e-cology"),
    ("致远 A8", "seeyon", "a8"),
    ("用友 NC", "yonyou", "nc"),
    ("金蝶 EAS", "kingdee", "eas"),
    ("蓝凌 EKP", "landray", "ekp"),
    ("通达 OA", "tongda", "oa"),
    ("帆软 FineReport", "fanruan", "finereport"),
    ("若依", "ruoyi", "ruoyi"),
    ("禅道", "zentao", "zentao"),
    ("宝塔", "bt", "bt-panel"),
    ("深信服 SSL VPN", "sangfor", "ssl_vpn"),
    ("海康威视", "hikvision", "hikvision"),
    ("大华", "dahua", "dahua"),
]


KEYWORDS = {
    "泛微 e-cology": "Weaver", "致远 A8": "Seeyon", "用友 NC": "Yonyou",
    "金蝶 EAS": "Kingdee", "蓝凌 EKP": "Landray", "通达 OA": "Tongda",
    "帆软 FineReport": "FineReport", "若依": "RuoYi", "禅道": "ZenTao",
    "宝塔": "BT-Panel", "深信服 SSL VPN": "Sangfor", "海康威视": "Hikvision",
    "大华": "Dahua",
}


def fetch(vendor, product, timeout=40):
    url = "https://cve.circl.lu/api/search/%s/%s" % (vendor, product)
    req = urllib.request.Request(url, headers={"User-Agent": "cve-index-builder"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


import re as _re
CVE_RE = _re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _desc(obj):
    best = ""
    for d in obj.get("descriptions") or []:
        if not isinstance(d, dict):
            continue
        v = str(d.get("value") or "")
        if d.get("lang") == "en" and v:
            return v
        best = best or v
    return best


def score(obj):
    best = 0.0
    m = obj.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for item in m.get(key) or []:
            try:
                v = float(((item or {}).get("cvssData") or {}).get("baseScore"))
                best = max(best, v)
            except (TypeError, ValueError, AttributeError):
                pass
    return best


def parse(d):
    out = {}
    results = d.get("results") or {}
    for _feed, items in results.items():
        if not isinstance(items, list):
            continue
        for pair in items:
            if not isinstance(pair, list) or len(pair) != 2:
                continue
            obj = pair[1]
            if not isinstance(obj, dict):
                continue
            cid = str(obj.get("id") or "")
            if not CVE_RE.match(cid):
                continue
            refs = []
            for r in obj.get("references") or []:
                if isinstance(r, dict) and r.get("url"):
                    refs.append(r["url"])
                elif isinstance(r, str):
                    refs.append(r)
            out[cid] = {
                "id": cid,
                "cvss": round(score(obj), 1),
                "published": str(obj.get("published") or "")[:10],
                "kev": bool(obj.get("cisaExploitAdd")),
                "summary": " ".join(_desc(obj).split())[:400],
                "refs": refs[:2],
            }
    return out


def nvd_keyword(name, timeout=40):
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s"
           "&resultsPerPage=50" % urllib.parse.quote(name))
    req = urllib.request.Request(url, headers={"User-Agent": "cve-index-builder"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def nvd_parse(d):
    out = {}
    for wrap in d.get("vulnerabilities") or []:
        obj = (wrap or {}).get("cve")
        if not isinstance(obj, dict):
            continue
        cid = str(obj.get("id") or "")
        if not CVE_RE.match(cid):
            continue
        out[cid] = {
            "id": cid,
            "cvss": round(score(obj), 1),
            "published": str(obj.get("published") or "")[:10],
            "kev": False,
            "summary": " ".join(_desc(obj).split())[:400],
            "refs": [r.get("url") for r in (obj.get("references") or []) if isinstance(r, dict)][:2],
        }
    return out


def select_mix(items, n=20):
    by_score = sorted(items, key=lambda x: (-x["cvss"], x["id"]))
    by_new = sorted(items, key=lambda x: (x["published"], x["id"]), reverse=True)
    picked, seen = [], set()
    for it in by_score[: max(1, n - 8)] + by_new[:8]:
        if it["id"] in seen:
            continue
        seen.add(it["id"])
        picked.append(it)
    return picked[:n]


NOTABLE = {
    "GeoServer": ["CVE-2024-36401"],
    "Apache OFBiz": ["CVE-2023-51467", "CVE-2023-49070"],
    "Jenkins": ["CVE-2024-23897"],
    "Grafana": ["CVE-2021-43798"],
    "Gradio": ["CVE-2024-1561"],
    "Langflow": ["CVE-2025-3248"],
    "ComfyUI": ["CVE-2024-21576"],
    "Apache Shiro": ["CVE-2016-4437", "CVE-2020-1957"],
    "Fastjson": ["CVE-2017-18349", "CVE-2022-25845"],
    "WebLogic": ["CVE-2020-14882", "CVE-2023-21839"],
    "Spring Framework": ["CVE-2022-22965", "CVE-2022-22963"],
    "Nginx": ["CVE-2021-23017"],
    "Redis": ["CVE-2022-0543"],
    "MinIO": ["CVE-2023-28432"],
    "JumpServer": ["CVE-2023-42442"],
    "ThinkPHP": ["CVE-2018-20062"],
    "Laravel": ["CVE-2021-3129"],
    "WordPress": ["CVE-2019-8942"],
    "phpMyAdmin": ["CVE-2018-12613"],
    "Nexus Repository": ["CVE-2019-7238"],
    "Harbor": ["CVE-2019-16097"],
    "GitLab": ["CVE-2023-2825"],
    "Confluence": ["CVE-2023-22527"],
    "Jira": ["CVE-2019-11581"],
    "Apache Solr": ["CVE-2019-17558"],
    "Kibana": ["CVE-2019-7609"],
    "MySQL": ["CVE-2016-6662"],
    "PostgreSQL": ["CVE-2019-9193"],
    "Apache Tomcat": ["CVE-2020-1938"],
    "Apache Struts": ["CVE-2017-5638"],
    "Log4j": ["CVE-2021-44228"],
    "Apache HTTP Server": ["CVE-2021-41773"],
}


def _from_cve5(obj):
    meta = obj.get("cveMetadata") or {}
    cid = str(meta.get("cveId") or "")
    if not CVE_RE.match(cid):
        return None
    cna = ((obj.get("containers") or {}).get("cna") or {})
    summary = ""
    for d in cna.get("descriptions") or []:
        if isinstance(d, dict) and d.get("lang", "").startswith("en") and d.get("value"):
            summary = d["value"]
            break
    cvss = 0.0
    for m in cna.get("metrics") or []:
        for k in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            try:
                cvss = max(cvss, float((m.get(k) or {}).get("baseScore")))
            except (TypeError, ValueError, AttributeError):
                pass
    refs = [r.get("url") for r in (cna.get("references") or []) if isinstance(r, dict)][:2]
    return {
        "id": cid,
        "cvss": round(cvss, 1),
        "published": str(meta.get("datePublished") or "")[:10],
        "kev": False,
        "summary": " ".join(summary.split())[:400],
        "refs": refs,
        "notable": True,
    }


def fetch_one(cve_id, timeout=30):
    url = "https://cve.circl.lu/api/cve/" + urllib.parse.quote(cve_id)
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cve-index-builder"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                obj = json.loads(r.read() or b"{}")
            if isinstance(obj, dict) and "cveMetadata" in obj:
                return _from_cve5(obj)
            if isinstance(obj, dict) and obj.get("id"):
                return {
                    "id": str(obj["id"]),
                    "cvss": round(score(obj), 1),
                    "published": str(obj.get("published") or "")[:10],
                    "kev": bool(obj.get("cisaExploitAdd")),
                    "summary": " ".join(_desc(obj).split())[:400],
                    "refs": [r.get("url") for r in (obj.get("references") or []) if isinstance(r, dict)][:2],
                    "notable": True,
                }
            return None
        except Exception:
            time.sleep(6)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-per-product", type=int, default=20)
    ap.add_argument("--out", default="knowledge")
    a = ap.parse_args()

    data = {"source": "circl.lu CVE search", "generated_at": time.strftime("%Y-%m-%d"),
            "products": {}}
    all_cves = {}
    for name, vendor, product in PAIRS:
        try:
            d = fetch(vendor, product)
        except Exception as exc:  # noqa: BLE001
            print("skip %-22s %s" % (name, type(exc).__name__))
            continue
        cves = parse(d)
        source = "circl"
        if not cves:
            try:
                time.sleep(6)
                kw = KEYWORDS.get(name, name.split()[0])
                cves = nvd_parse(nvd_keyword(kw))
                source = "nvd-keyword"
                token = kw.lower()
                cves = {k: v for k, v in cves.items() if token in v.get("summary", "").lower()}
            except Exception as exc:  # noqa: BLE001
                print("empty %-22s (%s)" % (name, type(exc).__name__))
                continue
        if not cves:
            print("empty %-22s" % name)
            continue
        items = select_mix(list(cves.values()), a.max_per_product)
        data["products"][name] = {"vendor": vendor, "product": product, "source": source, "cves": items}
        for it in items:
            if it["id"] not in all_cves or it["cvss"] > all_cves[it["id"]]["cvss"]:
                all_cves[it["id"]] = it
        print("%-22s %-12s %d (kept %d)" % (name, source, len(cves), len(items)))
        time.sleep(0.4)

    for name, ids in NOTABLE.items():
        info = data["products"].get(name)
        if not info:
            continue
        have = {c["id"] for c in info["cves"]}
        for cid in ids:
            if cid in have:
                for c in info["cves"]:
                    if c["id"] == cid:
                        c["notable"] = True
                continue
            try:
                it = fetch_one(cid)
            except Exception:
                it = None
            if it:
                it["notable"] = True
                info["cves"].insert(0, it)
                have.add(cid)
        time.sleep(0.3)

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "cve-index.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)

    md = ["# Offline CVE index", "",
          "Source: CIRCL CVE search, generated %s. %d products, %d unique CVEs." % (
              data["generated_at"], len(data["products"]), len(all_cves)), "",
          "Use this when you have a product/version but no internet. Prefer CVSS>=7 and recent years;",
          "always verify the vulnerable version range before sending a payload.", ""]
    for name, info in data["products"].items():
        md.append("## %s" % name)
        md.append("")
        md.append("| CVE | CVSS | published | summary |")
        md.append("|---|---|---|---|")
        for it in info["cves"]:
            s = it["summary"].replace("|", "\\|")[:160]
            md.append("| %s | %.1f | %s | %s |" % (it["id"], it["cvss"], it["published"], s))
        md.append("")
    top = sorted(all_cves.values(), key=lambda x: (-x["cvss"], x["published"]))[:60]
    md.append("## Top CVEs across indexed products (CVSS desc)")
    md.append("")
    for it in top:
        md.append("- **%s** (%.1f, %s) %s" % (it["id"], it["cvss"], it["published"], it["summary"][:180]))
    with open(os.path.join(a.out, "CVE-INDEX.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")

    print("wrote %s/cve-index.json and CVE-INDEX.md (%d products, %d CVEs)" % (
        a.out, len(data["products"]), len(all_cves)))


if __name__ == "__main__":
    main()
