#!/usr/bin/env python3
"""rgkit.caps - 把"技能"从 prompt 里的散文，改成按触发条件拉取的一行事实

为什么改
    实测（2026-11-25 run）：38 个 SKILL.md 共 349KB（≈87k tokens 若全载），
    AGENTS.md 36KB 常驻，但整轮 49 次解题里我**一次都没读过 SKILL.md** ——
    常驻成本 100%，实际使用 0%。真正救命的不是"手法大全"，而是
    "某个可观察特征 → 某条具体动作"的短映射（Cairn 的 Fact，不是 Skill）。

形态
    每个 cap 是一行（≈40 tokens）：
        {id, family, trigger[正则], action, cost, ref}
    - trigger 只匹配**可观察的东西**：技术栈名/响应特征/端口/banner/报错
    - action 是一条可执行动作（含具体命令/参数）
    - ref 指向 skills 里的深文章节（需要时再读，不预先塞进上下文）

用法
    python bin/rgkit.py caps index                       # 一页看完都有哪些能力（~30 行）
    python bin/rgkit.py caps suggest --text "<指纹或digest>" [--limit 3]
    python bin/rgkit.py caps cost                        # 常驻 vs 拉取的实测对比
    python bin/rgkit.py caps check --text "…" --expect family   # 回归：触发是否命中
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CAPS = os.environ.get("RGKIT_CAPS") or os.path.join(HERE, "data", "caps.jsonl")

# 只写"可见特征 -> 动作"。禁止写题目答案、禁止写具体 flag。
SEED = [
    ("web.waf", "边界 WAF 拦 SQLi/命令注入", [
        r"modsecurity|waf|403 forbidden.*(nginx|apache)", r"被阻止|blocked"],
     "先试 4 类编码绕过：分块传输、Content-Encoding: gzip、全角/Unicode 归一化字符（%EF%BC%87）、"
     "注释与大小写混写；命令注入则用 c''at / l''s / ${IFS}", "2min",
     "skills/ctf/ctf-web"),
    ("web.authz", "登录/鉴权页面", [r"login|signin|密码|凭据", r"set-cookie"],
     "最小可判别对：admin'-- - 与 admin'x；再看 302 目标与 Set-Cookie 差异；"
     "默认/泄露凭据优先于爆破（页面注释、/js/*.js、/robots.txt）", "3min",
     "skills/ctf/ctf-web"),
    ("web.upload", "上传点", [r"upload|上传|multipart"],
     "先测扩展名黑名单（x.php.jpg、x.phtml、.htaccess AddType），再测内容检测；"
     "polyglot：PNG+PHP / GIF+ZIP / PDF+ZIP", "5min", "skills/ctf/ctf-web"),
    ("web.traversal", "参数化文件名/路径", [r"\?(id|file|path|lang|page|view|tpl|template)=", r"\.php\?", r"download|include"],
     "遍历三连：../../  →  ....//....//  →  百分号编码；php 源码用 php://filter；"
     "命中后立刻找写点做日志包含", "3min", "skills/ctf/ctf-web"),
    ("web.ssti", "模板渲染/预览", [r"template|tpl|jinja|twig|预览|预览|render"],
     "最小探测 {{7*7}} / ${7*7} / <%=7*7%>；命中后 lipsum.__globals__ 或 "
     "cycler.__init__.__globals__ 取 os", "2min", "skills/ctf/ctf-web"),
    ("web.ssrf", "服务端取 URL", [r"url=|webhook|fetch|probe|同步|导入"],
     "先发 3 个请求区分守卫类型（私网字面量/解析后判私网/仅看字符串）；"
     "'解析后判私网'只能靠重定向二次请求或可控 DNS", "4min", "skills/ctf/ctf-web"),
    ("web.deser", "序列化/对象注入", [r"unserialize|pickle|yaml\.load|__destruct|ObjectInputStream"],
     "先看有没有泄漏的类源码（/sdk.php、/src）；有就先画 __destruct/__wakeup 链；"
     "Python 侧试 getattr.__self__、REDUCE 不受限", "6min", "skills/ctf/ctf-web"),
    ("web.jwt", "JWT/KID/JKU", [r"eyJ[A-Za-z0-9_-]{10,}", r"kid|jku|alg"],
     "三连：alg=none、kid 路径穿越（指向可读文件当密钥）、jku 自控 JWKS（HS256 oct key）", "3min",
     "skills/ctf/ctf-web"),
    ("jw.python", "Python 受限执行", [r"python|pyjail|__builtins__|sandbox"],
     "列 __subclasses__ 找 _wrap_close → __init__.__globals__ 取 builtins；"
     "被禁字符用 chr() 拼；黑名单关键词用字符串拼接", "3min", "skills/ctf/ctf-web"),
    ("jw.js", "JS 沙箱", [r"vm2|runInNewContext|vm\.|sandbox"],
     "vm: this.constructor.constructor('return process')()；vm2 3.9.19: "
     "Symbol.for('nodejs.util.inspect.custom') + WebAssembly.compileStreaming", "3min",
     "skills/ctf/ctf-web"),
    ("svc.read", "TCP 行协议服务", [r"^\d{3} [a-z]+ ready|Type HELP|Commands:"],
     "HELP 后找'打印长度超过自身数据'的命令：LAST/HIST/DUMP/HEARTBEAT <len>/COPY <neg off>；"
     "固定缓冲 + 无长度校验 = 越界读 flag", "3min", "skills/pwn"),
    ("re.python", "无 gdb/objdump 的二进制", [r"ELF|stripped|\.so"],
     "elftools 取段 → capstone 反汇编 → unicorn 只跑校验/解密函数；"
     "先让模拟复现一个已知输入，再反推；别先推公式", "5min", "skills/rev"),
    ("re.crypto", "静态 blob + 校验函数", [r"xor|rc4|tea|fnv|rotate|rol"],
     "四类固定形态：blob^key / rot-add-xor 逐字节可逆 / RC4·TEA(用已知明文验) / "
     "FNV 预映像（反乘 + 末尾字节可打印）", "6min", "skills/rev"),
    ("cloud.s3", "对象存储 path-style", [r"s3|bucket|ListBucketResult|azurite"],
     "先 GET /（列桶）→ README 找私有桶名 → 匿名 ListBucket；"
     "SAS/预签名参数只在拼接处注入 query", "2min", "skills/ctf/ctf-web"),
    ("cloud.imds", "云元数据 SSRF", [r"imds|169\.254|metadata"],
     "打 iam/security-credentials/ 拿 AccessKey/Secret；flag 常在 SecretAccessKey 里", "2min",
     "skills/ctf/ctf-web"),
    ("app.db", "SQLite 后端", [r"sqlite|no such table|SQLSTATE.*HY000"],
     "sqlite_master 拿表结构，group_concat 一次dump；注意 UNION 列数（报错会告诉你）", "3min",
     "skills/ctf/ctf-web"),
    ("app.race", "次数/额度/优惠券类", [r"coupon|优惠券|limit|每日|仅一次"],
     "先单发 1 次确认校验顺序（401 在消耗之前？），再 20-40 并发；"
     "同账号并发窗口通常 50-200ms", "3min", "skills/ctf/ctf-web"),
    ("app.massassign", "PATCH/部分更新接口", [r"update|patch|draft|增量"],
     "传未声明字段（receipt_path/role/owner_id/status）看是否被接受；"
     "之后通常有 download/preview 面把它读出来", "3min", "skills/ctf/ctf-web"),
    ("app.gateway", "Next.js / 前端+后端分离", [r"_next/static|__NEXT_DATA__|data-api-prefix"],
     "先确认后端是否只在内网（前端 HTML 里的 api-prefix）；"
     "能打的只有前端自身面（/_next/image SSRF、RSC）——别把'后端不通'写成缺陷", "3min",
     "skills/ctf/ctf-web"),
    ("ops.panel", "管理面板（1Panel 等）", [r"1panel|panel|entrance|登录"],
     "先找 security entrance（URL 首段/JS 里的默认值）；登录后走 app-store/文件管理拿命令执行", "4min",
     "skills/ctf/ctf-web"),
    ("ops.oa", "老旧 OA/中间件", [r"协同办公|OA|webtools|OFBiz|struts"],
     "先定版本（页脚/静态资源 hash），再查公开 CVE 的**具体端点**；"
     "OFBiz：webtools ProgramExport 需要 form 里的 submitButton", "5min", "skills/ctf/ctf-web"),
    ("graph.db", "图数据库 Gremlin", [r"hugegraph|gremlin|tinkerpop"],
     "Gremlin 沙箱若按**线程名**判定（callFromGremlin），用 Unsafe 改 Thread.name 即可绕；"
     "然后 File/exec 全通", "4min", "skills/ctf/ctf-kb"),
    ("geo.server", "GeoServer", [r"geoserver|geotools|WFS"],
     "2.23.x 有 CVE-2024-36401：WFS filter 的 PropertyName 里 exec(Runtime,'cmd')；"
     "无回显就走 curl -d @/challenge/flag.txt http://<our-ip>:port", "3min",
     "skills/ctf/ctf-web"),
    ("ai.sandbox", "AI 平台（Gradio/ComfyUI/Langflow/Dify）", [r"gradio|comfyui|langflow|dify"],
     "Gradio 4.x: /component_server move_resource_to_block_cache 读任意文件；"
     "ComfyUI: /api/userdata dir 参数；Langflow: /api/v1/validate/code；Dify: 只有前端面", "4min",
     "skills/ctf/ctf-web"),
    ("team.parallel", "多箱并行", [r"capacity|max active"],
     "1 lead（只调度）+ 2-3 executor/箱；lead 用 fgs digest 决策，executor 用 beat --new 交事实", "1min",
     "bin/rgkit/fgs.md"),
    ("proc.stall", "无新原语超过 15 分钟", [r"idle > 900s|stale step"],
     "写三行（当前假设/已排除/下一招）→ rotate --next（自动开下一箱）；"
     "这是排期不是判定", "1min", "PLAYBOOK.md"),
]


OVERRIDDEN = bool(os.environ.get("RGKIT_CAPS"))


def ensure():
    if os.path.exists(CAPS) and os.path.getsize(CAPS) > 0:
        return
    if OVERRIDDEN:
        # 不静默回落到内置种子：显式指定的知识库不存在就是错
        raise SystemExit("RGKIT_CAPS=%s 不存在；显式覆盖时不会回落到内置 SEED"
                         % CAPS)
    with open(CAPS, "w", encoding="utf-8") as f:
        for cid, fam, trig, act, cost, ref in SEED:
            f.write(json.dumps({"id": cid, "family": fam, "trigger": trig,
                                "action": act, "cost": cost, "ref": ref},
                               ensure_ascii=False) + "\n")


def load():
    ensure()
    out = []
    for line in open(CAPS, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def suggest(text, limit=3, min_hits=1):
    """Rank caps by how many of their triggers fire on the text."""
    low = (text or "").lower()
    scored = []
    for c in load():
        hits = 0
        for pat in c["trigger"]:
            try:
                if re.search(pat, text or "", re.I):
                    hits += 1
            except re.error:
                if pat.lower() in low:
                    hits += 1
        if hits >= min_hits:
            scored.append((hits, c))
    scored.sort(key=lambda x: (-x[0], x[1]["id"]))
    return [c for _, c in scored[:limit]]


def index():
    lines = ["# capability index  (按需拉取；每行 ≈40 tokens)"]
    fam = {}
    for c in load():
        fam.setdefault(c["family"].split(".")[0], []).append(c)
    for k in sorted(fam):
        for c in fam[k]:
            lines.append("  %-12s %-34s %s  [%s]" % (c["id"], c["family"],
                                                    c["trigger"][0][:38], c["cost"]))
    lines.append("# 用法: caps suggest --text '<指纹|digest>'   -> 返回 <=3 条可执行动作")
    return "\n".join(lines)


def cost():
    import glob
    skills = glob.glob(os.path.join(os.path.dirname(HERE), "..", "skills", "**", "SKILL.md"),
                       recursive=True)
    sk_bytes = 0
    for p in skills:
        try:
            sk_bytes += os.path.getsize(p)
        except OSError:
            pass
    ag = os.path.join(os.path.dirname(HERE), "..", "AGENTS.md")
    ag_bytes = os.path.getsize(ag) if os.path.exists(ag) else 0
    caps = load()
    cap_bytes = os.path.getsize(CAPS)
    per = cap_bytes // max(1, len(caps))
    return ("always-on now : %d SKILL.md = %dKB  + AGENTS.md %dKB  (每次请求都付)\n"
            "pulled design : %d caps = %dKB total, %dB/entry, suggest 返回 <=3 => <=%dB/次\n"
            "this run      : SKILL.md 实际被读取 0 次（49 题全解期间）"
            % (len(skills), sk_bytes // 1024, ag_bytes // 1024,
               len(caps), cap_bytes // 1024, per, per * 3))


def cli(args):
    cmd = args[0] if args else "index"
    opt = {}
    i = 1
    while i < len(args):
        if args[i].startswith("--"):
            k = args[i][2:]
            v = args[i + 1] if i + 1 < len(args) else "1"
            opt[k] = v
            i += 2
        else:
            i += 1
    if cmd == "index":
        return index()
    if cmd == "cost":
        return cost()
    if cmd == "suggest":
        hits = suggest(opt.get("text", ""), int(opt.get("limit", 3)))
        if not hits:
            return "no cap matched -> 这是新情况，值得写一条 cap（trigger 用你刚刚看到的特征）"
        return "\n".join("  %-12s %s\n      -> %s" % (c["id"], c["family"], c["action"])
                         for c in hits)
    if cmd == "add":
        rec = {"id": opt.get("id", ""), "family": opt.get("family", ""),
               "trigger": (opt.get("trigger") or "").split("||"),
               "action": opt.get("action", ""), "cost": opt.get("cost", "5min"),
               "ref": opt.get("ref", "")}
        if not (rec["id"] and rec["trigger"][0] and rec["action"]):
            return "need --id --trigger --action (trigger 用可见特征，action 要可执行)"
        ensure()
        with open(CAPS, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return "cap %s added (%d triggers)" % (rec["id"], len(rec["trigger"]))
    if cmd == "check":
        hits = suggest(opt.get("text", ""), 5)
        want = opt.get("expect", "")
        ids = [c["id"] for c in hits]
        return "expect=%s got=%s -> %s" % (want, ids,
                                           "PASS" if want in ids else "FAIL")
    return __doc__


if __name__ == "__main__":
    print(cli(sys.argv[1:]))
