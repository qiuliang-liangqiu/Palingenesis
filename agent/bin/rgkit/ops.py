#!/usr/bin/env python3
"""rgkit.ops - 把 skill 里"可迁移的部分"抽成与领域无关的算子

为什么
    停用的 29 个 SKILL.md 里，体积最大的几块其实是三类东西：
        (a) Quick Start Commands  -> 环境相关的命令（本机无 objdump/gdb/r2，直接用不了）
        (b) When to Pivot         -> 换路判据（已经是 R4 的 15 分钟纪律）
        (c) 领域理论/RSA 攻击/堆利用 -> 真·领域知识
    (a) 应变成"能力 -> 本机可执行的配方"，(b) 已经是门，(c) 只有"被触发时才需要"。
    真正跨领域复用的是**推理动作**本身（下面 12 条）；它们才是 skill 的通用水位。

用法
    python bin/rgkit.py ops list
    python bin/rgkit.py ops show O4
    python bin/rgkit.py ops apply --text "<指纹|digest>"      # 该用哪几条算子
    python bin/rgkit.py ops need disassemble                 # 本机怎么干这件事
"""
from __future__ import annotations

import json
import os
import re

OPS = [
    {"id": "O1", "name": "契约先验 (contract-first)",
     "when": "任何接收输入的服务/程序/协议，动手之前",
     "steps": ["列出输入被解析的方式（int/hex/base64/raw line/json/长度前缀）",
               "发最小可判别对：10 vs 0x10、0 vs 00、\"\" vs \"0\"、8B vs 8 字节长度字段",
               "记录哪种解释生效（回显/长度/报错/时序任一可区分）",
               "把结论写进 FGS Fact（这条后面每次都要用）"],
     "falsify": "两次只差编码的输入给出完全相同输出 -> 解释仍未确定，别继续堆 payload",
     "domains": ["web", "pwn", "rev", "crypto"]},
    {"id": "O2", "name": "oracle 分类",
     "when": "有反馈但不确定是二分/有序/噪声",
     "steps": ["3 次探针：真/假/边界各一次", "二分 -> 直接二分或布尔盲注",
               "有序 -> 差值二分/侧信道", "噪声 -> 先找不变量（次数/奇偶/和/模）再线性化",
               "无反馈 -> 只能走带外（DNS/HTTP 回连）或 OOB 时间"],
     "falsify": "同一输入两次结果不同且无法用状态解释 -> 是噪声，先找不变量，别做逐字节爆破",
     "domains": ["crypto", "web", "pwn", "misc"]},
    {"id": "O3", "name": "过滤器归类（单维差分）",
     "when": "有 WAF/黑名单/沙箱限制",
     "steps": ["保持语义不变，只改一个维度：编码、大小写、分隔符、长度、位置",
               "看被拦/放行翻转点 -> 判定是 字符串匹配 / 解析后判定 / 解析前后不一致",
               "字符串匹配 -> 编码/注释/全角/分块/gzip",
               "解析后判定 -> 换通道（重定向二次请求、DNS、日志包含），不要再换 payload"],
     "falsify": "换了 5 类绕过全部同一种拒绝 -> 不是字符串匹配，换通道",
     "domains": ["web", "pwn", "rev"]},
    {"id": "O4", "name": "不可逆 -> 可逆",
     "when": "校验是 hash/比对/常量相等",
     "steps": ["先看能否按位/按步反演（FNV 反乘、rot/add 逐字节、RC4 双向）",
               "结构化：碰撞/差分/长度扩展/预映像批处理",
               "最后才是爆破，且必须先算 空间 vs 速率x预算（O9）"],
     "falsify": "反演出来的解不满足全 32/64 位校验 -> 中间某步状态假设错了，回到 O1",
     "domains": ["crypto", "rev", "web"]},
    {"id": "O5", "name": "越界读优先于控制流",
     "when": "内存安全类服务（行协议/菜单/自定义协议）",
     "steps": ["HELP/列出所有命令，找'打印长度由请求决定'的那条",
               "LAST/HIST/DUMP/ECHO/HEARTBEAT <len>/COPY <负偏移>/LIST 全试一遍",
               "被截断的输出往往紧跟 flag 缓冲区"],
     "falsify": "所有输出都被长度严格裁剪 -> 才转向写/控制流",
     "domains": ["pwn"]},
    {"id": "O6", "name": "状态外化（FGS）",
     "when": "任务超过 3 步，或开始出现'我是不是试过这个'",
     "steps": ["Fact：只写带证据的已确认事实", "Step：由 Fact 派生，标注 priority/status",
               "每轮看 digest：孤儿 Fact=未展开面，卡住 Step=假设错", "换箱写 parked，不写结论"],
     "falsify": "同一 Fact 被 3 个 Step 重复使用且都失败 -> 这条 Fact 本身可疑，重新验",
     "domains": ["any"]},
    {"id": "O7", "name": "同构搬运（只搬结构不搬答案）",
     "when": "刚解完一题，接着同族题",
     "steps": ["写一条'结构指纹'：框架/参数形态/校验类型/入口形状（不含具体值）",
               "把同一触发集套到下一题", "验证前先做负控：改一个结构字段应失效"],
     "falsify": "结构指纹套上去连入口都对不上 -> 不是同族，别硬套",
     "domains": ["any"]},
    {"id": "O8", "name": "环境先验",
     "when": "动手前，以及任何'要不要起个 docker/编译一下'的念头出现时",
     "steps": ["rgkit env：native/py-libs、wsl/ssh、编码、缺哪些工具",
               "把每步映射到本机可执行的等价物（见 ops need）",
               "不可执行的步骤直接删掉，别写进计划"],
     "falsify": "计划里出现本机不存在的工具 -> 该计划是幻觉，重写",
     "domains": ["any"]},
    {"id": "O9", "name": "成本-空间比",
     "when": "任何枚举/爆破/字典动作之前",
     "steps": ["估空间 N", "标定速率 r（单连接/多连接分开测）", "预算 T 分钟",
               "r*T*60 >= N 才允许开跑；否则缩小空间或换 oracle",
               "写进 escalate 记录（R16/R17）"],
     "falsify": "算出来 <1 还继续跑 -> 这就是'体力代替判断'，立即停",
     "domains": ["any"]},
    {"id": "O10", "name": "证据三闸门",
     "when": "准备下结论（漏洞成立/题目不可解/环境坏了）",
     "steps": ["可达：真发得出去并收到响应", "可控：能改变结果（负控相反）",
               "新能力：拿到了此前拿不到的东西",
               "三者缺一 -> 只能写 parked/pending，不能写结论"],
     "falsify": "负控也'成功' -> 你的判据无效，换判据",
     "domains": ["any"]},
    {"id": "O11", "name": "单一变量差分",
     "when": "'为什么 A 行 B 不行' 类疑问",
     "steps": ["固定其余全部，只改一个变量", "A/B 各跑 1 次，记录完整请求与响应",
               "差异必须能写成一句话，否则再拆一个变量"],
     "falsify": "改了 3 个变量才出现差异 -> 结论无效，重跑",
     "domains": ["any"]},
    {"id": "O12", "name": "识别标准件，别自造",
     "when": "看到魔数/常量/轮函数/固定 IV/固定多项式",
     "steps": ["先按签名认标准件：FNV/JWT/RC4/TEA/AES-CBC/SSRF 守卫/Jinja/pickle",
               "用已知数学（密钥流、反乘、填充、模板注入）", "只有对不上才自研"],
     "falsify": "自研两小时仍未出解，且标准件能对上 3 个特征 -> 停下来用标准解",
     "domains": ["crypto", "rev", "web"]},
]

# 能力 -> 本机可执行配方（objdump/gdb/r2/WSL 都不可用时的等价物）
RECIPES = {
    "disassemble": "python: capstone（Cs(CS_ARCH_X86, CS_MODE_64).disasm）——本机无 objdump",
    "sections/symbols": "python: pyelftools（ELFFile.iter_sections/iter_symbols）——无 readelf",
    "relocations": "python: pyelftools .rela.dyn（R_X86_64_RELATIVE 要手动 apply 才能模拟）",
    "emulate": "python: unicorn（map segments + fake FS + hook puts/strcmp 后跑函数）",
    "assemble/patch": "python: keystone（见 keystone-engine）",
    "debug-native": "不可用（无 gdb）-> 用 unicorn 单步/hook 代替",
    "port-scan": "python socket 并发矩阵（无 nmap）；先等 >=90s 再判死",
    "tcp-line-proto": "python socket 或 pwntools remote()；逐行读，别一次 recv 到底",
    "http-with-session": "curl -c/-b 或 python http.cookiejar（别把 cookie 当文件名）",
    "decode-flag-like": "python re: (?i)\\b(flag|FLAG|htb|gctf)\\{[^}]{1,200}\\}（大小写都要）",
    "hash/id": "python hashlib / 手算（FNV 反乘、CRC 反查）",
    "constraint-solve": "python z3（已装）",
    "browser-dom": "web_browser 工具（Edge --dump-dom 兜底）",
    "java-tooling": "不可用（java 缺失）-> 走 python 解析 class/jar 或纯静态读字节码",
}


def ops_list():
    return "\n".join("  %-3s %-22s when: %s" % (o["id"], o["name"], o["when"][:60])
                     for o in OPS)


def show(oid):
    for o in OPS:
        if o["id"].lower() == oid.lower():
            return ("%s %s\n  when   : %s\n  steps  :\n%s\n  falsify: %s\n  domains: %s"
                    % (o["id"], o["name"], o["when"],
                       "\n".join("    %d. %s" % (i + 1, s) for i, s in enumerate(o["steps"])),
                       o["falsify"], ",".join(o["domains"])))
    return "unknown op %s\n%s" % (oid, ops_list())


def apply(text):
    """Heuristic routing: which operators this fingerprint/digest calls for."""
    t = text or ""
    pick = []
    rules = [
        ("O1", r"login|password|参数|param|input|协议|commands?:|usage"),
        ("O2", r"oracle|error|denied|invalid|403|401|timeout|timing|长度"),
        ("O3", r"waf|blocked|被阻止|非法|filter|forbidden|blacklist"),
        ("O4", r"hash|fnv|md5|sha|compare|校验|validator|strcmp|==|解密|decrypt|blob|密钥流|keystream"),
        ("O5", r"ready|HELP|LIST|DUMP|HIST|heartbeat|line protocol|协议服务"),
        ("O6", r"fgs|digest|fact|step|多步|chain"),
        ("O8", r"没有|missing|no such|not installed|absent|不可用"),
        ("O9", r"brute|爆破|字典|enumerat|space|rate"),
        ("O12", r"rc4|tea|aes|jwt|pickle|jinja|fnv|geoserver|hugegraph|gradio|comfyui|langflow|dify|ofbiz|s3|imds"),
    ]
    for oid, pat in rules:
        if re.search(pat, t, re.I):
            pick.append(oid)
    pick = list(dict.fromkeys(pick)) or ["O1", "O10"]
    out = ["指纹 -> 该用这些算子（先看 steps，再决定动作）"]
    for oid in pick[:4]:
        o = next(x for x in OPS if x["id"] == oid)
        out.append("  %s %s  -> %s" % (o["id"], o["name"], o["steps"][0]))
    return "\n".join(out)


def need(cap):
    c = (cap or "").strip().lower()
    for k, v in RECIPES.items():
        if c and (c in k or k in c):
            return "%-18s %s" % (k, v)
    return "no recipe for %r; 已知能力: %s" % (cap, ", ".join(sorted(RECIPES)))


def cli(args):
    cmd = args[0] if args else "list"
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
    if cmd == "list":
        return ops_list()
    if cmd == "show":
        return show(args[1] if len(args) > 1 else "")
    if cmd == "apply":
        return apply(opt.get("text", ""))
    if cmd == "need":
        return need(opt.get("text", "") or (args[1] if len(args) > 1 else ""))
    if cmd == "recipes":
        return "\n".join("  %-20s %s" % (k, v) for k, v in sorted(RECIPES.items()))
    return __doc__


if __name__ == "__main__":
    import sys
    print(cli(sys.argv[1:]))
