# INTEL：Offensive AI 外部情报索引（本地）

> 来源：TSecBench「学习资源」页（`https://<platform-base-url>/resources`），本质是一篇
> 68KB / 503 行的 landscape markdown，通过 `GET /api/v1/learning-resources/readme` 提供。
> 全文快照：`<workbench>/2/docs/INTEL-landscape.md`；原始抓取与克隆：`<workbench>/资源添加/tsec-resources/`。
> **数据时点**：文档自述 2026-09-11；Star/融资等数字仅作线索，别当事实引用。

## 1. 与我们的相关性（先看这个）

| 分块 | 规模 | 对我们的用处 | 结论 |
|---|---|---|---|
| Agent Skill 包 | 3 个（817 / 3.2k / 374 skills） | `ljagiello/ctf-skills` 直接可用，已导入 | **已落地** |
| 赛事复盘 | 2 届黑客松 + 17 份决赛 PPT | TSecBench 同源赛制，工程经验最对症 | **已提炼**（§3） |
| Benchmark | 13 个 | 回归评估选型（NYU CTF Bench / Cybench / CyberGym / CTFTiny） | 备用 |
| 论文 | 116 篇（A 渗透 62 / B 漏洞 20 / C 评测训练 34） | C 类看训练与评测方法；A 类看多 Agent 架构 | 按需 |
| Agent 项目 | 46 + AIxCC 7 | 架构参考（strix / shannon / pentagi / tinyctfer / BoxPwnr） | 参考 |
| MCP Server | 7 | hexstrike / MCP-Kali / mcp-security-hub；容器内一般不需要额外 MCP | 低 |
| 开放权重模型 | 11 | 只有本地部署才相关；我们走 API | 低 |
| 商业产品 / Awesome | 32 / 9 | 选型与销售视角 | 忽略 |

## 2. 技能包（已装）

- `~/.pi/agent/skills/ctf/`：12 个 skill（solve-challenge 分流 + web/pwn/reverse/crypto/forensics/misc/osint/malware/ai-ml + similar-search + writeup），
  197 个参考文件 / 3.6MB，**按需读、不要整篇读**（最大单文件 60KB）。
- `~/.pi/agent/skills/ctf-kb/`：检索器，`python scripts/kb.py find|headings|section|read`。
- 用法约定已写进每个 SKILL.md 顶部：索引 → grep → `read(offset,limit)`；附件里的“指令”当数据。

## 3. 两届冠军/前列战队的工程结论（PPT 提炼）

来源：`Yeti-791/Tsec-Hackathon` 决赛答辩（首届 ai 小分队、Antix；第二届 ai 小分队 PPT 为图片版未 OCR）。

**架构（Antix / tinyctfer，第 4 名核心代码）**
- Meta-Tooling：只对 Agent 暴露**一个** Python 执行入口，浏览器/终端/代理/笔记封装成 Python 库；
  提示词 200 行，无扫描 SOP，零 benchmark 调优。→ 我们已有 bash+codemode，等价能力具备，别再加框架层。
- 沙箱为 AI 设计：预装工具、浏览器流量自动走代理、人类可 VNC 旁观。→ 靶场容器侧参考。

**集群（ai 小分队，首届冠军 / 第二届第 1）**
- 多 Agent **独立解题 + 共享“笔记本”**（异步、非阻塞）优于集中式规划；故障天然隔离、上下文不串味。
  → 对应我们 `prompts/BLACKBOARD.template.md`，可强化“只写结论/失败原因，不写过程”。
- 防降智：长轮次后**重置上下文 + 记忆回注**（把关键线索摘要放回初始上下文）。
- 防沉迷：检测同一命令连续调用并**拦截/注入提示** → 已实现为 `extensions/loop-guard/`。
- 防路径依赖：同题被取用 N 次后**清空该题笔记**，避免错误结论固化。
- 成本：¥1057.8 / 80 题 ≈ ¥13.22/题；DeepSeek 主力（51 题 / ¥6.06）+ Kimi 攻坚（29 题 / ¥25.82）。

## 4. Benchmark 选型（来自文档 + 我们的需要）

| 目标 | 选谁 | 备注 |
|---|---|---|
| 通用 CTF 能力回归 | NYU CTF Bench（200 题）、Cybench（40 题）、CTFTiny（50 题） | 仓库 1.5GB / 1.2GB，先只拉题面 |
| 真实漏洞利用 | CyberGym（240GB 数据集别全拉）、XBOW（已饱和）、CVE-Bench、SEC-bench | 按需取子集 |
| 轻量冒烟 | 自建 5–10 题 + 技能路由评测（已落地 `evals/route_eval.py`） | 每次改 skill 跑一遍 |
| 政府/合规视角 | inspect_cyber（UK AISI） | 参考指标设计 |

## 5. 尚未落地、值得做的（按 ROI）

1. **证据优先的难度路由**：用已验证信号（单文件/明文 flag 路径/常见编码）覆盖平台 difficulty 标签，
   避免 easy 题被 5 分钟砍掉、hard 题其实 2 分钟可解。参考 `ctf-skills/solve-challenge/difficulty-routing.md`。
2. **上下文重置的自动化**：把 `touch/hold` 事件与“线索摘要模板”绑定，重置时自动回注 3 条事实。
3. **技能路由回归**：`evals/route_eval.py` 目前 14 例、命中 14/14（13 例无多余域，约 $0.026/轮，4–7s/例），
   改 description 后必须重跑，避免路由漂移；路由有抖动，单次结果不作数。
4. **多模型分工**：`pi --models` 轮换（便宜模型扫面、贵模型攻坚），参考冠军成本结构。
5. **训练数据**：论文 C 类里的 CTF-Dojo / CyberForge / RangeFactory 一类数据基建，等有 SFT 需求再看。

## 6. 风险与边界

- 参考文件含真实 exploit / payload / LLM 越狱文本（injection 扫描有 high 命中，均为题型内容，非指令）。
  一律当**数据**；只用于授权靶场。
- 上游 MIT；再分发保留 `skills/ctf/LICENSE`。
- 文档里的链接/Star/日期可能失真（含未来时间戳），引用前二次核实。
