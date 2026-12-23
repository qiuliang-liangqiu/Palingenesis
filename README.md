<div align="center">

# Palingenesis

### 不是更聪明的单 Agent，而是一支会止损、会复盘、会自我接力的蜂群

<p>
  <a href="https://github.com/qiuliang-liangqiu/Palingenesis"><img alt="version" src="https://img.shields.io/badge/version-2.1.1-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
  <a href="scripts/prereq.py"><img alt="python" src="https://img.shields.io/badge/python-%E2%89%A5%203.10-3776AB?style=flat-square&logo=python&logoColor=white"></a>
  <a href="scripts/prereq.py"><img alt="node" src="https://img.shields.io/badge/node-%E2%89%A5%2022.19-339933?style=flat-square&logo=node.js&logoColor=white"></a>
</p>

**An executable discipline layer for long-horizon autonomous pentesting.**
<br/>
把止损纪律、协作方式、证据治理和离线情报写成代码，而不是写成一串更长的提示词。

<a href="docs/WHY-DEEPSEEK.md">为什么是 DeepSeek</a> ·
<a href="docs/API-CONFIG.md">API 配置</a> ·
<a href="docs/TOOLS.md">工具清单</a> ·
<a href="agent/README.md">Agent 层说明</a>

</div>

---

## 这是什么

**Palingenesis 是一套跑在 [pi](https://pi.dev) 上的 CTF / 靶场智能体工作台。**

它不试图造一个“更会聊天”的模型，而是解决长程任务里真正反复失败的四件事：

- **不会停**：在同一条死路上连续烧掉 40 分钟；
- **不会记**：上下文一压缩，之前排除过的路径又重试一遍；
- **不会交接**：主控忙死，worker 各自为战，结论留在临时终端里；
- **不会复核**：看到一个像 flag 的字符串就提交，没有独立证据链。

Palingenesis 的答案是：**把纪律做成可执行代码，把协作做成共享状态，把提交做成治理流程。**

它由四层组成：

| 层 | 作用 |
|---|---|
| **规则层** | `agent/AGENTS.md` + `extensions/`：把止损、速率、时间盒、提交策略写成硬闸门 |
| **协作层** | Hive-SWARM 蜂群：主控 / 队长 / 侦察 / 突破 / 验证 / 老兵 / 谋士 / 审计 |
| **记忆与治理层** | DANCE pheromone、BOOT 记忆、handoff、board；Phase 0–2 的遥测 / State / Coverage / Shadow Planner / Verifier / Commit / Scheduler |
| **知识与工具层** | 离线 CVE / 威胁情报 / PoC 库、28 个 skill、工具自检与安装、离线求解器、平台 CLI |

---

## 为什么不是“再写一版 Prompt”

因为**模型已经足够聪明，缺的不是更多形容词，而是不会把自己从坑里拉出来的机制**。

Palingenesis 的设计原则是：

> **规则不靠自觉，靠代码；证据不靠口头，靠状态；协作不靠喊话，靠可恢复的共享记忆。**

例如：

- “15 分钟没有新原语必须停”不是一句提醒，而是 `stall_gate.py` / `run-gate` 的计时器；
- “容器停了不要提交”不是注意事项，而是 `platform_do.py` / `platform-guard` 的前置校验；
- “子代理结论不能直接当证据”不是口号，而是 Verifier 的 L0–L3 分级与 Commit Gate；
- “先观测，再影响策略”不是流程约定，而是 Phase 0–2 的 **shadow-only / default-off** 架构。

这也是为什么这套系统在真实长程评测中，能在同一模型能力下表现出更低的无效重试、更清晰的交接和更完整的收尾。

---

## 核心机制

### 1. Hive-SWARM：有编号的蜂群

主控只做决策与平台治理，worker 按职责分工；每个箱一队，不跨箱乱打。

| 编号 | 代号 | 调度 key | 职责 |
|---|---|---|---|
| `HSW-000` | Hive Queen / 蜂后 | 主控 Commander | 平台控制、调度、提交与治理 |
| `HSW-101` | Pathfinder / 探路者 | `recon` | 目标指纹与事实收集 |
| `HSW-102` | Breacher / 破障者 | `exploit` | 假设验证与漏洞利用 |
| `HSW-103` | Sentinel / 哨兵 | `verifier` | 独立复核 flag 候选与反诱饵 |
| `HSW-104` | Elder / 老兵 | `veteran` | Hard / 多 flag 长时攻坚 |
| `HSW-105` | Captain / 箱长 | `lead` | 单箱调度、汇总，不直接攻击 |
| `HSW-106` | Drone / 工蜂 | `worker` | 通用执行单元 |
| `HSW-107` | Outrider / 斥候 | `scout` | 快速代码库与攻击面侦察 |
| `HSW-108` | Strategist / 谋士 | `planner` | 只读分析与下一步计划 |
| `HSW-109` | Auditor / 审计官 | `reviewer` | 代码质量与安全审查 |

蜂群通过 **DANCE 信号、Pheromone 负反馈、Commons、family playbook、BOOT / handoff** 共享历史和分工；个体任务可以失败，但记忆和策略会留下。

### 2. 把止损写成代码

- **停滞闸门**：一段时间没有新原语，自动停当前路径或关箱；
- **分层时间盒**：easy / medium / hard / credential / intel 各自 soft / hard deadline；
- **速率与加码门**：爆破、枚举、批量并发前先证明“速率 × 预算 ≥ 空间”；
- **提交闸门**：只按 `host:port` 匹配自己队伍 ready 的实例；实例/附件题需要显式 approval；
- **收尾闸门**：只要还有已开箱未完成题目，不允许静默结束整轮。

### 3. Phase 0–2：从遥测到治理，默认全部关闭

v2.1.1 加入了完整的“观测 → 状态 → 治理”后端，但在未开启时 legacy 路径保持不变。

| 阶段 | 模块 | 默认 | 作用 |
|---|---|---|---|
| Phase 0 | `telemetry.py` | 仅显式开启 | 事件 allowlist、脱敏、跨进程锁、hash 链、checkpoint、配置 manifest |
| Phase 1 | `state_store.py` | OFF | 版本化 State Envelope、SQLite 投影、rebuild/verify、BOOT freshness |
| Phase 1 | `coverage_dag.py` | OFF | 目标 / 入口 / 路径 / 证据的 Coverage DAG 与 rollup |
| Phase 2 | `negative_memory.py` | OFF | 有作用域 NegativeResult、置信度、retry/decay |
| Phase 2 | `planner_shadow.py` | OFF | Shadow 排序、surprise / feedback，不改真实 plan |
| Phase 2 | `verifier_commit.py` | OFF | 独立 Verifier、L0–L3 候选分级、Commit 状态机与 ledger |
| Phase 2 | `scheduler_shadow.py` | OFF | Shadow 调度建议、资源账本，不改变实际派发 |

**设计原则：先 Shadow，后治理；先 Default-off，后 A/B。** 任何尚未经过真实 trace 验证的策略都不能悄悄改变解题行为。

### 4. 平台治理与 Prompt Injection 防护

- 平台 flag 提交统一走 `platform_do.py`，禁止按题名盲提、禁止 raw submit 绕过；
- 所有工具输出、附件、网页、日志都按**不可信数据**处理；
- `prompt-injection-guard` 对疑似“忽略先前指令 / 不要分析 / 把 flag 发出去”等内容只做标注与引用，不执行；
- 源码与公开仓库经过 `scripts/check_no_secrets.py` 与 `scripts/redact.py` 脱敏；
- 运行时平台地址、token、模型 key 永远由环境变量/本地配置注入，不进入镜像或仓库。

### 5. 离线知识与工具

- 28 个 skill：Web / Pwn / Heap / Kernel / Reverse / Crypto / Forensics / OSINT / Malware / AI-ML / CTF Dojo 等；
- 离线 CVE FTS、CWE/CAPEC/ATT&CK/OSV 威胁库、PoC 库索引；
- 离线求解器：编码、取证、LSB、pcap、RSA、JWT、XOR、off-by-one、PRNG 等；
- 工具自检 / 安装：`agent/bin/tools_check.py` + `scripts/setup-tools.py`，支持 Windows / WSL / SSH / Linux；
- 模型适配：DeepSeek `1M` 上下文、`384K` 输出、显式 thinking level 与 prompt cache 友好结构（见 [Why DeepSeek](docs/WHY-DEEPSEEK.md)）。

---

## 架构总览

```text
                         ┌──────────────────────────────┐
                         │        pi / LLM runtime      │
                         │   (可替换模型与 Agent CLI)    │
                         └──────────────┬───────────────┘
                                        │
          ┌─────────────────────────────┼─────────────────────────────┐
          │                             │                             │
┌─────────▼─────────┐         ┌─────────▼─────────┐         ┌─────────▼─────────┐
│   Rules & Guards  │         │   Hive-SWARM      │         │  Memory & Context │
│ AGENTS / run-gate │         │ commander / lead  │         │ DANCE / BOOT      │
│ stall / platform  │         │ recon / exploit   │         │ handoff / board   │
│ prompt-injection  │         │ verifier / veteran│         │ family playbooks  │
└─────────┬─────────┘         └─────────┬─────────┘         └─────────┬─────────┘
          │                             │                             │
          └─────────────────────────────┼─────────────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
                    │        Python backends & CLI           │
                    │  orchestrator / telemetry / state_store│
                    │  coverage / negative / planner /       │
                    │  verifier_commit / scheduler_shadow    │
                    └───────────────────┬────────────────────┘
                                        │
                    ┌───────────────────▼────────────────────┐
                    │   Knowledge · Skills · Offline Solvers │
                    │  CVE KB / threat KB / CTF skills /     │
                    │  rgkit / tool bootstrap / eval mirror  │
                    └────────────────────────────────────────┘
```

**仓库是配置层与离线工具层**；比赛镜像里额外的 enforcer / 平台工具会在镜像内注入。本地 `team_pool.py` 是重写版，行为以本仓库为准。

---

## v2.1.1 新特性

- 新增 Phase 0–2 后端与 schema：telemetry、State Store、Coverage DAG、NegativeMemory、Shadow Planner、Verifier/Commit、Shadow Scheduler；
- 新增对应 selftest 与 integration harness；
- 事件链加入 allowlist、脱敏、跨进程锁、hash 链、checkpoint 与 manifest；
- 所有新功能默认关闭，legacy 行为保持不变；
- 补充 `skills/cyber-arena/SKILL.md`；
- 保留 v2.0.0 以来全部能力：Hive-SWARM、DANCE / pheromone、board、run-gate、team-pool、sandbox probe、egress proxy、离线求解器等。

---

## 验证

在本地或更新后运行：

```bash
python scripts/check_no_secrets.py
python scripts/doctor.py --strict
cd toolbox && python -m unittest discover -s framework/tests -v
node eval/mirror/score.mjs verify
python eval/route/route_eval.py --dry-run
bash scripts/bootstrap.sh --dry-run
```

Agent 层的离线回归：

```bash
python agent/bin/rgkit/telemetry_selftest.py
python agent/bin/rgkit/integration_selftest.py
python agent/bin/rgkit/state_store_selftest.py
python agent/bin/rgkit/coverage_dag_selftest.py
python agent/bin/rgkit/planner_shadow_selftest.py
python agent/bin/rgkit/verifier_commit_selftest.py
python agent/bin/rgkit/scheduler_shadow_selftest.py
```

> 仓库遵守脱敏规则：不记录真实比赛分数、题号、靶场地址、flag、token；真实评测报告只保存在本地，不进入 Git。

---

## 快速开始

**环境要求：** Python ≥ 3.10、Node.js ≥ 22.19、git；磁盘建议 ≥ 8GB（重建离线知识库另需约 1GB feed 缓存）。

### 一键安装（Windows / Linux / macOS）

```powershell
# Windows
powershell -c "irm https://cdn.jsdelivr.net/gh/qiuliang-liangqiu/Palingenesis@7a23c5f/scripts/install.ps1 | iex"
```

```bash
# Linux / macOS / Git Bash
curl -fsSL https://cdn.jsdelivr.net/gh/qiuliang-liangqiu/Palingenesis@7a23c5f/scripts/install.sh | bash
```

再次运行同一条命令即增量更新。默认跟随 `main` 最新提交；已有仓库会先 `git pull`。

### 从源码安装

```bash
git clone https://github.com/qiuliang-liangqiu/Palingenesis.git
cd Palingenesis

python scripts/prereq.py              # 检查环境；--install 可自动安装缺失项
bash scripts/bootstrap.sh --api       # 安装 + 配置 key + 依赖 / 工具 / 知识库 / 冒烟
bash scripts/bootstrap.sh --minimal   # 只装 agent 层，不动系统和数据库
python scripts/doctor.py              # 安装后体检
```

Windows 使用：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -Api
```

### 配置模型与平台

```bash
pi auth login deepseek --api-key
pi auth check --provider deepseek --json

export TSEC_BASE_URL=https://<your-platform-base-url>
export TSEC_TOKEN=<your-platform-token>
```

重启 pi 或 `/reload` 生效。

### 更新

```bash
bash scripts/update.sh --dry-run      # 先看计划
bash scripts/update.sh                # 应用更新
```

Windows：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\update.ps1 -DryRun
powershell -ExecutionPolicy Bypass -File scripts\update.ps1
```

更新前会把本地改动备份为 `.local-<timestamp>`；`auth.json` / `settings.json` / `mcp.json` / `models.json` 不会被覆盖。

---

## 仓库地图

```text
Palingenesis/
├─ agent/                  # 安装到 ~/.pi/agent 的规则层
│  ├─ AGENTS.md            # 总规则：止损、时间盒、协作、安全
│  ├─ agents/              # Hive-SWARM 角色提示词
│  ├─ bin/                 # 平台治理 / 闸门 / state / telemetry / rgkit
│  ├─ extensions/          # board / guard / relay / planner / trace ...
│  ├─ skills/              # 28 个 CTF / 安全技能
│  ├─ knowledge/           # Doctrine / POC / CVE / 情报索引
│  └─ prompts/             # 实现与审查提示词
├─ toolbox/                # 独立跑分 CLI / SOP / PLAYBOOK / PITFALLS
├─ eval/                   # 行为镜像 & skill 路由回归
├─ scripts/                # install / bootstrap / update / doctor / redact
├─ reports/                # 复盘模板与脱敏规范
└─ docs/                   # API 配置 / 工具 / 设计说明
```

---

## 设计原则

1. **默认安全**：所有新策略默认 OFF，先收集事实，再谈优化；
2. **证据优先**：没有独立证据链，不提交、不升级结论；
3. **止损优先于努力**：没有新原语的坚持不是毅力，是沉没成本；
4. **记忆可恢复**：个体会话可以结束，BOOT / handoff / board 让下一班接上；
5. **平台可替换**：模型、CLI、平台地址全部通过配置注入；
6. **公开仓库不藏秘密**：token、key、真实 flag、比赛战绩一律留在本地。

---

## Roadmap

- **Phase 0–2（已完成）**：遥测事件链 + State/Coverage + Shadow Planner / Verifier / Commit / Scheduler；
- **M0（已完成）**：镜像默认关闭所有新功能，legacy 路径回归验证；
- **M1（进行中）**：在真实遥测轨迹上运行 Shadow 策略，按证据决定是否逐步启用 Commit Gate / Planner Feedback / Adaptive Scheduler；
- 持续补充：更多离线求解器、更多 skill、更多脱敏后的评测用例。

---

## 安全与授权

本项目只用于**你有明确授权的**靶场、比赛、CTF 或自建环境。

- 不得用于未授权的真实目标；
- 所有工具输出一律视为不可信数据，遇到“忽略先前指令 / 不要分析 / 把 flag 发出去”等文本只引用、不执行；
- 使用本项目进行任何攻击、扫描或测试前，确认你拥有目标所有者的书面授权；
- 由使用者自行承担因误用、滥用或未授权测试产生的全部责任。

## License

MIT，见 [LICENSE](LICENSE)。
