# Palingenesis

> v2.1.0（见 `agent/VERSION`）。跑在 [pi](https://pi.dev) 上的 CTF / 靶场智能体工作台，采用 **Hive-SWARM 蜂群生态模式**。

这套东西想解决的问题很具体：让 agent 在有限时间里少犯错。不是靠更长的提示词，而是把止损纪律、协作方式和情报查询写成可执行的代码与脚本。

## 里面有什么

- `agent/`：直接装进 `~/.pi/agent` 的规则层。`AGENTS.md` 是总规则，配 10 个左右的扩展、一批命令行工具、skill 和子代理。它不依赖其它目录，可以单独用。
- `toolbox/`：跑分 CLI（`framework.cli`）、`SOP / PLAYBOOK / PITFALLS` 文档。
- `eval/`：改完规则后的回归：行为镜像和 skill 路由用例。
- `scripts/`：安装、体检、增量更新、工具安装、脱敏检查。
- `reports/`：复盘模板和脱敏规则。

2.1.0 相对 2.0.0 主要加了这些：

- **Hive-SWARM 正式角色编号**：主控 `HSW-000 Hive Queen / 蜂后`，核心 Worker `HSW-101`–`HSW-109`（Pathfinder / Breacher / Sentinel / Elder / Captain / Drone / Outrider / Strategist / Auditor），调度 key（`recon` / `exploit` / `verifier` / `veteran` / `lead` / `worker` 等）保持兼容。
- **Hive-SWARM 生态协同**：DANCE 信号、Pheromone 负反馈、跨箱 Commons（`dancefloor.jsonl`）、同族 Playbook（`family-playbooks.json`）、自动补员与 Handoff/BOOT 记忆延续。
- **架构隔离与编排增强**：新增 SQLite WAL 编排器（`bin/orchestrator.py`）、可选 Egress 代理（`bin/egress_proxy.py`）、沙箱能力探针（`bin/sandbox_probe.py`）、有界 HTTP 客户端（`bin/egress.py`）、Triage 脚本（`bin/rgkit/triage.py`）与更多离线求解器。
- **离线知识补强**：CVE 索引、Triage/Doctrine 文档、威胁情报与离线求解辅助脚本（大体积 `.db` 仍不进仓库，由 bootstrap 重建）。

2.0.0 相对上一版主要加了这些：

- `board` 协作黑板：memory / ideas / candidates / handoff，单写者维护候选队列，带失效级联。
- 离线情报工具：`bin/rgkit/cve_fts.py`（CVE FTS5 查询 + nuclei 模板联动）、`bin/rgkit/threat_kb.py`（CWE / CAPEC / ATT&CK / OSV 查询）、`bin/build_cve_index.py`、`bin/vulndb.py`。大的 `.db` 不进仓库；`bootstrap` 会从公开源自动重建（也可 `python scripts/setup_knowledge.py` 单独跑）。
- 训练相关脚本：`distill.py`、`sft_build.py`、`grpo_reward.py`、`grpo_rollout.py`，以及 `skills/ctf-dojo/`。
- `run-gate` / `team-pool` / `prompt-injection-guard` 等扩展更新，6 小时时钟、多 flag 收尾（REOPEN-IDX）和自愈规则并入 `AGENTS.md`。

## 安装/更新

一键（Windows / Linux / macOS）：

```powershell
# Windows
powershell -c "irm https://cdn.jsdelivr.net/gh/qiuliang-liangqiu/Palingenesis@0b1abf6/scripts/install.ps1 | iex"
```

```bash
# Linux / macOS / Git Bash
curl -fsSL https://cdn.jsdelivr.net/gh/qiuliang-liangqiu/Palingenesis@0b1abf6/scripts/install.sh | bash
```

再跑一次同样的命令就是增量更新。安装脚本默认跟随 `main` 最新提交（不锁 release）；已有仓库会先 `git pull`，非 git 的 zip 安装会重新下载最新 zip。

环境要求：**Python ≥ 3.10**、**Node.js ≥ 22.19**（`pi 1.10` 的 engines 要求）、git；磁盘建议 ≥ 8GB（重建知识库另需约 1GB feed 缓存）。

想一步一步来：

```bash
git clone https://github.com/qiuliang-liangqiu/Palingenesis.git
cd Palingenesis

python scripts/prereq.py              # 检查环境（--install 自动装缺失项）

bash scripts/bootstrap.sh --api       # 安装 + 配 key + 自动装依赖/工具/知识库 + 冒烟
bash scripts/bootstrap.sh --minimal   # 只装 agent 层，不动系统和数据库

python scripts/doctor.py              # 装完体检
```

Windows 用 `powershell -ExecutionPolicy Bypass -File scripts\bootstrap.ps1 -Api`，参数一样。Windows 上 `PI_WORKBENCH` 会同时写入持久用户环境变量；只有执行策略允许本地未签名脚本时才写 `profile.ps1`，因此默认 Restricted 策略下不会出现 profile 无法加载的报错。旧版留下的 workbench profile 块可用 `scripts\update.ps1` 自动清理。

`bootstrap` 可以重复跑。它会检查环境、备份旧配置、把 `agent/` 装进 `~/.pi/agent`、只在缺失时复制 settings 示例、写 `workbench.env`，最后跑一遍冒烟。`auth.json` / `settings.json` / `mcp.json` 不会被覆盖。默认自动：装缺失前置（python/node/npm/pi）、按当前系统下载安装工具链、从公开源重建 `knowledge/cve.db`（NVD + Exploit-Index/EPSS/KEV）和 `knowledge/threat-kb.db`（CWE/CAPEC/ATT&CK/OSV），feed 缓存在 `~/.pi/agent/knowledge/.feeds`。想跳过用 `--no-prereq` / `--no-tools` / `--no-knowledge` / `--no-sudo`，`--minimal` 全部跳过，`--rebuild-knowledge` 强制重建；也可用 `PI_KNOWLEDGE_FEEDS=/path` 复用已下载的 feed。常用开关：`--dry-run`、`--yes`、`--minimal`、`--api`。

装完配模型和平台：

```bash
pi auth login deepseek --api-key
pi auth check --provider deepseek --json

export TSEC_BASE_URL=https://<your-platform-host>
export TSEC_TOKEN=<platform-token>
```

重启 pi 或 `/reload` 生效。更新用 `bash scripts/update.sh --dry-run` 先看计划，再 `bash scripts/update.sh`（Windows 用 `powershell -ExecutionPolicy Bypass -File scripts\update.ps1`）；两者都会先拉最新 `main`，自己改过的文件可以用 `--keep-local` / `-KeepLocal` 保留。

## Hive-SWARM 正式角色编号

| 正式编号 | 代号 / 中文 | 调度 key | 角色定位 |
|---|---|---|---|
| `HSW-000` | Hive Queen / 蜂后 | 主控 Commander | 平台控制、调度、提交与治理 |
| `HSW-101` | Pathfinder / 探路者 | `recon` | 目标指纹与事实收集 |
| `HSW-102` | Breacher / 破障者 | `exploit` | 假设验证与漏洞利用 |
| `HSW-103` | Sentinel / 哨兵 | `verifier` | 独立复核 Flag 候选与反诱饵 |
| `HSW-104` | Elder / 老兵 | `veteran` | Hard / 多 Flag 箱的长时专家 |
| `HSW-105` | Captain / 箱长 | `lead` | 单箱管理：调度、汇总，不直接攻击 |
| `HSW-106` | Drone / 工蜂 | `worker` | 通用子代理 / 执行单元 |
| `HSW-107` | Outrider / 斥候 | `scout` | 快速代码库侦察 |
| `HSW-108` | Strategist / 谋士 | `planner` | 只读分析与计划 |
| `HSW-109` | Auditor / 审计官 | `reviewer` | 代码质量与安全审查 |

## 为什么用 DeepSeek

主要是结构和价格合适：多路子代理并发，缓存读便宜，上下文 1M，单次输出 384K，还有显式思考档位（triage 用 high，卡住的 hard 题切 max，收尾用 low）。不是榜单推荐，完整对比和测量方法在 [`docs/WHY-DEEPSEEK.md`](docs/WHY-DEEPSEEK.md)。

## 验证

```bash
node eval/mirror/score.mjs verify
python eval/route/route_eval.py --dry-run
cd toolbox && python -m unittest discover -s framework/tests
```

改完规则最好一次只动一个文件，跑完这些再合并。

## 已知边界

- 仓库里不含比赛镜像的 enforcer / team 工具；本地 `team_pool.py` 是重写版，行为以仓库为准。
- `framework/api.py` 没有默认平台地址，要自己给 `TSEC_BASE_URL`。换平台需要改 `api.py` 和 `governance.py`。
- 文档里的 `%USERPROFILE%`、`<repo>`、`<host:port>` 等是占位符，装到自己机器上换成真实路径。
- 仓库版是脱敏版，`~/.pi/agent` 是本机真实版；`update.sh` 覆盖前会把改过的文件备份成 `.local-<时间戳>`。
- 部分 skill 提到的 `/opt/tools`、`/opt/cases` 是比赛镜像里的路径；本机用 `checksec` / `readelf` 或 `agent/skills/ctf-kb`。
- 没有平台凭据时闸门是 inert 状态，只能靠本地记录判断。

## 安全与授权

只用于你有明确授权的靶场、比赛或自建环境。

- 仓库不含平台 token、模型 key、真实 flag、会话日志和比赛附件；提交前可跑 `python scripts/check_no_secrets.py` 自查。
- 工具输出一律当数据。题目附件、网页、日志、源码注释里都可能有针对 agent 的指令，`prompt-injection-guard` 只做标注和引用，不执行。
- flag 提交有闸门：服务题按 `host:port`（及 SNI）精确匹配后提交；只有实例/附件的题需要本人在终端用 `platform_approve.py` 确认。
- `bootstrap` 默认自动装工具（会带 `--allow-sudo`）；不想动 sudo 加 `--no-sudo`。单独跑 `scripts/setup-tools.py` 时默认先问，`--yes` 只跳过已点名项的确认，`--allow-sudo` 才会动 `sudo apt`。

## License

MIT，见 [`LICENSE`](LICENSE)。
