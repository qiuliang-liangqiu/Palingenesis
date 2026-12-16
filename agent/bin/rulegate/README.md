# rulegate — 通用硬门（任一有计分的跑分/靶场/攻防皆可套）

> 位置：`~/.pi/agent/bin/rulegate/`（引擎）+ `~/.pi/agent/bin/rulegate_ctl.py`（入口）
> 自测：`python bin/rulegate/selftest.py` → **38/38 gates behaving**（用 static adapter，不联网）

## 为什么通用

平台差异**只有 5 个函数**（adapter），其余全是策略：

| 层 | 内容 | 是否平台相关 |
|---|---|---|
| `adapters.py` | `list_items / start / close / submit / capacity / budget` | **是**（唯一需要写的） |
| `core.py` | 21 条硬门：收工、换箱、止损、时盒、派活、证据、措辞、洁净室、加码、预算、公平、租约 | 否 |
| `config.py` | 所有阈值（时盒/等待/探测/预算/禁词/端口/工具） | 否（可 copy 到 rulegate.json 覆盖） |
| `cli.py` | 22 个子命令，1:1 映射到门 | 否 |

换一个比赛 = 写一个 adapter（或直接用 `static`/`shell` 两种零代码 adapter）。

## 三个 adapter

```bash
# 1) 任意 CTF/靶场：一个 items.json 即可（本地演练、手工登记也用它）
python bin/rulegate_ctl.py --adapter static --items items.json \
       --state st.json --config cfg.json sync

# 2) TSecBench：复用 run 目录里的 tsec.py
python bin/rulegate_ctl.py --adapter tsecbench --rundir C:/.../run25a \
       --state C:/.../run25a/rg_state.json sync

# 3) 任意 shell 钩子（不写 python）：
export RL_LIST='python my_cli.py list'
export RL_START='python my_cli.py start {$1}'
export RL_CLOSE='python my_cli.py close {$1}'
export RL_SUBMIT='python my_cli.py submit {$1} {$2} {$3}'
export RL_CAPACITY=3
python bin/rulegate_ctl.py --adapter shell sync
```
hooks 的契约：`RL_LIST` 打印 `[{id,label,tier,got,total,done,addrs}]`；
`RL_START` 打印 `["host:port"]`；`RL_SUBMIT` 打印 `{correct,awarded,correct_count,total_count}`。

## 21 条硬门（全部 exit 1 + `[RG-REFUSE] <原因>`）

| # | 规则 | 命令 | 拒绝语（摘要） |
|---|---|---|---|
| R1 | **有 item 从未开过 → 不许收工** | `finish-check` | `round cannot end: N items were never opened (...) That is the 'stop early' violation` |
| R2 | 换箱必须在同一调用里开下一箱 | `rotate`（自动挑下一个） | `no next item available` / 自动 `opened <next>` |
| R3 | 换箱是排期，不是判定 | `rotate --why` | `rotating is a SCHEDULING action, not a verdict` / `reason must be scheduling-flavoured` |
| R4 | 15 分钟无新原语 | `work` | `N min without a new primitive (limit 15)` |
| R5 | 分层时盒硬截止（每 item 最多延长 1 次） | `work` / `extend` | `past its hard timebox (3600s, tier=hard)` |
| R6 | 开箱 3 分钟内必须派活 | `work` | `open 400s without a dispatched worker` |
| R7 | env-fail 需 ≥3 轮探测 | `env-fail` | `needs >=3 probe rounds, have 2` |
| R8 | 探测跨期 ≥180s（慢启动≠缺陷） | `env-fail` | `span only 45s (<180s): a slow boot is not a defect` |
| R9 | **有端口在听 → 不许记 env-fail** | `env-fail` | `port(s) were listening -> the target is NOT broken; this is a technique gap` |
| R10 | "不可解"需 5 问全答 | `verdict --unsolvable` | `missing evidence for 5/5 checks` |
| R11 | 报告不得孤立用"缺陷/不可解"措辞 | `report-check` | `orphan defect wording (self-beautification)` |
| R12 | 洁净室：不读历史记录（可关） | `guard` / `submit` | `command touches a prior-run artefact` |
| R13 | adapter 是唯一提交路径 | `guard` | `raw platform submit is not allowed` |
| R14 | 部分得分的 item 不许直接 close | `guard "… close X"` | `closing X (1/2 answers) without rotate/env-fail` |
| R15 | 重复 primitive 不算新事实 | `beat --new` | `this primitive was already recorded` |
| R16 | 加码必须能覆盖搜索空间 | `escalate` | `rate x budget = 72 < search space 7965: cannot finish` |
| R17 | 加码需结构性证据 | `escalate` | `heavier action without structural evidence` |
| R18 | 提交需证据 + 证据新鲜 + 错 ≤2 次 | `submit` | `requires --evidence` / `last verified fact is 50 min old` / `already 2 wrong submissions` |
| R19 | **预算未达 80% 不许收工** | `finish-check` | `cannot end at 21% of the budget (1.0h left)` |
| R20 | 广度优先：还有未开箱时不许二次开箱 | `open` | `Breadth first: open one of those, or --justify "..."` |
| R22 | **产出下限：30min 无正确提交 → 只允许换箱** | `work`/`extend` | `R22 productivity floor: N min since the last correct submission` |
| R21 | 一 item 一租约（多 agent） | `claim` / `work` | `already claimed by w1 until 12:31` |

## 典型循环

```bash
RG="python bin/rulegate_ctl.py --adapter tsecbench --rundir <run> --state <run>/rg_state.json"
$RG sync
$RG next                       # 最高分 + 最短时盒的未开箱 item
$RG open <id>
$RG dispatch <id> --worker lead
sleep 90 && $RG ready <id> && $RG probe <id>
$RG triage <id> --category B
$RG beat <id> --new "GET /x 回 500 且带 traceback"
$RG work <id>
$RG submit <id> 'flag{...}' --evidence "live /admin 页面第 3 行"
$RG rotate <id> --why "timebox 18min, starves 11 fresh items"    # 自动开下一个
$RG finish-check
```

## 三个语义约定（写死在 core 里）

1. `parked`（rotate）**只表示排期**，不表示题目坏/不可解/环境问题；仍在 backlog 可 `resume`。
2. `env-fail` 必须有**机器采集**的探测证据（轮数、跨期、无监听端口），否则拒。
3. `unsolvable` 必须有 5 问证据（constructive / oracle / algebra / sidechannel / parity），
   否则只能写 `parked`；报告里孤立出现"缺陷/不可解"字样会被 `report-check` 拦。

## 配置

`python bin/rulegate_ctl.py --config my.json …`，覆盖 `config.DEFAULTS` 的任意键：
`timebox`（分档 [soft,hard]）、`no_new_primitive_s`、`probe_rounds`/`probe_span_s`、
`min_elapsed_ratio_before_finish`、`budget_s`、`max_wrong_submits`、`evidence_fresh_s`、
`cleanroom`/`cleanroom_deny`、`banned_verdict_words`、`heavy_tools`、`probe_ports`。

`cleanroom: false` 可整块关掉洁净室（只在明确允许读历史时用）。
