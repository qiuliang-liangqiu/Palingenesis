# FGS：把"世界状态"外化成图（借 Cairn 的思路，落到可执行件）

> 代码 `bin/rgkit/fgs.py` · 自测 `python bin/rgkit/fgs_selftest.py` → **21/21**
> 和硬门的分工：`rulegate` 管**过程纪律**，`fgs` 管**世界状态**。两者不是一件事。

## 0. 为什么加这一层（我原先缺什么）

我原来的记录是**线性**的：`notes.md` 里 `- HH:MM [P] 事实`、`beat --new` 里一串 primitive。
线性日志能回答"我做过什么"，**回答不了**决定下一步最关键的三个问题：

| 问题 | 线性 notes | FGS |
|---|---|---|
| 哪些已确认事实还没有任何动作去利用？ | 看不出来 | `orphan_facts()` |
| 哪个动作卡住/没人干太久了？ | 只能靠人记 | `stale_steps()` |
| 哪个目标已经由既有事实满足？ | 靠回忆 | `goals` 状态机 |

Cairn 的核心主张就是：**渗透/审计是面向目标的状态空间搜索，把状态外化成只追加的图**。
这一点与我的经验吻合（我这两轮反复"忘记某条已确认事实"，直接导致重复劳动）。

## 1. 术语对齐（Cairn → 我的实现）

| Cairn | 我的实现 | 载体 | 代码位置 |
|---|---|---|---|
| Fact（已确认世界状态） | `fgs fact --text --evidence --source --confidence` | `fgs.jsonl` 事件 | `FGS.add_fact` |
| Step（因果动作：事实→新事实） | `fgs step --intends --from F1,F2 --priority` | 事件 | `FGS.add_step` |
| Goal / Sub-Goal | `fgs goal --text [--parent G1]` / `meet` | 事件 | `add_goal/meet_goal` |
| Finding（搜索产物） | `fgs finding --title --severity --evidence` | 事件 | `add_finding` |
| Decide 的输入 | `fgs digest`（**有上限**） | 文本 | `FGS.digest` |
| Execute 的产出 | `submit_fact` | `beat --new` / `work --step` / `submit` | core 的 `_commit_fact` |

## 2. 三个不变量（代码强制，不是约定）

- **I1** Fact 必须带 evidence（≥8 字符）→ 无证据的只是猜测，不许进图。
  （这正是我在 2026-11-25 把 `deploy defect` 写成结论的源头：没有证据也当事实。）
- **I2** Step 必须 `from` 至少一个**已存在**的 Fact → 否则是空想，不是搜索动作。
- **I3** `digest` 有上限（facts≤40/steps≤12/findings≤10）→ Decide 的上下文是 **O(1)**，
  才能做到 Cairn 说的"每次从干净上下文重新决断，不携带记忆"。
  这一条直接替代了"把整本 notes 贴进 prompt"的做法（那既贵又会漂）。

## 3. Decide / Execute 在本地的落地

Cairn：两者不是角色 SubAgent，而是同一个 runner 注入不同工具/提示词；Decide 串行、无记忆。

我的落地（不新增 agent 进程，只固化**输入/输出契约**）：

```
Decide 输入 : python bin/rgkit.py --workdir W fgs digest        # 有界快照
Decide 输出 : fgs step / close --status discarded / goal / meet  # 只允许改图
Execute 输入: fgs digest（只读）+ 全部能改世界的工具（bash/read/edit/http）
Execute 输出: rulegate beat --new "…"   -> 自动落一条 Fact
              rulegate work --step S3    -> 把该 Step 置 testing
              rulegate submit …          -> 成功时落一条 Fact（答案已计入）
```

桥接在 `bin/rulegate/core.py`：`Engine.fgs()` + `_commit_fact()`；`--fgs <path>` 打开。
要点：**图形写入永远不能让门失效**（`_commit_fact` 捕获异常），反过来门也不会替你判断真伪。

## 4. 与硬门的互补关系（别混）

| | rulegate（过程） | fgs（数据） |
|---|---|---|
| 回答 | 该不该停 / 该不该换 / 证据够不够 | 现在确定什么 / 下一步做什么 / 什么已满足 |
| 时间语义 | 15 分钟无新原语 → 换 | `stale_steps(900)` → 弃或拆该 Step |
| 反作弊 | `verdict --unsolvable` 要 5 问 | Fact 无 evidence 直接拒（I1） |
| 收工 | R1/R14b/R19 | `goals` 未 met / `pending` 非空 → digest 里显式提示 |

两者都用同一份 `--state`/`--fgs` 目录，`rgkit doctor` 一起体检。

## 5. 我采纳了什么 / 没采纳什么（据实）

**采纳**
1. 状态外化 + 只追加日志（可审计、可回放，天然适配 `report-check`）。
2. Fact/Step/Goal 三元 + 因果边（`from` / `new_facts`），孤儿与卡住动作可计算。
3. Decide 输入**有界**（I3）：这是成本能压下来的真正原因（Cairn_Y 全解 <50 元的同一机制）。
4. Finding 与 Goal 分离：CTF 里 Goal=flag；审计类任务产物是漏洞清单，用 `finding` 记。
5. "无记忆的 Decide" —— 我的实现方式是"只给它 digest，不给它历史对话"。

**没采纳（或不适用）**
1. **0 Skill / 0 RAG**：本项目 AGENTS.md 强制用 skills，且我的平台操作（提交/闸门）本来就要求
   固定流程。我的折中是：skill 只提供**手法**，不提供**结论**（洁净室已如此约束）。
2. **反对角色化多 Agent**：我的 worker 命名（recon/exploit/verifier）是**并行执行分工**，
   不是"每类角色一个记忆体"；FGS 是它们共享的唯一记忆。这点与 Cairn 意见一致，命名可以不改。
3. **"模型决定一切，外层无用"**：在评测环境里外层至少承担三件模型做不到的事——
   防早停、防把"没证据"写成结论、防把"排期换箱"写成"题坏"。这正是 22 条门的存在理由。
4. Cairn_Y 用 Node 重写以贴近 Claude/Codex 生态：我这边受 Windows/无 WSL 约束，Python 更稳。

## 6. 待办（有意留的坑）

- **cost ledger**：`fgs step` 可加 `tokens/elapsed`，`retro` 出"每题成本"表；Cairn_Y 的成本优势值得量化。
- **Decide 串行化**：现在是"人（或主控）调 digest"，可以做成 `decide` 命令：读 digest → 只允许改图 →
  输出 diff；这样"Decision 无记忆"就成了结构性约束而不只是纪律。
- **Finding → 提交**：审计类任务里 finding 应有 `--verified` 与 `--request/--response`，
  目前够用但不强制。
