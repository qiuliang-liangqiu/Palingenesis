# rgkit — 平台无关的跑分工具包（除硬门之外的全部）

> 入口 `bin/rgkit.py`；硬门在 `bin/rulegate/`（22 条，`selftest.py` 40/40）。
> 总手册：`~/.pi/agent/PLAYBOOK.md`；迁移对照：`~/.pi/agent/MIGRATION.md`。

## 命令

```bash
python bin/rgkit.py env [--json]                    # python 库/原生工具/WSL/ssh/编码
python bin/rgkit.py triage --addr H:P [--wait N]    # 端口矩阵+HTTP+技术栈 -> A/B/C/D
python bin/rgkit.py evidence init  --items items.json
python bin/rgkit.py evidence add   --item ID --flag '…' --source '…' --evidence '…'
python bin/rgkit.py evidence log   --item ID --flag '…' --verdict correct|wrong|duplicate|state_error \
                                   --state-before available|stopped --evidence '…'
python bin/rgkit.py evidence scan  [--item ID]      # 全目录扫 flag（大小写都认）+ ledger 去重
python bin/rgkit.py evidence fresh --max-age 1800   # 凉掉的候选
python bin/rgkit.py evidence show  --item ID
python bin/rgkit.py retro  --state <run>/rg_state.json --out <run>/RETRO.md
python bin/rgkit.py doctor --state <run>/rg_state.json --items-dir <run>
```
`--workdir W` 默认取 `RGKIT_WORKDIR`，决定 `triage/` 与 `items/` 的位置。

## fgs：世界状态图（借 Cairn 的 FGS 思路）

```bash
python bin/rgkit.py --workdir W fgs fact --text "…" --evidence "…" --confidence high
python bin/rgkit.py --workdir W fgs step --intends "…" --from F1 --priority 9
python bin/rgkit.py --workdir W fgs close --id S1 --status done --new-fact F2
python bin/rgkit.py --workdir W fgs digest            # Decide 的输入（有上限）
python bin/rgkit.py --workdir W fgs stat | dot
```
- 三个不变量：Fact 必须带证据 / Step 必须来自既有 Fact / digest 有界（O(1) 上下文）
- 与硬门桥接：`rulegate --fgs <path>` 时，`beat --new` 自动落 Fact、`work --step S3` 把 Step 置 testing、
  `submit` 成功落一条 Fact。设计与被采纳/未采纳清单见 `bin/rgkit/fgs.md`。
- 自测：`python bin/rgkit/fgs_selftest.py` → 21/21

## triage 做了什么（30 分钟铺面的唯一工具）

1. 端口矩阵（`config.probe_ports`）→ 打开端口
2. 每个打开端口试 http/https → 状态/长度/Server/标题
3. 12 条固定路径（`/.git/HEAD`、`/src`、`/login`、`/admin`、`/api`、`/upload`…）
4. 技术栈字典（GeoServer/HugeGraph/ComfyUI/Langflow/Gradio/Dify/OFBiz/1Panel/Jenkins/
   Struts/Shiro/WebLogic/Spring/Flask/Sanic/Tomcat…）
5. **确定性分类**：
   - `A` 页面上就有 5 分钟入口（测试账号/API key/报错栈/unauth admin/上传/响应里已有 flag）
   - `B` 已知产品+版本
   - `C` 自研应用（需读源码/参数）
   - `D` 全灭 → 只能说"再等 90s 重探"，**不许**当缺陷（R7/R8）
6. 输出 `triage/<addr>.json|md`，追加一行 `NEXT: …`

## evidence 的四个硬约定

1. **目录即证据**：`items/<id>/notes.md`（`- HH:MM [P] 事实`）、`artifacts/`、`candidates.jsonl`、`evidence.md`。
2. **verdict 四值**：`correct / duplicate / wrong / state_error`。
   `state_before != available` 的 false **必须**记 `state_error`（工具会警告）。
3. **flag 正则大小写都认**（`flag{…}` 与 `FLAG{…}` 两族），并跨目录去重。
4. **fresh**：候选超过 `max-age` 必须回目标上复验再提交（对应 R18 的"证据新鲜"）。

## RE without Linux（本机常态）

本机没有 `objdump/gdb/r2/ghidra`，`wsl` 也不可用时，二进制题固定走四件套：

```python
from elftools.elf.elffile import ELFFile      # 取段/符号/重定位
from capstone import Cs, CS_ARCH_X86, CS_MODE_64   # 反汇编
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64    # 只跑校验函数/解密区
# keystone 用来生成 patch/构造输入
```
经验顺序（f1/f2 两族 13 题都是这么过的）：
1. `strings` 式扫描 → 找比较/解密/`Usage:`/`Invalid` 字符串
2. `capstone` 定位校验函数 → 先**让 unicorn 复现一个已知行为**（打印、返回值）
3. 只有在模拟可信之后才反推公式/做 DFS；否则会像 2026-11-25 那样在一个索引上错 25 分钟
4. 数据流固定三类：`blob ^ key` / `rot-add-xor` 逐字节可逆 / `RC4·TEA·FNV` 已知算法
5. 若二进制读文件（`/challenge/flag*`）而服务无执行面 → 必须有 `/check` 之类 oracle，否则只能静态解

## 编码与路径的坑（本机已踩过多次）

- 控制台是 GBK：**所有** python 命令前加 `PYTHONIOENCODING=utf-8`，否则中文/emoji 直接崩。
- 读文件用 `read`（带行号），`cat` 只用于管道/拼接/二进制。
- curl 的 cookie jar 不要当文件名传给 python（历史上 `FileNotFoundError` 三次）。
- Windows 上 python 不认 `/tmp`：用 `work/` 相对路径。
