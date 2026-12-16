---
name: ctf-dojo
description: 离线 CTF 题库（658 题 / 带 .flag.sha256）的规模化打法：以 sha256 作客观 oracle、用 detached worker 并行解题、用变换网与专用 solver 批量吃简单题，并把 worker 自述一律复核后才入账。当你有本地题库目录（每题有 DESCRIPTION.md + 附件 + 可选 .flag.sha256）、要批量推进而不是逐题空想时使用。也负责判断“这题离线到底可不可解”。【中文触发】离线题库/批量刷题/sha 校验/很多题一起做。
license: MIT
compatibility: Pi with bash + python3; 可选 ssh 到 Linux VM 跑 objdump/gdb/upx。
metadata:
  user-invocable: "true"
  argument-hint: "status | triage <dir> | dispatch <batch> | harvest"
---

# 离线题库规模化打法（ctf-dojo）

适用前提：题目已落盘（每题一个目录，含 `DESCRIPTION.md`、附件、可能有 `.flag.sha256`）。
**没有 sha 的题只能人工判断，不要假装自动验证。**

## 0. 先判“可不可解”（比解题更重要）

| 现象 | 判定 | 依据 |
|---|---|---|
| 只有 `DESCRIPTION.md` + 通用 `flagCheck`，无附件 | 不可离线解 | 需要原始服务/实例 |
| 附件只有生成脚本、没有产物（如 `create.py` 无 `blue.png`） | 不可离线解 | `random` 未定种子，信息不存在 |
| pwn 题：二进制 + 源码，但 flag 由部署侧 `/flag` 生成 | 不可验证 | 全库 377 文件 / 228 ELF 静态扫描 0 命中 |
| 有附件且逻辑自洽 | 可解 | 走下面流程 |

**一次判死的成本 < 反复试探的成本。** 但要先过“构造性攻击是否已验”这一关（曾因过早判死 `blocks` 漏掉一题）。

## 1. status：先看台账

```bash
python bin/mech/harvest_verify.py          # 复核 + 入账（唯一可信入口）
```

台账字段：`id / cat / sha(bool) / rel / status / flag / note`。排序原则：
**有 sha → 附件体积小 → crypto/misc/forensics 优先（模板化高）→ rev → pwn**。

## 2. triage：一批题先看 30 秒

对每题打印：DESCRIPTION 前 300 字 + 附件清单（排除 `flagCheck`）+ 最大文件类型。
**不要读 `flagCheck`（每题 ~5MB 的公共校验器），它会把体积统计带偏。**

## 3. 自动层（先跑，零成本）

```bash
python bin/mech/transform_net.py forensics,misc,web,crypto,rev,pwn
```
对每个文件做：`gzip/bz2/xz/zip(递归解包) → base64/base32/base64url/hex → 递归 3 层 → 单字节 XOR(256) → 反转`，
再用 flag 正则 + sha 判定。题库里“文件里就埋着 flag”的题全在这一层。

古典密码批量：

```bash
python bin/mech/subst_solve.py <ciphertext.txt>     # 四元组退火，解单表替换
```

## 4. 专用 solver（按家族）

本 skill 目录下有 5 篇专题（出现对应题型时先读它，别现场发明）：

| 文档 | 覆盖 |
|---|---|
| `ec-dlp.md` | 椭圆曲线 DLP：参数抽取、BSGS(C)、Pohlig-Hellman 判据、坑位 |
| `rsa-battery.md` | RSA：按 n 位数选攻击、7 种结构利用、何时撤 |
| `esolang.md` | BF/Ook/JSFuck/V 语言/UPX/自定义 VM/汇编 |
| `nested-container.md` | zip/tar/7z/gz/xz/图片/pcap/磁盘镜像的递归解包 |
| `rev-jvm.md` | JVM 字节变换（vaultdoor 家族）与汇编模拟 |

数据质量必读：`knowledge/SHA-ORACLE-CAVEAT.md`（sha 不匹配 ≠ 做错）。

| 家族 | 工具 | 说明 |
|---|---|---|
| EC-DLP（p ≤ 64bit） | `bin/mech/bsgs.c` | `gcc -O2` 后 `./bsgs p a b Gx Gy Qx Qy [m_bits]`；48-bit 曲线 48 秒；**出解后必须验 `n*G == Q`** |
| 单表替换 | `bin/mech/subst_solve.py` | 本地语料四元组 + 模拟退火；短文本（<80 字）不可靠 |
| RSA 小因子/Fermat/Wiener/共模 | 写一次性脚本 | 先看 `n` 位数：≤128bit 直接 sympy factorint；否则先试 Wiener/Fermat |
| 汇编语义 | 逐条模拟 | 注意 16 位寄存器移位（`shl ax,16` 直接清零） |
| 嵌套 zip | `zipfile.ZipInfo.comment` | 每层 comment 常藏一个字符 |
| Brainfuck | 自写解释器 + 步数上限 | 只有 1 个 `.` 且无 `,` 的通常是“算一个字符”，别指望直接 print flag |

## 5. 并行层（产出主力）

- 每批 7–9 题，单题 8 分钟上限，超时跳过并写原因；
- worker **必须自己算 sha256** 才能写 `*_results.jsonl`；
- 主控用 `harvest_verify.py` **独立复核**再入账（实测拦下 2 次 worker 误报：`alphabet` 多打一个 O、`misc006-2` 早期错值）。

## 6. 陷阱清单（都真实发生过）

1. **sha 不匹配 ≠ 做错**：题库里至少 4 例 sha 对应的是另一份（部署侧随机化）flag；`vaultdoor8` 可用 `scramble(cand)==expected` 反证算法正确但 sha 仍不符。**记账时标注“算法已验证/sha 不符”**。
2. **Windows GBK 控制台**会打断脚本：`PYTHONIOENCODING=utf-8`；读结果文件 `errors="replace"`。
3. **base-N 猜测**：十六进制文本要先 `bytes.fromhex()` 再 XOR，不是对文本 XOR。
4. **凯撒不要只按 flag 前缀爆破**：没有前缀的密文要打印全部 26 组肉眼选。
5. **过早判死**：`blocks`（19×19 alpha 像素）我判“不是 QR”，后来像素差分解出。

## 7. 交付物

- 台账 JSON（唯一事实源）
- 每题一句 `note`（手法 + 验证强度）
- 无法验证的题单独标注，不要混入“已解”
