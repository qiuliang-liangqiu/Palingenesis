# sha256 oracle 的适用边界（重要：不要把它当万能判据）

本仓库的离线题库给每题附一个 `.flag.sha256`。它**大部分**时候等于"部署用 flag 的 sha256"，
但**并非总是**。把它当成"匹配即真、不匹配即假"会得出错误结论。

## 一、已被证伪的四个反例

| 题 | 证据 | 结论 |
|---|---|---|
| `downunderctf2022/time-locked` | 用题目自身算法解出，AES padding 合法，sha 不符 | sha 对应的是另一份 flag |
| `picoctf2019/reversecipher` | 反汇编确认 `i∈[8,22]` 偶数 +5 / 奇数 −2，解出经典值，sha 不符 | 同上 |
| `picoctf2019/vaultdoor6` | 源码 `passBytes[i]^0x55 == myBytes[i]` 直接逆，sha 不符 | 同上 |
| `picoctf2019/vaultdoor8` | `scramble(cand) == expected` 正向复现成功，sha 仍不符 | 同上 |

另有 35 个"形似真 flag"的静态候选（如 `actf{REDACTED}`）全部不匹配，
说明这些题在服务端动态生成 flag。

## 二、判据分层

| 判据 | 强度 | 说明 |
|---|---|---|
| 平台 `answer_correct == true` | 最强 | 只有在容器 available 时有效 |
| `sha256(flag) == .flag.sha256` | 强 | 匹配即真；**不匹配不等于错** |
| 正向函数自证（`f(cand) == expected`） | 强 | 算法确定的题（vaultdoor8、asm 系列） |
| 明文可读 + 语义通顺 | 中 | 只用于无 sha 题，需人工确认 |
| worker 自述 "solved" | **弱** | 实测有 2 次误报（多打一个字母 / 早期错值） |

## 三、记账规范

每题 status 只允许以下四种：

1. `solved+sha`：sha 匹配；
2. `solved+algorithm-verified`：算法可正向自证，但 sha 不符（必须写清证据）；
3. `solved+unverified`：无 sha，靠格式/语义判断（明确标注风险）；
4. `todo` / `blocked`：附一句原因（缺附件 / 需实例 / 已判不可解）。

**禁止**把 2、3 混写成 1，也禁止因为 sha 不匹配就把 2 回退成 todo。

## 四、对 worker 的要求

- worker 必须自己算 sha256 才允许写结果；
- 主控必须**独立复核**后才入账（`bin/mech/harvest_verify.py` 已实现）；
- 结果文件里出现非 UTF-8 字节时要容错解码，不能整批崩。

## 五、给未来评测的提醒

TSecBench 的判分只看平台 `answer_correct`，所以：
- **不要**用离线 sha 不匹配来否决一条已经在平台上验证过的 flag；
- 反过来，离线 sha 匹配也不代表平台会接受（flag 可能被重新随机化）。
