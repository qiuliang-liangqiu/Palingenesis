# Esolang / 自定义 VM 题

覆盖：Brainfuck、Ook、JSFuck、V 语言二进制、UPX 加壳、自写 VM（vmquack 类）。

## 1. 先判类型（看文件头和字符集）

| 特征 | 类型 | 处理 |
|---|---|---|
| 只有 `><+-.,[]`（还有少量注释） | Brainfuck | 内置解释器（见下） |
| `Ook. Ook?` 成对 | Ook! | 映射到 BF 后跑 |
| 只有 `[]()!+` 且巨长 | JSFuck | `node -e` 直接跑 |
| ELF 里出现 `builder.str() should be called just once` / `array.insert: index out of range` | **V 语言** | 静态分析，别当 C 逆 |
| ELF 里有 `$Info: This file is packed with the UPX` | UPX | `upx -d` 后再看 |
| 有 `.vm`/字节码数组 + 解释器循环 | 自定义 VM | 找 dispatch 表，按 opcode 还原 |

## 2. Brainfuck：先看统计再跑

```python
import collections
code = open(f).read()
print(collections.Counter(c for c in code if c in "><+-.,[]"))
```

**判据**：只有 1 个 `.` 且 0 个 `,` → 它只计算并输出**一个字符**，不要指望直接 print flag；要么逆向那段循环，要么放弃。

解释器必须带步数上限，否则死循环会挂住整个 worker：

```python
tape = collections.defaultdict(int); p = i = 0; out = []; steps = 0
while i < len(code) and steps < 5_000_000:
    ...
```

## 3. UPX 解包（VM 上）

```bash
ssh vm 'upx -d /tmp/bin -o /tmp/bin.unpacked'
```
解包后 `strings` 找提示语（如 `You don't have the first part of key yet`），
再用 `strace -f ./bin` 判断它到底读文件还是只校验 argv。

**实测案例**：`0x41414141ctf2021/rev/hash`（keyjoinfile）是 **V 语言**写的 UPX 包，
strace 显示不打开任何文件 → 校验对象是 argv 字符串；V 二进制里没有直接 `/opt` 引用，
objdump 的 xref 法是失效的，需要按 .rodata 偏移算 vaddr 再搜。

## 4. 自定义 VM（vmquack / automata 类）

1. `strings` 找 opcode 名字或错误提示；
2. 找 `switch`/跳转表（capstone 扫 `jmp [rax*8+...]`）；
3. 把每条 opcode 写成 Python 函数，用 unicorn 或纯 Python 模拟执行；
4. **先跑一遍拿输出**，再考虑逆推输入。

## 5. pyinstaller 的 `flagCheck` 不要碰

题库里每题都有一个 ~5MB 的 `flagCheck`（PyInstaller onefile，只做 sha256 比对）。
它**不含 flag**，`pyinstxtractor` 解出来也只有比较逻辑。把它排除出体积统计与扫描范围。

## 6. 交付

- 能直接跑出 flag 的：跑一次即可；
- 需要逆输入的：写出 `n*G==Q` 式的**可判定校验**再交付（例如 `scramble(cand)==expected`）；
- 短文本 esolang 结论可能多解，必须用题目的 sha256 或正向函数确认。
