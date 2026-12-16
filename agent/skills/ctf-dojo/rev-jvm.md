# JVM / 字节变换类逆向（vaultdoor 家族）

适用：给出 `.java` 源码或 `.class`，`checkPassword` 对输入做一系列字节操作再与常量数组比较。
picoCTF 的 vaultdoor 系列是模板：**每题的解法都是"把比较反过来"**，且都可用正向函数自证。

## 1. 通用流程

1. 读 `checkPassword`，抄下常量数组与操作顺序；
2. 写 Python 复现正向函数 `f(candidate) -> bytes`；
3. 逆推出候选；
4. **用 `f(candidate) == expected` 自证**（比 sha 更权威，尤其 sha 可能是部署侧另一份 flag）。

## 2. 已见过的五种变换

### 2.1 单字节 XOR（vaultdoor6）

```java
if (((passBytes[i] ^ 0x55) - myBytes[i]) != 0) return false;
```
逆：`chr(myBytes[i] ^ 0x55)`。

### 2.2 位交换序列（vaultdoor8）

```java
c = switchBits(c,1,2); c = switchBits(c,0,3); ... c = switchBits(c,6,7);
```
每个 `switchBits` 是自逆的置换 → **逆序**应用同一序列即可还原：

```python
seq=[(1,2),(0,3),(5,6),(4,7),(0,1),(3,4),(2,5),(6,7)]
def switch(c,p1,p2):
    m1,m2=1<<p1,1<<p2
    b1,b2=c&m1,c&m2; rest=c&~(m1|m2); sh=p2-p1
    return (b1<<sh)|(b2>>sh)|rest
out=[switch(e,p1,p2) for e in expected for p1,p2 in reversed(seq)]  # 注意逐字符处理
```

### 2.3 base64 + URL 解码（vaultdoor5）

先 `base64.b64decode`，再 `urllib.parse.unquote`。

### 2.4 字节数组直接拼（vaultdoor4）

`myBytes` 里混着十进制/十六进制/字符字面量（`'a'`），按顺序拼即可。

### 2.5 小端 int 打包（vaultdoor7）

`int[]` 每个元素是一个 4 字节小端块：`b"".join(x.to_bytes(4,"little") for x in arr)`。

## 3. 汇编题（asm1–asm4）同族

模板：给一段 `test.S` 与调用参数，求返回值（十六进制）。

- 逐条模拟寄存器（`eax/ax/ah/al` 要分清位宽）；
- **16 位寄存器移位 ≥16 位会清零**：`shl ax,16` → `ax=0`（我第一版心算漏了这个，答案错了）；
- 循环题先算迭代次数（`(limit - start) // step + 1`），再代入；
- 望远镜求和：`Σ(s[i+1]-s[i-1]) = s[n-1]+s[n-2]-s[0]-s[1]`。

## 4. 交付

- 这类题的 flag 常是 `picoCTF{...}` 或纯十六进制 `0x...`；
- **必须自证**：能正向复现常量数组的答案才算对；
- sha 不符时在 note 里写 `algorithm-verified, sha mismatch`（本仓库已有多例）。
