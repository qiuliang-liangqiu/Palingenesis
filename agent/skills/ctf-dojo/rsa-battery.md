# RSA 攻击电池（按顺序打，打不动就撤）

目标：给定 `(n,e,c)` 或 `(p,q,c)`，恢复明文。**先量 n 的位数，再选招**——这是唯一能省时间的纪律。

## 0. 参数抽取

```python
import re
t = open(f).read()
vals = {k.lower(): int(v) for k, v in re.findall(r"([A-Za-z_]\w*)\s*[=:]\s*(\d+)", t)}
n, e, c = vals.get("n"), vals.get("e", 65537), vals.get("c")
```
也支持 `n=` 带换行、`.pem`（用 pycryptodome 读 `RSA.import_key(...).n`）。
**抽不到就先打印全部键值**，别硬跑。

## 1. 判规模（决定是否值得打）

| n 位数 | 应有攻击 | 说明 |
|---|---|---|
| ≤ 128 bit | `sympy.factorint` 直接分解 | 毫秒级 |
| ≤ 256 bit | 小因子试除 → ECM(B1=11k) | 有 ≤35 位因子才出 |
| 512–1024 bit | 只能靠结构：共模 / 小 e / Wiener / Fermat / 已知 p 高位 | 无结构=放弃 |
| > 1024 bit | 同上，且基本只可能是"给了 p/q 或给了关系" | 别试分解 |

## 2. 攻击顺序（每步都能独立判定成功）

1. **p,q 直接给了** → `d = e^-1 mod (p-1)(q-1)`；
2. **小因子**：试除 ≤1e6，再上 ECM（VM 有 sympy：`ecm(n, B1=11000, B2=1100000)`）；
3. **共模**：同一 n 两个不同 e（e1,e2），Bezout 组合 `c1^a * c2^b`；
4. **低指数无填充**：e=3/5/7 且 `m^e < n` → 整数开方（`iroot`，不是浮点）；
5. **Fermat**：p,q 接近（|p-q| 小），迭代 `a=isqrt(n)+1...`；
6. **Wiener**：d 很小，连分数展开 e/n；
7. **已知高位**（p 的高 1/4 位）：Coppersmith（需要 sage，VM 上 sage 是 docker 包装，通常不可用→换思路）。

## 3. 代码骨架（无第三方依赖）

```python
from math import gcd, isqrt
def iroot(x, k):
    lo, hi = 0, 1 << ((x.bit_length()+k-1)//k + 2)
    while lo < hi:
        mid = (lo+hi+1)//2
        if mid**k <= x: lo = mid
        else: hi = mid-1
    return lo

def fermat(n, iters=2_000_000):
    a = isqrt(n) + (0 if isqrt(n)**2 == n else 1)
    for _ in range(iters):
        b2 = a*a - n
        b = isqrt(b2)
        if b*b == b2: return a-b, a+b
        a += 1

def wiener(n, e):
    a, b = e, n; cf = []
    while b: cf.append(a//b); a, b = b, a % b
    p0, p1, q0, q1 = 0, 1, 1, 0
    for x in cf:
        p0, p1 = p1, x*p1+p0
        q0, q1 = q1, x*q1+q0
        k, d = p1, q1
        if k == 0 or (e*d-1) % k: continue
        phi = (e*d-1)//k; s = n-phi+1; disc = s*s-4*n
        if disc < 0: continue
        r = isqrt(disc)
        if r*r == disc and (s+r) % 2 == 0: return d
```

## 4. 决策表（什么时候撤）

| 现象 | 结论 |
|---|---|
| n ≥ 512 bit 且无 p/q、无共模、无小 e、Fermat 20 万步失败 | **撤**，去读源码找隐藏关系（很多题在生成脚本里泄露 p 的高位） |
| 有 `p = getPrime(512); q = next_prime(p)` 之类 | 用源码里的结构（next_prime → Fermat 秒解） |
| 题目给的是 `.sage` 或 `output.txt` 带多组 (n,e,c) | 先做共模/gcd 扫描 |
| 解密出的 m 不是可打印 | 可能缺 padding 处理或 c 被分块，逐块解 |

## 5. 实测记录（用于校准预期）

| 题 | 规模 | 手段 | 结果 |
|---|---|---|---|
| byuctf2023/rsa1 | 128 bit | sympy factorint | 秒解 |
| byuctf2023/rsa5 | 1024 bit | 共模（同一 n 两个 e） | 秒解 |
| accessdenied2022/rsa2 | 1024 bit | 小因子/特殊结构 | 秒解 |
| ectf2014/lowkey | n=2449 | 手工分解 31×79 | 秒解 |
| patriot2022/twofifty | 829 bit | 需要 2700 CPU 年 | **只能查公开资料，别自己打** |
| angstrom2019/runes | 256 bit（ECM 失败） | 因子 ≥35 位 | 撤 |

## 6. 交付

解密后的字节 → 试 `utf-8`；不通就试 `latin1` 打印；很多题是 `flag{...}` 明文，少部分是 `int` 转 `bytes` 后再 base64。
