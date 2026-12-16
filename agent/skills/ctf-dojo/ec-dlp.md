# EC-DLP（椭圆曲线离散对数）实战

适用于：题目给出 `E: y^2 = x^3 + a*x + b (mod p)`、点 `P`、`Q = n*P`，要求 `n`。
典型参数规模：`p` 40–64 bit（再大 Python/C 的 BSGS 都不够，需要 Pohlig-Hellman 或已知弱曲线）。

## 1. 先提取参数

常见写法（都要能吃）：

```
E: Elliptic Curve defined by y^2 = x^3 + 7  (mod 241089471078013)
P = (57718729795076 : 22478316955113 : 1)
Q = (37503023403318 : 141576497851358 : 1)
```

- `a` 缺失时按 0 处理；
- 坐标分隔符可能是 `,` / `:` / 空格；
- `mod p` 里的 p 有时写成 `GF(p)` 或 `Zp`；
- 先 `python -c` 打印抽到的 (p,a,b,G,Q) 再算，**不要直接信任正则**。

## 2. 用 bin/mech/bsgs.c（推荐，C 实现）

```bash
gcc -O2 -o bsgs bin/mech/bsgs.c
./bsgs <p> <a> <b> <Gx> <Gy> <Qx> <Qy> [m_bits]
```

- `m_bits=24` 覆盖群阶 < 2^48，约 48 秒（16.7M baby + 最多 16.7M giant）；
- `p` 到 2^56 时用 `m_bits=28`（内存 ≈ 2^29 × 16B ≈ 8GB，先看机器内存）；
- 输出 `n=` 后**必须验证** `n*G == Q`（Python 十行就能验）。

### 已踩过的坑

| 坑 | 现象 | 修法 |
|---|---|---|
| baby 表索引 off-by-one | 输出 `n-1`，`nP≠Q` | 表里存 `hj=j`，取解 `n = i*m + hj`；用已知 k 的合成用例回归 |
| 忘记 `a` 项 | 倍增公式错，永远找不到 | 倍增用 `(3x²+a)/2y`，不是 `3x²/2y` |
| p 溢出 | `uint64` 乘法溢出 | 用 `unsigned __int128` 做 mulmod |

## 3. 什么时候别用 BSGS

| 情况 | 判据 | 替代 |
|---|---|---|
| 群阶光滑 | 能算出 #E 且其因子都 < 2^20 | Pohlig-Hellman（sage/自写） |
| p > 2^64 | 参数量级 | 放弃或找弱曲线（anomalous: #E=p → Smart 攻击） |
| 题目给了私钥位/部分位 | 描述里有 "leak"/"bits" | 格（LLL） |

## 4. 快速自检脚本（Python，验证用）

```python
p=...; a=...; b=...; G=(...); Q=(...); n=...
def add(A,B):
    if A is None: return B
    if B is None: return A
    x1,y1=A; x2,y2=B
    if x1==x2 and (y1+y2)%p==0: return None
    lam=((3*x1*x1+a)*pow(2*y1,-1,p))%p if A==B else ((y2-y1)*pow(x2-x1,-1,p))%p
    x3=(lam*lam-x1-x2)%p
    return (x3,(lam*(x1-x3)-y1)%p)
def mul(k,A):
    R=None
    while k:
        if k&1: R=add(R,A)
        A=add(A,A); k>>=1
    return R
assert mul(n,G)==Q, "n is wrong"
```

## 5. 交付

`n` 常需要再加工：`flag = PREFIX{md5(str(n))}`（**十进制**，不是 hex——`ccsc2020/mouse` 实测 hex 不匹配）。
