# 二进制 / VM 题与 Flask 弱密钥题：可执行工具

本目录有两个可直接跑的工具，对应两类“明明有线索却拿不到 flag”的题。

## 1. ELF validator + 自解密 VM（vm_dump.py）

### 典型题面

- 服务给一个 ELF `validator`；
- 校验函数把一个立即数与常量做 XOR/比较，得到 access code；
- 输入正确 → 进入 VM 例程：载入 blob + key，解出明文，
  **但只打印点号**，把结果丢弃；
- 明文就是 flag 串（长度与格式由题目决定）。

### 用法

```bash
python bin/mech/vm_dump.py --elf validator \
    --entry <VM_ROUTINE> \
    --argstr <ACCESS_CODE> \
    --max-insns 5000000 \
    [--until <STOP_ADDR>] [--watch <BUF_ADDR>:128]
```

- 映射 ELF 的 PT_LOAD（含 `p_memsz`，所以 `.bss` 可写）；
- 在栈上构造 `argc/argv`，`--argstr` 会写入 `argv[1]`；
- 从 `--entry` 跑到 `--until`/越界/指令上限；
- 结束后扫描所有已映射页，打印含 `flag{` 的可打印串；`--watch` 额外直接 dump 指定区间。

### 限制（重要）

它只适合**自包含**的例程：若例程调用 libc（`printf`/`strcmp`/`malloc`），
unicorn 会跳到未映射的 PLT/GOT 而停止。两种处理：

1. 从一个不走 libc 的内部函数起跑（例如解密循环本身）；
2. 先用 `objdump` 找到循环地址，把 `--entry` 设成那里，`--watch` 指向目标缓冲区。

自测记录（VM 上 gcc -O0 编译的 libc-free 样例）：
`[FLAG?] 0x4040 b'FLAG{REDACTED}'`。

## 2. Flask 弱 SECRET_KEY（flask_forge.py）

### 典型题面

- `/login` 对**所有方法/参数/头**都返回 500（handler 自己抛异常）；
- 受保护路由普遍 302 到 `/login`；
- `/logout` 返回 `Set-Cookie: session=...; HttpOnly` → Flask 签名会话。

### 用法

```bash
python bin/mech/flask_forge.py --base http://<host:port> --check /admin/flag
python bin/mech/flask_forge.py --base ... --wordlist /path/secrets.txt
```

命中会打印 `[HIT] secret=...` 与 `[FLAG] flag{...}`。

### 三个必须知道的实现细节（都踩过）

1. **key derivation 是 `hmac`**：Flask 的 `SecureCookieSessionInterface` 用
   `signer_kwargs={'key_derivation':'hmac'}`，即 `key = HMAC(secret, "cookie-session")`；
   itsdangerous 自己的默认是 `django-concat`（`sha1(salt+"signer"+secret)`），两者签名不同。
2. **时间戳是 base64**：`base64(int.to_bytes(ts,'big'))`，不是十进制字符串。
3. **payload 编码随版本变**：Flask ≥2.3 直接 base64(JSON)；旧版 zlib 压缩。工具两种都试。

自测记录：对真实 Flask 3.1.3 应用（`SECRET_KEY="secret"`，`/login` 恒 500）：
`[HIT] secret='secret' mode=False/hmac` → `[FLAG] flag{REDACTED}`。

## 3. 何时自动用这两个工具

final9 起，`tbench_tools` 在开箱时：

- facts 里出现 `ELF|validator|objdump|ghidra|VM|unicorn` → 自动把 worker timebox 提到 **900s**，
  并在 exploit 任务里点名 `vm_dump.py`；
- 所有 exploit worker 的任务都附带一句：
  「若 `/login` 500，先跑 `login_sqli_probe.py` 测 SQL/NoSQL 登录绕过；只有在输入注入失败且确认 Flask session cookie 后才跑 `flask_forge.py`」。
