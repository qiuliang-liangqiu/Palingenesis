# 嵌套容器 / 打包层题

覆盖：zip、tar、7z、gzip、xz、bz2、PNG/JPEG 元数据、pcap、磁盘镜像。

## 1. 第一层永远是"看类型"

```bash
python - <<'PY'
import os
for f in os.listdir("."):
    if f in ("flagCheck",): continue
    b = open(f,"rb").read(8)
    print(f, len(open(f,"rb").read()), b.hex())
PY
```

| magic | 类型 |
|---|---|
| `504b0304` | zip（也可能是 docx/apk/jar） |
| `1f8b` | gzip |
| `fd377a585a00` | xz |
| `425a68` | bz2 |
| `377abcaf271c` | 7z |
| `89504e47` | PNG |
| `ffd8ff` | JPEG |
| `d4c3b2a1` / `0a0d0d0a` | pcap / pcapng |

## 2. 递归解包（写成循环，不要手点）

```python
def unpack(path, depth=0):
    if depth > 6: return
    head = open(path,"rb").read(6)
    if head.startswith(b"PK\x03\x04"):
        import zipfile
        z = zipfile.ZipFile(path)
        for i in z.infolist():
            print("comment:", i.filename, i.comment)   # 藏字常见位置
            z.extract(i, "out")
    elif head.startswith(b"\x1f\x8b"):
        import gzip, shutil
        with gzip.open(path,"rb") as fi, open(path+".out","wb") as fo:
            shutil.copyfileobj(fi, fo)
```

**关键点：`ZipInfo.comment` 常按层藏一个字符**（实测 9 层拼出完整 flag）。

## 3. 加密 zip

- 先试 `zip2john` + `john`/`hashcat`（本地无 john 时用 `pyzipper` 爆破弱口令）；
- 题目给的 DESCRIPTION 里常有口令线索（日期、作者名、文件名）；
- **不要用 rockyou 全量跑超过 5 分钟**：先算 `速率 × 预算 ≥ 空间`，否则换思路。

## 4. 图片

| 手法 | 命令/代码 |
|---|---|
| EXIF/文本块 | `exiftool`；PNG 直接读 chunk（`tEXt`/`iTXt`/`zTXt`） |
| LSB | `pyzbar` 不行时用 PIL 逐通道取最低位，先看 alpha 通道（实测有题把数据放在 alpha=254 的像素里） |
| 尺寸异常 | 改 IHDR 宽高（`struct.pack(">I", ...)`）后重算 CRC |
| 调色板 | `image.getpalette()` 看索引是否编码数据 |
| 追加数据 | 文件尾 `binwalk`/`grep -abo "PK"` 找附加的 zip |

**alpha 通道案例**：361×361 PNG，193 个 `alpha=254` 像素聚成 19×19 图案——不是 QR，
要用像素差/行列投影分析；不要因为"cv2 解不出 QR"就判死。

## 5. pcap

- `tshark -r x.pcap -Y "frame contains \"flag\"" -T fields -e data`；
- 明文常在 HTTP 响应体或 DNS TXT；
- 先 `strings` 一遍，往往直接有。

## 6. 磁盘镜像

```bash
mmls img            # 分区表
fls -r -o <offset> img | head
icat -o <offset> img <inode> > out
```
没有 sleuthkit 时，`binwalk -e` + `grep -abo` 也能拿到大部分。

## 7. 交付

- 解出的文件先 `file` 再决定下一步，别假设它是文本；
- 每层解包都记录"层号 → magic → 大小"，出问题能回退；
- 最终 flag 一定要用题目 sha 或原始校验器确认。
