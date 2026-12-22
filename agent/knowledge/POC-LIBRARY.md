# Local POC Library (integrated)

本地整合版 POC/漏洞模板库，已放到 agent 同一路径下：

**规范路径：`D:\pi\agent\poc-library`**（`~/.pi/agent` → `D:/pi/agent`）

## 当前计数（2026-12-20 官方模板增量更新后）

- `nuclei/` — **91,359** 个索引唯一 Nuclei 模板（91,359 条索引；2026-12-20 官方模板更新后）
  - `official`：14,867（根目录，2026-12-20 从 upstream main 更新；保持原相对路径以兼容 `nuclei-cve-map.json`）
  - `community/NucleiTP/`：3,068
  - `extra/hw2024/`：23
  - `extra/data_cve/`：8
  - `extra/bigyaml/`：73,393（2026-12-20 移除 2 个与官方新增模板重名的旧副本）
  - 说明：2026-12-17 的全量协议分类/全量 mock 扫描基线见下方及 `reports/`；2026-12-20 增量更新未重跑 9 万模板全量 mock（仅验证官方模板语法/工作流引用）。
- `nuclei-cve-map.json` — 统一 CVE→模板路径映射（**19,679** 个 CVE；映射路径 0 缺失）
- `NUCLEI-ALL-INDEX.csv` — 91,359 个模板总索引（字段：template_id / source / path / origin）
- `xray/` — 1,257 个 xray 风格 POC（1,257/1,257 YAML 解析且含 `rules`+`expression`；未用 xray 引擎实跑/未联网误报测试）
- `goby/` — 2,621 个 Goby 文本 POC（1,057 JSON 全部解析通过；1,564 `.go` 文件结构检查通过）及 `goby_index_all.csv`（3,042 条索引）；未用 Goby 引擎运行
- `awesome_diff/` — 64 篇 Awesome-POC 差异文档（+ `diff_index.csv`）
- `rejected/` — 隔离区：
  - `invalid_templates/`：101 个加载失败模板
  - `invalid_or_broken/`：42 个解析失败/工作流引用损坏模板（含验证后隔离的 2 个额外 workflow）
  - `fullscan_fp/`：24 个全量 mock 复扫判定为误报并隔离的模板（16 个 `extra` + 8 个 `NucleiTP`）
- `reports/` — 对比、离线验证、全量 mock 扫描报告与清单
- `MANIFEST.json` — 汇总计数

## 2026-12-20 官方模板更新

- 上游：`https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main`
- 官方模板变化：新增 **135**、更新 **4,904**、移除 **2**（`appsmith-info-disclosure`、`mikrotik-ssh-detect`）
- 官方模板总数：**14,867**；索引总数：**91,359**
- 2 个 `extra/bigyaml` 重名旧副本已隔离到 `backups/poc-library-update-20261220/duplicates_removed/`（让官方新增 CVE 模板优先）
- 新 CVE 映射：19,516 → **19,679**；`knowledge/cve.db` 带 `poc_ref` 行数：19,302 → **19,460**
- 验证：官方非 workflow 模板 `nuclei -validate -duc -silent` 全部通过（rc=0）；207 个 workflow YAML 解析通过、289 条模板引用 0 缺失
- 明细见 `poc-library/reports/UPDATE-20261220.md`；旧版全量扫描报告仍保留为 2026-12-17 基线

## 全量扫描与验证结论（2026-12-17 基线）

1. **离线验证**：91,020 个非 workflow 模板 `nuclei -validate` 全通过（invalid 0、missing refs 0、other error 0）；208 个 workflow 模板 PyYAML + 显式子模板路径存在性检查全通过（0 非法、0 缺失引用）。
2. **HTTP mock 全量扫描**（本地 Node mock，不扫外网）：
   - 404 mock：4 个 finding，4 个唯一模板，全部是缺失安全头检查
   - SPA 200 mock：46 个 finding，28 个唯一模板
   - 并集 28 个唯一模板：
     - 4 个安全头检查（`http-missing-security-headers` / `missing-csp` / `missing-hsts` / `missing-x-frame-options`）在 mock 上触发属预期，保留
     - 24 个为真实漏洞/指纹误报（16 个 `extra:bigyaml` + 8 个 `NucleiTP`），已隔离到 `rejected/fullscan_fp/` 并从索引/映射/CVE DB 引用中移除
   - 已联网完成 mock 实扫：88,395 个 HTTP 模板（88,421 − 26 个已知重型超时模板）；26 个超时模板清单见 `reports/FP-TIMEOUTS.csv`（离线验证通过，但未完成联网实测）
3. **验证后清理**：额外隔离 2 个 `extra/bigyaml` workflow（`t002680`、`t054083`，引用了不存在的旧相对路径），最终有效模板 **91,228**。
4. 明细报告：
   - `reports/FULL-SCAN-VALIDATION-REPORT.md`（总报告）
   - `reports/FULL-LIBRARY-FP-FINDINGS.csv`（28 个触发模板，action=keep_header_check/quarantine）
   - `reports/FULL-LIBRARY-QUARANTINE.csv`（24 个隔离模板）
   - `reports/FULL-NUCLEI-VALIDATION.json`、`reports/FULL-NUCLEI-INVALID.csv`
   - `reports/XRAY-GOBY-INTEGRITY.json`
   - `reports/full_http_fp/`（逐批结果、findings、issues）
   - `reports/FP-FINDINGS.csv` / `reports/FP-TIMEOUTS.csv`（早期 extra 模板清洗记录）

## 使用

Nuclei 二进制在 `~/.pi/agent/bin/nuclei.exe`（通过 `D:\pi\agent` 即 agent 目录）。

```bash
# 模板库规范路径
nuclei -t "D:/pi/agent/poc-library/nuclei" -u http://target -duc -no-interactsh
# 只扫 extra 验证模板
nuclei -t "D:/pi/agent/poc-library/nuclei/extra" -u http://target -duc -no-interactsh
# 按 CVE 查询并扫描（cve_fts.py 使用 /opt/nuclei-templates）
cd ~/.pi/agent
python bin/rgkit/cve_fts.py query --db knowledge/cve.db --q CVE-2024-29275
# 按产品/厂商/中文别名/CVE 搜索模板（镜像内路径）
python3 /opt/agent/bin/mech/tpl_search.py --q "weaver ecology"
python3 /opt/agent/bin/mech/tpl_search.py --q "泛微 OA"
```

路径兼容：

- `C:\opt\nuclei-templates` → `D:\pi\agent\poc-library\nuclei`（NTFS junction，供 `/opt/nuclei-templates/...` 单文件引用）
- `%USERPROFILE%\nuclei-templates` → `D:\pi\agent\poc-library\nuclei`（NTFS junction，兼容旧路径）
- `%USERPROFILE%\AppData\Roaming\nuclei\.templates-config.json` 的默认模板目录已指向 `D:\pi\agent\poc-library\nuclei`：Nuclei(Go) 不会把 NTFS junction 根目录当作模板目录遍历，因此默认配置必须指向真实目录。
- `workbench.env` 已设置 `PI_POC_LIBRARY=D:\pi\agent\poc-library`、`PI_NUCLEI_TEMPLATES=D:\pi\agent\poc-library\nuclei`。

## CVE / 知识库联动

- `~/.pi/agent/knowledge/nuclei-cve-map.json` 已同步为 19,679 条映射。
- `~/.pi/agent/knowledge/cve.db`（402,468 行）中 19,460 行带 `/opt/nuclei-templates/...` 的 `poc_ref`；2026-12-20 已按新映射刷新。
- 原文件备份：`~/.pi/agent/backups/poc-library-pre-fullscan-fp-20261217-171319/`。

## 安全说明

- 未在宿主机执行原始 `.exe`/`.poc` 二进制；`外网CVE漏洞POC.exe.txt` 已移入 VM 分析。
- 模板和 POC 一律按不可信数据使用，仅在授权靶场/测试环境运行。
- 误报测试是本地 404 + SPA 200 两个良性 mock 的 HTTP 实测，不代表对所有真实应用的误报率为 0。
- 26 个重型超时模板与 2,807 个非 HTTP 模板未完成 HTTP mock 实测；xray/goby 未用对应引擎实跑。
