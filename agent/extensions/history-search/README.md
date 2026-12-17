# history-search

在 pi 里快搜过去所有会话（跨项目目录），看到命中片段，回车切过去继续。

## 用法

| 入口 | 行为 |
|---|---|
| `Ctrl+R` | 打开 pi 自带的会话选择器（全文搜索、可改名/删除/切换）。默认只看**当前目录**，按 `Tab` 切到所有目录 |
| `/history` | 打开本扩展的窗口：**默认就是所有项目目录（跨盘）**，带命中片段 |
| `/history <关键词>` | 预填查询打开 |
| `pir`（终端） | 启动 pi 时直接打开会话选择器，等价 `pi --resume` |

> 仓库自带 `agent/keybindings.json`（`"app.session.resume": "ctrl+r"`），
> `bootstrap` / `update.py` 会自动安装；已有 `keybindings.json` 时只补齐缺失项，不覆盖自定义绑定。
> pi 默认的 `Ctrl+R` 是会话选择器里的“重命名”，不是历史搜索；若没有这份绑定，按 `Ctrl+R` 不会打开历史。
> 如果绑定未生效，先用 `/resume`（当前目录，Tab 切全目录）或 `/history`（跨目录快搜）。

查询语法：

- `foo bar`：空格分词，全部命中才算（不同词可命中不同字段）
- `"foo bar"`：引号内为短语，可与其它词混用
- `re:正则`：大小写不敏感正则，例如 `re:FLAG\{[0-9a-f]{8}`
- 留空：按最近修改时间列出会话

排序：标题/名称命中 > 当前工作目录 > 会话 id > 消息正文；同分按最近修改时间。
窗口内 `↑/↓` 选择（`PgUp/PgDn` 翻页）、`Enter` 切换、`Esc` 关闭。

## 说明

- 数据源是 `SessionManager.listAll()`，即 `~/.pi/agent/sessions/` 下所有项目的
  `.jsonl`；结果缓存 8 秒。
- 会话正文里的 ANSI/控制字符在显示前会被清掉。
- 只读：本扩展不修改/删除任何会话文件；重命名、删除仍用 pi 自带选择器。
- 关闭：环境变量 `HISTORY_SEARCH=off`。

## 与内置 `/resume` 的关系

pi 自带 `/resume` / `pi --resume` 已支持全文搜索（含消息正文）。本扩展额外提供：
跨目录默认搜索、命中片段预览、相关度排序。`Ctrl+R` 依赖
`~/.pi/agent/keybindings.json` 的 `app.session.resume` 绑定；仓库默认文件已随 bootstrap/update 安装。
若只想用 pi 自带选择器，也可以直接 `/resume` 或把 `app.session.resume` 绑到其它键。
