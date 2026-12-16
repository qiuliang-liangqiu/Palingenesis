# trace extension

Append-only JSONL trace for one box / one Pi session.

```text
teams/<code>/trace.jsonl
```

`team_pool.py` sets `PI_TRACE_FILE` and `PI_BOX_CODE` for every worker, so each
box gets its own file. The extension is also auto-discovered by normal Pi
sessions; it stays disabled unless a trace path is configured.

## What is logged

- `session_start`: cwd, model, trace path
- `turn_start` / `turn_end`: turn index, assistant preview, tokens, cost, stop reason
- `tool_call`: tool, args hash, short redacted preview, turn
- `tool_result`: duration, result size/hash, short preview, error flag
- `flag_candidate`: deduped flag-like strings found in tool output (never submitted)
- `agent_end`: message count, stop reason
- `session_compact`: compaction reason/summary size

Full tool outputs are **not** copied into the trace. Use the preview + hash, then
re-run the tool or read the original file if needed.

## Resolution order

```text
PI_TRACE_FILE
PI_TRACE_DIR/trace.jsonl
TEAM_BOX_DIR/trace.jsonl
PI_BOX_DIR/trace.jsonl
PI_BOX_CODE -> ~/.pi/agent/teams/<code>/trace.jsonl
cwd under ~/.pi/agent/teams/<code> -> <cwd>/trace.jsonl
PI_TRACE=1 -> <cwd>/.pi-trace/trace.jsonl
otherwise disabled
```

## Inspect

```bash
python ~/.pi/agent/bin/trace.py --file teams/g-01/trace.jsonl summary
python ~/.pi/agent/bin/trace.py --file teams/g-01/trace.jsonl tail -n 20
python ~/.pi/agent/bin/trace.py --file teams/g-01/trace.jsonl check --strict
python ~/.pi/agent/bin/trace.py --file teams/g-01/trace.jsonl summary --json
```

`check` flags:

- malformed lines
- no tool calls
- tool error rate > 30%
- duplicate call rate > 30%
- max event gap > 900s
- no flag candidate

## Privacy

Traces are local and per-box. `.pi-board` / trace files may contain target
details or flags; add them to `.gitignore` and do not publish them.
