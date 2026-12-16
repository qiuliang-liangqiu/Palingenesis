# board extension

Durable **Fact / Intent** board for Pi, distilled from Cairn / nvwabase / BreachWeave.

## Layout

```text
~/.pi/agent/bin/board.py                  # zero-dependency CLI + store
~/.pi/agent/extensions/board/index.ts     # Pi tools + optional observer
~/.pi/agent/extensions/board/README.md
./.pi-board/board.json                    # per-workspace board (default)
```

## Tools

| Tool | Purpose |
|---|---|
| `board_summary` | full board |
| `memory_list` / `memory_add` / `memory_show` / `memory_update` / `memory_delete` | durable facts with **title / summary / evidence doc**, failure boundaries, hints, constraints |
| `idea_list` / `idea_search` / `idea_add` / `idea_update` / `idea_delete` | attack hypotheses with `pending/testing/verified/failed/skipped` |
| `idea_claim` / `idea_heartbeat` / `idea_release` / `idea_conclude` | lease-based work: owner + TTL + heartbeat |
| `board_complete` | mark the goal complete with `{from, description, at}` |

Rules enforced by the CLI:

- memory cap **12**, ideas cap **8** — add fails; merge/update/delete first
- exact duplicate content rejected
- `verified` / `failed` ideas require a `result` / evidence summary
- ids are `m001` / `i001`; `m1` and `i1` are accepted aliases

## Three-layer memory

```text
title     short label; shown in board snapshots
summary   durable compact statement; shown in snapshots
evidence  full evidence doc (HTTP transcript, command output, PoC notes);
          omitted from snapshots, shown only by `memory_show`
```

This keeps a bad/oversized fact from flooding the global snapshot. `content` is
kept as a v1 alias for `summary`.

## Family / playbook / fingerprint

Board-level fields for isomorphism transfer:

```bash
python ~/.pi/agent/bin/board.py family set web.ssti.flask
python ~/.pi/agent/bin/board.py playbook set "1. test {{7*7}}; 2. verify 49"
python ~/.pi/agent/bin/board.py fingerprint --rebuild
python ~/.pi/agent/bin/board.py context
```

`fingerprint` is structural: category / surface / tech / primitives / oracle /
entrypoints. `board_similar` uses it to find past boards/findings and return
their family + playbook.

## Observer

Every `PI_BOARD_OBSERVER_EVERY` turns (default 6), if there were tool calls, a separate model call reviews the board:

- default action order: `NO_CHANGE` > update existing > delete stale > add new
- caps and duplicate checks are enforced by `board.py`
- `verified`/`failed` require evidence
- returns at most 4 actions; optional short `reminder`

Environment:

```bash
PI_BOARD_DIR=...                 # board directory or board.json (default ./.pi-board)
PI_BOARD_PYTHON=python           # Python executable
PI_BOARD_SCRIPT=...              # board.py path
PI_BOARD_OBSERVER=0              # disable observer
PI_BOARD_OBSERVER_EVERY=6        # fallback review interval in turns
PI_BOARD_OBSERVER_EVENT=1        # review on board state changes
PI_BOARD_OBSERVER_EVENT_MIN=2    # debounce turns after a change
PI_BOARD_OBSERVER_MODEL=deepseek/deepseek-flash
PI_BOARD_OBSERVER_MAX_TOKENS=1200
```

## Per-box mode / lifecycle

- `box_select <code>` targets `<agent>/teams/<code>/.pi-board/board.json` (or
  `$TBENCH_WORK_DIR/teams/<code>/.pi-board/` when set), matching `team_pool.py`,
  `conclude.py`, `worker_result.py` and `findings.db` next to it.
- The framework close note-gate and `CASELIB` archive accept this JSON board via
  `toolbox/framework/board_bridge.py`; legacy `work/bb_<code>.md` keeps working.
- Observer is on by default (new behavior). Disable with `PI_BOARD_OBSERVER=0`.
  It only keeps durable facts/ideas and is instructed not to pull the solver back
  to stale goals from an old board when recent work is on a new user request.

## Commands

- `/board` — show the current board
- `/observe` — run the observer immediately

## CLI

```bash
python ~/.pi/agent/bin/board.py init --goal "solve the CTF"
python ~/.pi/agent/bin/board.py memory add --kind fact --title "nginx" --summary "port 80 is nginx" --evidence "Server: nginx/1.24" --refs http
python ~/.pi/agent/bin/board.py idea add --content "try SSTI in name" --status pending
python ~/.pi/agent/bin/board.py idea claim i1 --worker exploit-1 --ttl 900
python ~/.pi/agent/bin/board.py idea heartbeat i1 --worker exploit-1
python ~/.pi/agent/bin/board.py idea conclude i1 --worker exploit-1 --status verified --result "{{7*7}} -> 49" --to-fact f001
python ~/.pi/agent/bin/board.py complete --description "SSTI verified" --from i001
python ~/.pi/agent/bin/board.py context --max-chars 4000
python ~/.pi/agent/bin/board.py summary
python ~/.pi/agent/bin/board.py check --strict
python ~/.pi/agent/bin/board.py selftest
```

`board.py --board <dir|board.json>` overrides the location; `PI_BOARD_DIR` is the extension equivalent.
