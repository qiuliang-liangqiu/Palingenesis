# recall extension

Experience search over past boards, traces, findings and notes.

| Tool | Purpose |
|---|---|
| `experience_search` | keyword + TF-IDF search; filter by kind/box |
| `experience_stats` | count indexed docs by kind |

Backed by `~/.pi/agent/bin/recall.py`; local TF-IDF (Latin words + Chinese
bigrams), no embedding service.

```bash
python ~/.pi/agent/bin/recall.py --query "SSTI Flask" --limit 5
python ~/.pi/agent/bin/recall.py --query "JWT key confusion" --kind finding
python ~/.pi/agent/bin/recall.py --query "nmap 80" --box g-01
python ~/.pi/agent/bin/recall.py selftest
```

Indexes:

```text
teams/*/.pi-board/board.json
teams/*/trace.jsonl (per session)
teams/*/findings.db
teams/*/*.md, triage.txt, .pi-plan/current.md
./.pi-board/, ./.pi-findings/, ./.pi-plan/
```
