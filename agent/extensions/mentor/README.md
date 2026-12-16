# mentor extension

Cross-tool loop breaker distilled from PentAGi's execution monitor.

- same tool + same args 3×: nudge to record hypothesis / change experiment
- same tool + same args 5×: stronger nudge
- 8 calls without a new result hash: "no new information" nudge

Advisory only; `loop-guard` still handles hard bash blocking.

```bash
PI_MENTOR=0
PI_MENTOR_SAME_WARN=3
PI_MENTOR_SAME_STRONG=5
PI_MENTOR_NO_NEW=8
PI_MENTOR_COOLDOWN=5
```

Events are appended to `TEAM_BOX_DIR/mentor.jsonl` when available.
