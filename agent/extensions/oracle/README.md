# oracle extension

Black-box scoring-oracle combos (e3-04 pattern).

`oracle_combo` wraps `~/.pi/agent/bin/oracle_combo.py`:

- tests each token single;
- then pairs;
- compares `bypass_score`, `status`, `triggered_rules`;
- stops on `flag` / `bypassed`.

```text
oracle_combo url=... template="...{{EXPR}}..." tokens=["memfd_create","/proc/self/mem"]
```

Rule: do not infer pass from `triggered_rules`; trust status/flag.
