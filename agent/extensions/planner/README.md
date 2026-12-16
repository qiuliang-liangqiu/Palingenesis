# planner extension

Lightweight D-CIPHER-style planner: 3–7 steps, each with an observable
verification condition. It does not execute tools.

| Tool | Purpose |
|---|---|
| `plan_task` | generate plan from goal + context; writes `.pi-plan/current.md` |
| `plan_show` | show current plan |

```bash
PI_PLAN_DIR=...   # default <cwd>/.pi-plan
PI_PLANNER_MODEL=deepseek/deepseek-flash
```
