# isomorphism extension

Sapper-style automatic closed loop:

1. **autosave**: on `agent_end`, if the box has evidence of a solve (verified
   idea, verified finding, or flag candidate in trace) and no playbook yet,
   ask the model to distill `{family, playbook}` and write it to the box board.
2. **prior injection**: on `before_agent_start`, if the board has no playbook,
   read triage/notes and run structural similarity over past boards/findings;
   inject the best family + playbook as a hidden custom message.

Only lead/main sessions act. Workers never write playbooks.

```bash
PI_ISOMORPHISM=0
PI_ISOMORPHISM_MODEL=deepseek/deepseek-flash
PI_ISOMORPHISM_MIN_SCORE=0.4
```

Outputs:

```text
teams/<code>/.pi-board/board.json   # family/playbook/fingerprint
teams/<code>/isomorphism.jsonl      # autosave/prior/error events
```
