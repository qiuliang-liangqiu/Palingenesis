# findings extension

Evidence-gated findings DB + handoff, distilled from pentest-ai-agents and
Shannon's "no exploit, no report" rule.

```text
.pi-findings/findings.db          # default
teams/<code>/findings.db          # team workers (PI_FINDINGS_DB)
```

| Tool | Purpose |
|---|---|
| `finding_init` | engagement name/scope |
| `finding_add` | add candidate with optional family/playbook (verified requires evidence) |
| `finding_update` | update title/severity/evidence/family/playbook |
| `finding_list` / `finding_show` | inspect |
| `finding_verify` | promote to verified with evidence |
| `finding_false_positive` | close with a reason |
| `finding_handoff` | write handoff.md with verified/candidates/next |

CLI:

```bash
python ~/.pi/agent/bin/findings.py init --name box1 --scope <host:port>
python ~/.pi/agent/bin/findings.py add --title "SQLi in /login" --severity high   --family web.sqli.login --playbook "boolean oracle -> dump -> admin"
python ~/.pi/agent/bin/findings.py verify F1 --evidence "curl -i -> 302 /admin"
python ~/.pi/agent/bin/findings.py handoff
python ~/.pi/agent/bin/findings.py selftest
```
