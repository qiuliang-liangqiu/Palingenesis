# relay extension

Reverse relay for internal (172.x) services, b-02 pattern.

| Tool | Purpose |
|---|---|
| `relay_plan` | generate socat/ncat/fifo command + verify command |
| `relay_verify` | test `container_addr:port` from worker, read banner |

```text
relay_plan listen=2222 target=172.20.0.2:22 container=10.0.176.33
relay_verify hostport=<host:port>
```

Run the generated command inside the controlled container. Verify the banner
(e.g. `SSH-2.0`) before any brute force.

Playbook: `skills/ctf/ctf-web/relay-through-pivot.md`.
