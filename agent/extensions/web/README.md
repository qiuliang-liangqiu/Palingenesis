# web extension

Small web execution layer for authorized challenges.

| Tool | Purpose |
|---|---|
| `web_request` | raw HTTP: headers, cookies, proxy, cookie-jar session, body hash/preview, optional save |
| `web_extract` | links / forms / scripts / comments / meta from HTML |
| `web_matrix` | GET/POST form/JSON/multipart matrix; find hidden auth/flag paths |
| `web_browser` | Playwright if installed; otherwise Edge CDP fallback (open/click/fill/text/screenshot) |

Backed by `~/.pi/agent/bin/web.py`.

```bash
python ~/.pi/agent/bin/web.py selftest
python ~/.pi/agent/bin/web.py request --url https://target/ -H 'X: 1' --save-body /tmp/body
python ~/.pi/agent/bin/web.py extract --url https://target/
python ~/.pi/agent/bin/web.py browser --url https://target/ --action open
```

`--proxy http://127.0.0.1:8080` routes requests through Burp/mitmproxy. Browser
click/fill/text use Playwright when available, otherwise Edge CDP; `open`/`screenshot`
fall back to one-shot Edge headless if CDP is unavailable.

This is not a scanner and never submits flags.

## Proxy (Burp / mitmproxy)

Start a local proxy, then pass `--proxy http://127.0.0.1:8080`.

```bash
# mitmproxy (loopback only)
~/.pi/agent/bin/mitmweb.cmd --listen-host 127.0.0.1 --listen-port 8080

# Burp Suite Community
~/.pi/agent/bin/burp.cmd
```

- mitmproxy CA: `~/.mitmproxy/mitmproxy-ca-cert.pem`
- Burp: Proxy > Options > Import/export CA certificate, then trust it
- For HTTPS through a self-signed proxy, `web_request --insecure` works; browsers
  need the CA trusted (Playwright sets ignore_https_errors for its page)
- Keep the proxy bound to `127.0.0.1`; it sees credentials and session cookies
