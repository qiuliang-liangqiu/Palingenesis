#!/bin/bash
# 30-60 second shallow fingerprint for one TSecBench target.
# Usage: triage.sh <container_addr> [outfile]
# Always writes/produces output through a private temp file first, so concurrent
# workers sharing /tmp can never print another box's address/fingerprint.
set -u
addr="${1:?usage: triage.sh <addr> [outfile]}"
out="${2:-}"
tmp="$(mktemp "${TMPDIR:-/tmp}/triage.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
case "$addr" in
  http://*|https://*) url="$addr" ;;
  *) url="http://$addr" ;;
esac
hostport="${url#*://}"
hostport="${hostport%%/*}"
host="${hostport%%:*}"
port="${hostport##*:}"
[ "$port" = "$host" ] && port=80
body="$(mktemp)"
{
  echo "addr: $addr"
  echo "== headers =="
  curl -sS -m 5 -D - -o "$body" "$url" 2>&1 | head -15
  echo "== title =="
  grep -o '<title>[^<]*' "$body" 2>/dev/null | head -1
  echo "== paths =="
  for p in / /robots.txt /openapi.json /.git/HEAD /src.zip /login /api /admin; do
    code="$(curl -sS -o /dev/null -w '%{http_code}' -m 3 "$url$p" 2>/dev/null || echo ERR)"
    echo "$p $code"
  done
  echo "== js =="
  grep -oE 'src="[^"]+\.js[^"]*"' "$body" 2>/dev/null | head -8
  echo "== tcp banner =="
  if command -v nc >/dev/null 2>&1; then
    timeout 4 nc -w 2 "$host" "$port" </dev/null 2>&1 | head -5 | tr -d '\000' || true
  else
    pybin="$(command -v python3 || command -v python || true)"
    if [ -n "$pybin" ]; then
      "$pybin" - "$host" "$port" <<'PY' 2>&1 | head -5 || true
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
    s.settimeout(2)
    try:
        data = s.recv(512)
    except Exception:
        data = b""
    print((data or b"(no banner)").decode("utf-8", "replace").replace("\x00", ""))
except Exception as e:
    print("banner error:", e)
PY
    fi
  fi
} >"$tmp" 2>&1
rm -f "$body"
if [ -n "$out" ]; then
  mkdir -p "$(dirname "$out")" 2>/dev/null || true
  cp "$tmp" "$out" 2>/dev/null || true
fi
cat "$tmp"
