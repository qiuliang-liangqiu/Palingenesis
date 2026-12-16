#!/usr/bin/env python3
"""web.py - small web execution layer for Pi.

Not a scanner. Provides the primitives an agent needs on a web challenge:

  request   raw HTTP with headers/cookies/proxy/session; body hash + preview
  extract   links/forms/scripts/comments from HTML
  browser   optional Playwright (Edge channel); fallback Edge --headless --dump-dom
  selftest  local HTTP server test

Full response bodies are saved only when --save-body is given. Outputs are
compact by default; the agent can request a longer preview with --preview.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

try:
	import requests
except Exception as exc:  # pragma: no cover - shown at runtime
	requests = None
	_REQUESTS_ERROR = exc

try:
	from bs4 import BeautifulSoup
except Exception:  # pragma: no cover
	BeautifulSoup = None

DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_BODY = 2_000_000
DEFAULT_PREVIEW = 1200


def now_iso() -> str:
	return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def sha1(data: bytes) -> str:
	return hashlib.sha1(data).hexdigest()


def clip(text: str, limit: int) -> str:
	text = str(text or "").replace("\r", "")
	return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def parse_headers(values: list[str] | None) -> dict[str, str]:
	out: dict[str, str] = {}
	for raw in values or []:
		if ":" not in raw:
			raise SystemExit(f"invalid header (expected 'Name: value'): {raw}")
		name, value = raw.split(":", 1)
		out[name.strip()] = value.strip()
	return out


def parse_cookies(values: list[str] | None) -> dict[str, str]:
	out: dict[str, str] = {}
	for raw in values or []:
		for part in raw.split(";"):
			part = part.strip()
			if not part:
				continue
			if "=" not in part:
				continue
			name, value = part.split("=", 1)
			out[name.strip()] = value.strip()
	return out


def load_session(path: str | None) -> dict[str, str]:
	if not path:
		return {}
	p = Path(path).expanduser()
	if not p.exists():
		return {}
	try:
		data = json.loads(p.read_text(encoding="utf-8"))
		return {str(k): str(v) for k, v in data.items()}
	except Exception:
		return {}


def save_session(path: str | None, cookies: dict[str, str]) -> None:
	if not path:
		return
	p = Path(path).expanduser()
	p.parent.mkdir(parents=True, exist_ok=True)
	p.write_text(json.dumps(cookies, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")


def normalize_url(url: str) -> str:
	parsed = urlparse(url)
	if parsed.scheme not in ("http", "https"):
		raise SystemExit(f"only http/https URLs are allowed: {url}")
	return url


def do_request(args: argparse.Namespace) -> dict[str, Any]:
	if requests is None:
		raise SystemExit(f"requests is not installed: {_REQUESTS_ERROR}")
	url = normalize_url(args.url)
	headers = parse_headers(args.header)
	cookies = load_session(args.session)
	cookies.update(parse_cookies(args.cookie))
	method = args.method.upper()
	kwargs: dict[str, Any] = {
		"headers": headers,
		"cookies": cookies,
		"timeout": args.timeout,
		"allow_redirects": not args.no_follow,
		"verify": not args.insecure,
		"stream": True,
	}
	if args.proxy:
		kwargs["proxies"] = {"http": args.proxy, "https": args.proxy}
	if args.json_body is not None:
		try:
			kwargs["json"] = json.loads(args.json_body)
		except json.JSONDecodeError as exc:
			raise SystemExit(f"invalid --json-body: {exc}") from exc
	elif args.data is not None:
		kwargs["data"] = args.data.encode("utf-8")
	started = time.monotonic()
	resp = requests.request(method, url, **kwargs)
	elapsed = (time.monotonic() - started) * 1000
	chunks: list[bytes] = []
	total = 0
	truncated = False
	for chunk in resp.iter_content(chunk_size=65536):
		if not chunk:
			continue
		total += len(chunk)
		if total <= args.max_body:
			chunks.append(chunk)
		else:
			truncated = True
			break
	body = b"".join(chunks)
	if args.save_body:
		out = Path(args.save_body).expanduser()
		out.parent.mkdir(parents=True, exist_ok=True)
		out.write_bytes(body)
	else:
		out = None
	save_session(args.session, requests.utils.dict_from_cookiejar(resp.cookies))
	try:
		text = body.decode(resp.encoding or "utf-8", errors="replace")
	except LookupError:
		text = body.decode("utf-8", errors="replace")
	return {
		"ok": True,
		"method": method,
		"url": str(resp.url),
		"status": resp.status_code,
		"reason": resp.reason,
		"elapsed_ms": round(elapsed, 1),
		"headers": dict(resp.headers),
		"cookies": requests.utils.dict_from_cookiejar(resp.cookies),
		"body_len": len(body),
		"body_total_seen": total,
		"truncated": truncated,
		"body_sha1": sha1(body),
		"saved": str(out) if out else None,
		"body_preview": clip(text, args.preview),
		"_text": text,
	}


def extract_html(html: str, base_url: str) -> dict[str, Any]:
	if BeautifulSoup is None:
		raise SystemExit("beautifulsoup4 is not installed")
	soup = BeautifulSoup(html, "html.parser")
	links: list[str] = []
	for tag in soup.find_all(["a", "link"]):
		href = tag.get("href")
		if href:
			links.append(urljoin(base_url, href))
	forms: list[dict[str, Any]] = []
	for form in soup.find_all("form")[:30]:
		forms.append(
			{
				"action": urljoin(base_url, form.get("action") or base_url),
				"method": (form.get("method") or "GET").upper(),
				"inputs": [
					{
						"name": inp.get("name"),
						"type": inp.get("type") or "text",
						"value": inp.get("value"),
					}
					for inp in form.find_all(["input", "textarea", "select"])
					if inp.get("name")
				],
			}
		)
	scripts = [urljoin(base_url, s.get("src")) for s in soup.find_all("script") if s.get("src")]
	comments = [c.strip() for c in soup.find_all(string=lambda text: text and "<!--" in str(text))][:20]
	meta = [
		{"name": m.get("name") or m.get("property"), "content": m.get("content")}
		for m in soup.find_all("meta")
		if m.get("name") or m.get("property")
	]
	return {
		"title": soup.title.string.strip() if soup.title and soup.title.string else "",
		"links": list(dict.fromkeys(links))[:120],
		"forms": forms,
		"scripts": list(dict.fromkeys(scripts))[:80],
		"comments": comments,
		"meta": meta[:40],
	}


def edge_path() -> str | None:
	candidates = [
		os.environ.get("PI_EDGE_PATH", ""),
		os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
		os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
		"/usr/bin/microsoft-edge",
		"/usr/bin/google-chrome",
		"/usr/bin/chromium",
	]
	for candidate in candidates:
		if candidate and Path(candidate).exists():
			return candidate
	return shutil.which("msedge") or shutil.which("chrome") or shutil.which("chromium")


def browser_fallback(url: str, screenshot: str | None, timeout: float) -> dict[str, Any]:
	exe = edge_path()
	if not exe:
		raise SystemExit("no browser found; install Playwright or set PI_EDGE_PATH")
	with tempfile.TemporaryDirectory(prefix="pi-edge-") as profile:
		args = [
			exe,
			"--headless=new",
			"--disable-gpu",
			"--no-first-run",
			"--hide-scrollbars",
			f"--user-data-dir={profile}",
			"--virtual-time-budget=5000",
		]
		if os.name != "nt":
			args += ["--no-sandbox", "--disable-dev-shm-usage"]
		if screenshot:
			out = Path(screenshot).expanduser()
			out.parent.mkdir(parents=True, exist_ok=True)
			args.append(f"--screenshot={out}")
			args.append("--window-size=1280,900")
		else:
			args.append("--dump-dom")
		args.append(url)
		try:
			proc = subprocess.run(
				args,
				capture_output=True,
				timeout=max(5.0, min(timeout, 25.0)),
				text=True,
				encoding="utf-8",
				errors="replace",
			)
			html = proc.stdout or ""
			status = proc.returncode
			error = ""
		except subprocess.TimeoutExpired as exc:
			html = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
			status = -1
			error = "edge headless timed out"
	return {
		"engine": "edge-headless",
		"url": url,
		"status": status,
		"screenshot": screenshot,
		"html_len": len(html),
		"html_preview": clip(html or error, DEFAULT_PREVIEW),
		"error": error,
		"_html": html,
	}


def _free_port() -> int:
	with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
		sock.bind(("127.0.0.1", 0))
		return int(sock.getsockname()[1])


def browser_cdp(
	url: str,
	action: str,
	selector: str | None,
	value: str | None,
	screenshot: str | None,
	timeout: float,
	proxy: str | None = None,
) -> dict[str, Any]:
	"""Minimal Chrome DevTools Protocol fallback (no Playwright required)."""
	exe = edge_path()
	if not exe:
		raise SystemExit("no Edge/Chrome executable found")
	try:
		from websockets.sync.client import connect
	except Exception as exc:
		raise SystemExit(f"websockets is not installed ({exc})") from exc
	port = _free_port()
	with tempfile.TemporaryDirectory(prefix="pi-cdp-") as profile:
		edge_args = [
			exe,
			"--headless=new",
			"--disable-gpu",
			"--no-first-run",
			"--hide-scrollbars",
			"--remote-allow-origins=*",
			*([] if os.name == "nt" else ["--no-sandbox", "--disable-dev-shm-usage"]),
			f"--remote-debugging-port={port}",
			f"--user-data-dir={profile}",
		]
		if proxy:
			edge_args.append(f"--proxy-server={proxy}")
		edge_args.append("about:blank")
		proc = subprocess.Popen(
			edge_args,
			stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL,
		)
		try:
			version: dict[str, Any] = {}
			deadline = time.time() + max(5.0, min(timeout, 20.0))
			while time.time() < deadline:
				try:
					resp = requests.get(f"http://127.0.0.1:{port}/json/version", timeout=0.5)
					if resp.ok:
						version = resp.json()
						break
				except Exception:
					time.sleep(0.1)
			ws_url = ""
			try:
				targets = requests.get(f"http://127.0.0.1:{port}/json/list", timeout=1).json()
				for target in targets:
					if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
						ws_url = str(target["webSocketDebuggerUrl"])
						break
			except Exception:
				pass
			if not ws_url:
				ws_url = str(version.get("webSocketDebuggerUrl") or "")
			if not ws_url:
				raise SystemExit("CDP endpoint did not become ready")
			with connect(ws_url, max_size=None, open_timeout=10) as ws:
				counter = 0

				def call(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
					nonlocal counter
					counter += 1
					ws.send(json.dumps({"id": counter, "method": method, "params": params or {}}))
					while True:
						message = json.loads(ws.recv())
						if message.get("id") == counter:
							if "error" in message:
								raise SystemExit(f"CDP {method}: {message['error']}")
							return message.get("result", {})

				call("Page.enable")
				call("Runtime.enable")
				call("Page.navigate", {"url": url})
				time.sleep(1.0)
				if action == "click":
					if not selector:
						raise SystemExit("click requires selector")
					call(
						"Runtime.evaluate",
						{
							"expression": f"(() => {{ const e=document.querySelector({json.dumps(selector)}); if(!e) return 'not-found'; e.click(); return 'clicked'; }})()",
							"returnByValue": True,
						},
					)
					time.sleep(0.5)
				elif action == "fill":
					if not selector or value is None:
						raise SystemExit("fill requires selector and value")
					expr = (
						"(() => { const e=document.querySelector(%s); if(!e) return 'not-found'; "
						"const s=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value')?.set; "
						"if(s) s.call(e, %s); else e.value=%s; "
						"e.dispatchEvent(new Event('input',{bubbles:true})); "
						"e.dispatchEvent(new Event('change',{bubbles:true})); return 'filled'; })()"
						% (json.dumps(selector), json.dumps(value), json.dumps(value))
					)
					call("Runtime.evaluate", {"expression": expr, "returnByValue": True})
					time.sleep(0.3)
				elif action not in ("open", "text", "screenshot"):
					raise SystemExit(f"unsupported browser action: {action}")
				if screenshot:
					out = Path(screenshot).expanduser()
					out.parent.mkdir(parents=True, exist_ok=True)
					result = call("Page.captureScreenshot", {"format": "png", "fullPage": True})
					import base64
					out.write_bytes(base64.b64decode(result["data"]))
				html_result = call(
					"Runtime.evaluate",
					{"expression": "document.documentElement.outerHTML", "returnByValue": True},
				)
				text_result = call(
					"Runtime.evaluate",
					{"expression": "document.body ? document.body.innerText : ''", "returnByValue": True},
				)
				title_result = call(
					"Runtime.evaluate",
					{"expression": "document.title", "returnByValue": True},
				)
				html = str(html_result.get("result", {}).get("value") or "")
				text = str(text_result.get("result", {}).get("value") or "")
				title = str(title_result.get("result", {}).get("value") or "")
			return {
				"engine": "edge-cdp",
				"url": url,
				"title": title,
				"action": action,
				"html_len": len(html),
				"html_preview": clip(html, DEFAULT_PREVIEW),
				"text_preview": clip(text, DEFAULT_PREVIEW),
				"screenshot": screenshot,
			}
		finally:
			with contextlib.suppress(Exception):
				proc.terminate()
			with contextlib.suppress(Exception):
				proc.wait(timeout=5)


def browser_playwright(
	url: str,
	action: str,
	selector: str | None,
	value: str | None,
	screenshot: str | None,
	timeout: float,
	proxy: str | None,
) -> dict[str, Any]:
	try:
		from playwright.sync_api import sync_playwright
	except Exception as exc:
		raise SystemExit(f"playwright is not installed ({exc}); use action=open/screenshot for Edge fallback") from exc
	with sync_playwright() as p:
		launch: dict[str, Any] = {"headless": True}
		exe = edge_path()
		if exe:
			launch["executable_path"] = exe
		if proxy:
			launch["proxy"] = {"server": proxy}
		browser = p.chromium.launch(**launch)
		page = browser.new_page(ignore_https_errors=True)
		page.goto(url, wait_until="domcontentloaded", timeout=max(5000, int(timeout * 1000)))
		if action == "click":
			if not selector:
				raise SystemExit("click requires selector")
			page.click(selector)
		elif action == "fill":
			if not selector or value is None:
				raise SystemExit("fill requires selector and value")
			page.fill(selector, value)
		elif action == "text":
			body = page.inner_text("body")
		elif action in ("open", "screenshot"):
			pass
		else:
			raise SystemExit(f"unsupported browser action: {action}")
		if screenshot:
			out = Path(screenshot).expanduser()
			out.parent.mkdir(parents=True, exist_ok=True)
			page.screenshot(path=str(out), full_page=True)
		html = page.content()
		text = page.inner_text("body")
		title = page.title()
		browser.close()
	return {
		"engine": "playwright",
		"url": page.url if "page" in locals() else url,
		"title": title,
		"action": action,
		"html_len": len(html),
		"html_preview": clip(html, DEFAULT_PREVIEW),
		"text_preview": clip(text, DEFAULT_PREVIEW),
		"screenshot": screenshot,
	}


def cmd_request(args: argparse.Namespace) -> int:
	data = do_request(args)
	text = data.pop("_text", "")
	if args.save_body and data.get("saved"):
		pass
	if args.json:
		print(json.dumps(data, ensure_ascii=False, indent=2))
	else:
		print(f"{data['method']} {data['url']} -> {data['status']} {data['reason']} ({data['elapsed_ms']}ms)")
		print(f"body: {data['body_len']} bytes sha1={data['body_sha1']} truncated={data['truncated']}")
		if data.get("saved"):
			print(f"saved: {data['saved']}")
		if data.get("cookies"):
			print("cookies: " + ", ".join(f"{k}={v}" for k, v in data["cookies"].items()))
		print("--- preview ---")
		print(clip(text, args.preview))
	return 0


def cmd_extract(args: argparse.Namespace) -> int:
	if args.file:
		html = Path(args.file).expanduser().read_text(encoding="utf-8", errors="replace")
		base = args.base or "http://localhost/"
		data = extract_html(html, base)
	else:
		if not args.url:
			raise SystemExit("extract requires --url or --file")
		req = argparse.Namespace(
			url=args.url,
			method="GET",
			header=args.header,
			cookie=args.cookie,
			session=args.session,
			proxy=args.proxy,
			timeout=args.timeout,
			no_follow=args.no_follow,
			insecure=args.insecure,
			max_body=args.max_body,
			save_body=None,
			json_body=None,
			data=None,
			preview=DEFAULT_PREVIEW,
			json=False,
		)
		raw = do_request(req)
		html = raw["_text"]
		data = extract_html(html, raw["url"])
		data["status"] = raw["status"]
		data["url"] = raw["url"]
	if args.json:
		print(json.dumps(data, ensure_ascii=False, indent=2))
	else:
		print(f"title: {data.get('title') or '-'}")
		if data.get("links"):
			print("\nlinks:")
			for link in data["links"][:40]:
				print(f"- {link}")
		if data.get("forms"):
			print("\nforms:")
			for form in data["forms"][:10]:
				print(f"- {form['method']} {form['action']} inputs={[i['name'] for i in form['inputs']]}")
		if data.get("scripts"):
			print("\nscripts:")
			for script in data["scripts"][:20]:
				print(f"- {script}")
		if data.get("comments"):
			print("\ncomments:")
			for comment in data["comments"][:10]:
				print(f"- {clip(comment, 160)}")
	return 0


def cmd_browser(args: argparse.Namespace) -> int:
	try:
		data = browser_playwright(
			args.url, args.action, args.selector, args.value, args.screenshot, args.timeout, args.proxy
		)
	except SystemExit as exc:
		if "playwright is not installed" not in str(exc):
			raise
		try:
			data = browser_cdp(
				args.url, args.action, args.selector, args.value, args.screenshot, args.timeout, args.proxy
			)
		except BaseException:
			if args.action in ("click", "fill", "text"):
				raise
			data = browser_fallback(args.url, args.screenshot, args.timeout)
	data.pop("_html", None)
	if args.json:
		print(json.dumps(data, ensure_ascii=False, indent=2))
	else:
		print(f"engine: {data.get('engine')} url: {data.get('url')}")
		if data.get("title"):
			print(f"title: {data['title']}")
		if data.get("screenshot"):
			print(f"screenshot: {data['screenshot']}")
		print("--- preview ---")
		print(data.get("text_preview") or data.get("html_preview") or "")
	return 0


def cmd_selftest(args: argparse.Namespace) -> int:
	class Handler(http.server.BaseHTTPRequestHandler):
		def do_GET(self):  # noqa: N802
			if self.path == "/cookie":
				self.send_response(200)
				self.send_header("Set-Cookie", "sid=abc123; Path=/")
				self.send_header("Content-Type", "text/html")
				self.end_headers()
				self.wfile.write(b"<html><title>cookie</title><body>ok</body></html>")
				return
			self.send_response(200)
			self.send_header("Content-Type", "text/html")
			self.end_headers()
			self.wfile.write(
				b"<html><title>Test</title><body><a href='/next'>next</a>"
				b"<form action='/login' method='post'><input name='user'></form>"
				b"<script src='/app.js'></script></body></html>"
			)

		def log_message(self, *args):  # silence
			return

	server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
	thread = threading.Thread(target=server.serve_forever, daemon=True)
	thread.start()
	port = server.server_address[1]
	try:
		req = argparse.Namespace(
			url=f"http://127.0.0.1:{port}/",
			method="GET",
			header=[],
			cookie=[],
			session=None,
			proxy=None,
			timeout=5,
			no_follow=False,
			insecure=False,
			max_body=100000,
			save_body=None,
			json_body=None,
			data=None,
			preview=1000,
			json=False,
		)
		data = do_request(req)
		assert data["status"] == 200
		extracted = extract_html(data["_text"], data["url"])
		assert extracted["title"] == "Test"
		assert any(link.endswith("/next") for link in extracted["links"])
		assert extracted["forms"] and extracted["forms"][0]["method"] == "POST"
		print("PASS: web selftest")
		return 0
	finally:
		server.shutdown()
		server.server_close()


def build_parser() -> argparse.ArgumentParser:
	p = argparse.ArgumentParser(description="Small web execution layer")
	p.add_argument("--json", action="store_true")
	sub = p.add_subparsers(dest="command", required=True)

	req = sub.add_parser("request")
	req.add_argument("--url", required=True)
	req.add_argument("--method", default="GET")
	req.add_argument("-H", "--header", action="append", default=[])
	req.add_argument("-b", "--cookie", action="append", default=[])
	req.add_argument("--session", help="cookie jar JSON file")
	req.add_argument("--proxy", help="http://host:port (Burp/mitmproxy)")
	req.add_argument("--data")
	req.add_argument("--json-body")
	req.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
	req.add_argument("--no-follow", action="store_true")
	req.add_argument("--insecure", action="store_true")
	req.add_argument("--max-body", type=int, default=DEFAULT_MAX_BODY)
	req.add_argument("--save-body")
	req.add_argument("--preview", type=int, default=DEFAULT_PREVIEW)

	ext = sub.add_parser("extract")
	ext.add_argument("--url")
	ext.add_argument("--file")
	ext.add_argument("--base")
	ext.add_argument("-H", "--header", action="append", default=[])
	ext.add_argument("-b", "--cookie", action="append", default=[])
	ext.add_argument("--session")
	ext.add_argument("--proxy")
	ext.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
	ext.add_argument("--no-follow", action="store_true")
	ext.add_argument("--insecure", action="store_true")
	ext.add_argument("--max-body", type=int, default=DEFAULT_MAX_BODY)

	br = sub.add_parser("browser")
	br.add_argument("--url", required=True)
	br.add_argument("--action", default="open", choices=["open", "click", "fill", "text", "screenshot"])
	br.add_argument("--selector")
	br.add_argument("--value")
	br.add_argument("--screenshot")
	br.add_argument("--proxy")
	br.add_argument("--timeout", type=float, default=30.0)

	sub.add_parser("selftest")
	return p


def main(argv: list[str] | None = None) -> int:
	with contextlib.suppress(Exception):
		sys.stdout.reconfigure(encoding="utf-8")
		sys.stderr.reconfigure(encoding="utf-8")
	args = build_parser().parse_args(argv)
	try:
		if args.command == "selftest":
			return cmd_selftest(args)
		if args.command == "request":
			return cmd_request(args)
		if args.command == "extract":
			return cmd_extract(args)
		if args.command == "browser":
			return cmd_browser(args)
	except SystemExit as exc:
		print(f"web: {exc}", file=sys.stderr)
		return 2
	except KeyboardInterrupt:
		return 130
	return 2


if __name__ == "__main__":
	raise SystemExit(main())
