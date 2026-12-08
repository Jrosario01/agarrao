"""Runs INSIDE the throwaway browser container, never on the host.

Reads one request as JSON on stdin: {"action": "visit" | "expand", "url": "..."}.
Writes one JSON answer on stdout. The container is deleted afterwards.

Safety here (the container settings and the VPN gateway add more around it):
- Chrome's own sandbox is ON: each website runs in a locked-down process with its own private
  namespaces and a syscall filter, so a bug in a page lands in an empty cell. (Playwright turns
  it off by default in Docker; our seccomp.json allows the four calls it needs.)
- a fresh browser profile each time: no saved logins, cookies, or history
- downloads refused; pop-ups closed; dialogs dismissed; background workers blocked
- requests to this machine (127.x, localhost) or to private, local-network, and other
  non-public addresses WRITTEN AS SUCH are refused before they leave, and counted. This is a
  first layer only: a public-looking name can point to a private address (or switch to one
  after the first lookup, "DNS rebinding"). The real block is the VPN gateway: its DNS
  refuses private answers and its firewall drops traffic to private ranges.
- hard time limits
Page content is untrusted: it's returned as short facts and a screenshot, never run on the host.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

NAV_TIMEOUT_MS = 20_000
SETTLE_MS = 4_000
HOP_TIMEOUT_S = 10
MAX_HOPS = 10
MAX_FRAMES = 10
TEXT_CHARS = 3_000
VIEWPORT = {"width": 1280, "height": 800}
CHROME_ARGS = [
    "--disable-dev-shm-usage",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",  # no direct WebRTC connections
    "--disable-background-networking",
    "--no-first-run",
]


def blocked_host(host: str | None) -> bool:
    """True for this machine and any non-public address (private, local network, link-local...)."""
    host = (host or "").strip("[]").lower().rstrip(".")
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:  # odd numeric forms such as 2130706433 or 0x7f.1 mean 127.0.0.1
            ip = ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
        except OSError:
            return False
    return not ip.is_global


def chrome_version() -> str:
    """The bundled Chromium's version, from Playwright's own list (no browser start needed)."""
    import pathlib

    import playwright
    listing = pathlib.Path(playwright.__file__).parent / "driver" / "package" / "browsers.json"
    return next(b["browserVersion"] for b in json.loads(listing.read_text())["browsers"] if b["name"] == "chromium")


def user_agent(version: str | None = None) -> str:
    """A normal desktop Chrome, so scam pages don't hide from an obviously automated browser."""
    major = (version or chrome_version()).split(".")[0]
    return (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/{major}.0.0.0 Safari/537.36")


PAGE_FACTS_JS = """
() => {
  const abs = (u) => { try { return new URL(u, document.baseURI).href } catch (e) { return "" } };
  const words = (e) => [e.autocomplete, e.name, e.id, e.placeholder, e.getAttribute("aria-label")].join(" ");
  const visible = (e) => e.type !== "hidden";
  const isPassword = (e) => e.type === "password";
  const isCard = (e) => /cc-|card|cvv|cvc|csc|expir|tarjeta|vencim/i.test(words(e));
  const isSignIn = (e) => e.type === "email" || /user|email|login|correo|usuario|account|cuenta/i.test(words(e));
  const fields = [...document.querySelectorAll("input, select, textarea")].filter(visible);
  const forms = [...document.forms].slice(0, 10).map((f) => {
    const own = [...f.elements].filter(visible);
    return {
      sends_to: abs(f.getAttribute("action") || document.location.href),
      method: (f.getAttribute("method") || "get").toLowerCase(),
      password_fields: own.filter(isPassword).length,
      card_fields: own.filter(isCard).length,
      sign_in_fields: own.filter(isSignIn).length,
    };
  });
  return {
    title: document.title || "",
    password_fields: fields.filter(isPassword).length,
    card_fields: fields.filter(isCard).length,
    sign_in_fields: fields.filter(isSignIn).length,
    forms: forms,
    text: document.body ? document.body.innerText.slice(0, %d) : "",
  };
}
""" % TEXT_CHARS


async def launch(p):
    """Chromium with its own sandbox on. If the sandbox can't start, Chromium refuses to run:
    it never falls back to running pages unsandboxed."""
    return await p.chromium.launch(args=CHROME_ARGS, chromium_sandbox=True)


async def sandbox_report() -> dict:
    """Proof for tests and `sandbox check`: are the page processes really locked in their own
    namespaces? (Not reachable from the host's visit/expand requests.)"""
    import os

    from playwright.async_api import async_playwright

    def namespace(pid: str, kind: str) -> str:
        try:
            return os.readlink(f"/proc/{pid}/ns/{kind}")
        except OSError:
            return "unreadable"

    def syscall_filters(pid: str) -> int | None:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("Seccomp_filters:"):
                return int(line.split()[1])
        return None  # not reported (gVisor's stand-in kernel doesn't)

    async with async_playwright() as p:
        browser = await launch(p)
        page = await browser.new_page()
        await page.goto("about:blank")
        mine = {kind: namespace("self", kind) for kind in ("pid", "user", "net")}
        renderers, unsandboxed = [], 0
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:  # Chrome rewrites its helpers' command lines into one string, so search the text
                command = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ") + b" "
            except OSError:
                continue
            if b"chrom" not in command:
                continue
            unsandboxed += b"--no-sandbox " in command
            if b"--type=renderer" in command:
                filters = syscall_filters(pid)
                renderers.append({
                    # a page process in its own process, user and network spaces
                    "own_namespaces": all(namespace(pid, kind) not in (mine[kind], "unreadable") for kind in mine),
                    # Chrome's extra syscall filter on top of Docker's (None: not reported)
                    "extra_syscall_filters": None if filters is None else filters > 1,
                })
        await browser.close()
    return {"renderers": renderers, "processes_with_no_sandbox_flag": unsandboxed}


async def visit(url: str) -> dict:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import async_playwright

    counts = {"blocked_local_requests": 0, "tried_to_download": 0, "popups_closed": 0, "dialogs_dismissed": 0}
    navigations: list[str] = []

    async def guard(route):
        if blocked_host(urlsplit(route.request.url).hostname):
            counts["blocked_local_requests"] += 1
            await route.abort("blockedbyclient")
        else:
            await route.continue_()

    async def guard_socket(ws):
        if blocked_host(urlsplit(ws.url).hostname):
            counts["blocked_local_requests"] += 1
            await ws.close()
        else:
            ws.connect_to_server()

    def on_popup(popup):
        counts["popups_closed"] += 1
        asyncio.ensure_future(popup.close())

    def on_dialog(dialog):
        counts["dialogs_dismissed"] += 1
        asyncio.ensure_future(dialog.dismiss())

    def on_download(download):
        counts["tried_to_download"] += 1
        asyncio.ensure_future(download.cancel())

    async with async_playwright() as p:
        browser = await launch(p)
        context = await browser.new_context(
            viewport=VIEWPORT, user_agent=user_agent(browser.version), locale="en-US",
            accept_downloads=False, service_workers="block", permissions=[],
        )
        await context.route("**/*", guard)
        await context.route_web_socket(re.compile(".*"), guard_socket)
        page = await context.new_page()
        context.on("page", lambda p_: on_popup(p_) if p_ != page else None)
        page.on("dialog", on_dialog)
        page.on("download", on_download)
        page.on("framenavigated", lambda f: navigations.append(f.url) if f == page.main_frame else None)

        if blocked_host(urlsplit(url).hostname):
            return {"result": "error", "error": "local_address"}
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        except PlaywrightError as error:
            return {"result": "error", "error": str(error).split("\n")[0][:200], **counts}
        try:
            await page.wait_for_load_state("networkidle", timeout=SETTLE_MS)
        except PlaywrightError:
            pass  # pages that never go quiet still get looked at

        http_redirects = []
        if response is not None:
            request = response.request
            while request.redirected_from is not None:
                request = request.redirected_from
                http_redirects.insert(0, request.url)

        facts = {"title": "", "password_fields": 0, "card_fields": 0, "sign_in_fields": 0, "forms": [], "text": ""}
        for frame in page.frames[:MAX_FRAMES]:  # login forms are often inside frames
            try:
                found = await frame.evaluate(PAGE_FACTS_JS)
            except PlaywrightError:
                continue
            if frame == page.main_frame:
                facts["title"], facts["text"] = found["title"], found["text"]
            for key in ("password_fields", "card_fields", "sign_in_fields"):
                facts[key] += found[key]
            facts["forms"] += found["forms"]

        screenshot = await page.screenshot(type="jpeg", quality=60, full_page=False, timeout=10_000)
        return {
            "result": "visited",
            "final_address": page.url,
            "status": response.status if response is not None else None,
            "http_redirects": http_redirects,
            "page_moved_to": [u for u in dict.fromkeys(navigations) if u != page.url and u not in http_redirects][-5:],
            **facts,
            "forms": facts["forms"][:10],
            **counts,
            "screenshot_jpeg_base64": base64.b64encode(screenshot).decode("ascii"),
        }


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # report each hop instead of following it


_META_REFRESH = re.compile(r"""<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']?\s*\d*\s*;?\s*url\s*=\s*['"]?([^"'>\s]+)""",
                           re.IGNORECASE)


def expand(url: str, agent: str) -> dict:
    """Follow redirects one hop at a time, without rendering anything."""
    opener = urllib.request.build_opener(_NoRedirects, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    hops, current, stopped = [], url, "reached a page that doesn't redirect"
    for _ in range(MAX_HOPS):
        parts = urlsplit(current)
        if parts.scheme not in ("http", "https"):
            stopped = "the next address isn't a web page"
            break
        if blocked_host(parts.hostname):
            hops.append({"address": current, "blocked": "points to a local or private address"})
            stopped = "blocked: points to a local or private address"
            break
        request = urllib.request.Request(current, headers={"User-Agent": agent, "Accept": "text/html,*/*"})
        try:
            response = opener.open(request, timeout=HOP_TIMEOUT_S)
        except urllib.error.HTTPError as error:
            response = error  # 3xx and 4xx/5xx answers land here
        except (urllib.error.URLError, OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            hops.append({"address": current, "error": type(reason).__name__ if not isinstance(reason, str) else reason[:80]})
            stopped = "couldn't reach the next address"
            break
        status = response.status if hasattr(response, "status") else response.code
        hop = {"address": current, "status": status}
        hops.append(hop)
        location = response.headers.get("Location")
        if 300 <= status < 400 and location:
            current = urljoin(current, location)
            continue
        if "html" in (response.headers.get("Content-Type") or ""):
            body = response.read(100_000).decode("utf-8", "replace")
            match = _META_REFRESH.search(body)
            if match:
                hop["moves_on_by"] = "an instruction in the page (meta refresh)"
                current = urljoin(current, match.group(1))
                continue
        break
    else:
        stopped = f"stopped after {MAX_HOPS} hops"
    return {"result": "expanded", "hops": hops, "final_address": current, "stopped_because": stopped}


def main() -> None:
    request = json.loads(sys.stdin.read(10_000))
    action, url = request.get("action"), str(request.get("url") or "")[:4_000]
    if action == "visit":
        answer = asyncio.run(visit(url))
    elif action == "expand":
        answer = expand(url, user_agent())
    elif action == "sandbox_report":
        answer = asyncio.run(sandbox_report())
    else:
        answer = {"result": "error", "error": "unknown action"}
    sys.stdout.write(json.dumps(answer))


if __name__ == "__main__":
    main()
