"""visit_page and expand_link run here: in a throwaway browser container (rule 3).

This computer never contacts a link from a message. Each job gets its own private room:
a placeholder container on the browser network (no address on this computer, no way out),
whose only route is wired to the VPN gateway. The gateway's firewall lets the room reach
only the internet through the tunnel and the gateway's own DNS (which refuses names that
point to private addresses); with the tunnel down there's no way out at all. The browser
runs in that room on gVisor's stand-in kernel (which also handles its networking), reads back short facts and a screenshot,
and the room and browser are deleted after every job.

Container restrictions: no extra privileges, read-only files except two small scratch
areas wiped with the container, memory/process/CPU limits, a non-admin user, a hard
time limit, gVisor. The browser inside refuses local and private addresses written as such
(sandbox/browser/visit.py); names that point to them are stopped by the VPN gateway (its DNS
refuses private answers; its firewall drops private ranges, sandbox/vpn/post-rules.txt).
Page content is untrusted. Only short, cleaned facts come back; the screenshot is
confirmed to be a real picture and redrawn in the sealed picture box, like family pictures (rule 4).
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import base64
import json
import re
import secrets
import subprocess
from pathlib import Path
from typing import Any

from .images import GVISOR_RUNTIME, NotAPicture, PictureBoxUnavailable, clean_copy
from .links import host_of, shorten

BROWSER_IMAGE = "scamcheck-browser:1"
# Docker's default syscall filter plus the four calls Chrome's own sandbox needs (see the file).
# (Applies when the browser runs on Docker's normal runtime; gVisor filters calls itself.)
SECCOMP_PROFILE = Path(__file__).resolve().parents[2] / "sandbox" / "browser" / "seccomp.json"
# In the private room, names are looked up only at the VPN gateway's DNS.
RESOLV_CONF = Path(__file__).resolve().parents[2] / "sandbox" / "browser" / "resolv.conf"
BROWSER_RUNTIME = GVISOR_RUNTIME
VPN_CONTAINER = "scamcheck-vpn"
# Pinned to an exact fingerprint, like the browser's base image.
GLUETUN_IMAGE = "qmcgaw/gluetun:v3.41.3@sha256:fa19cc76b2af13d57a8d3dc3066f2ada061b1c761b8aecf989b3877c0486e027"
# The browser's private room: a Docker network with no address on this computer and no way
# out except through the VPN gateway, which sits on it at GATEWAY_IP. Browsers get addresses
# from BROWSER_RANGE only, so they can never take the gateway's.
BROWSER_NET = "scamcheck-browsernet"
BROWSER_SUBNET = "10.250.77.0/24"
BROWSER_RANGE = "10.250.77.128/25"
GATEWAY_IP = "10.250.77.2"
VISIT_TIMEOUT_S = 60
EXPAND_TIMEOUT_S = 45
MAX_ANSWER_BYTES = 8 * 1024 * 1024
TEXT_CHARS = 1_500

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")

# What a failed visit means, in plain words. The raw browser error is never passed on.
_ERRORS = [
    ("local_address", "blocked: the link points to a local or private address"),
    ("ERR_BLOCKED_BY_CLIENT", "blocked: the link points to a local or private address"),
    ("ERR_NAME_NOT_RESOLVED", "the site's name doesn't exist (no such site, or it was taken down)"),
    ("ERR_CERT", "the site's security certificate isn't valid"),
    ("ERR_SSL", "the site's secure connection is broken"),
    ("ERR_CONNECTION", "the site refused or dropped the connection"),
    ("ERR_EMPTY_RESPONSE", "the site sent back nothing"),
    ("ERR_TOO_MANY_REDIRECTS", "the link redirects in an endless loop"),
    ("Download is starting", "the link downloads a file instead of showing a page"),
    ("Timeout", "the page took too long to load"),
    ("ERR_TIMED_OUT", "the page took too long to load"),
    ("ERR_INTERNET_DISCONNECTED", "the sandbox has no internet connection (is the VPN up?)"),
    ("ERR_NETWORK", "the sandbox has no working internet connection (is the VPN up?)"),
    ("sandbox_too_large", "the sandbox's answer was too large"),
    ("sandbox_unreadable", "the sandbox gave no readable answer"),
]


class SandboxUnavailable(Exception):
    """The VPN gateway isn't running and healthy, so nothing may be visited."""


def _clean(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"\s+", " ", _CONTROL.sub(" ", value)).strip()[:limit]


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _address(value: Any) -> str:
    return shorten(_clean(value, 4_000))


def plain_error(raw: Any) -> str:
    raw = str(raw or "")
    return next((plain for marker, plain in _ERRORS if marker in raw), "the page couldn't be opened")


def container_args(name: str, network: str, *, gateway_dns: bool = False,
                   hosts: dict[str, str] | None = None) -> list[str]:
    """The throwaway browser's container. `gateway_dns`: in a private room, look names up only
    at the VPN gateway. `hosts`: fixed names for the tests' practice network (gVisor handles
    networking itself, so Docker's own name service isn't reachable from inside)."""
    dns = ["--mount", f"type=bind,src={RESOLV_CONF},dst=/etc/resolv.conf,readonly"] if gateway_dns else []
    dns += [arg for name_, ip in (hosts or {}).items() for arg in ("--add-host", f"{name_}:{ip}")]
    return [
        "docker", "run", "--rm", "-i", "--name", name,
        "--runtime", BROWSER_RUNTIME,
        "--network", network, *dns,
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={SECCOMP_PROFILE}",
        "--ulimit", "core=0",  # no crash dumps (they'd hold page memory)
        "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
        "--tmpfs", "/home/pwuser:rw,nosuid,nodev,size=128m,uid=1001,gid=1001,mode=0700",
        "--memory", "1g", "--memory-swap", "1g", "--pids-limit", "512", "--cpus", "2", "--shm-size", "256m",
        "--user", "pwuser",
        BROWSER_IMAGE,
    ]


async def _docker(*args: str, timeout: float = 15) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(
        "docker", *args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        out, _ = await asyncio.wait_for(process.communicate(), timeout)
    except TimeoutError:
        process.kill()
        return -1, ""
    return process.returncode or 0, out.decode("utf-8", "replace").strip()


async def vpn_ready() -> bool:
    """The gateway is running, healthy, and holding the door of the browser network."""
    code, out = await _docker(
        "inspect", "-f",
        "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}} "
        "{{with index .NetworkSettings.Networks \"" + BROWSER_NET + "\"}}{{.IPAddress}}{{end}}",
        VPN_CONTAINER)
    return code == 0 and out == f"true healthy {GATEWAY_IP}"


@asynccontextmanager
async def private_room():
    """A fresh private room for one job; yields the network to run the job in.

    1. A placeholder (no privileges, does nothing but wait) joins the browser network and
       holds the room's network space open.
    2. A one-shot helper, allowed only to change network settings, gives the room its only
       route: through the VPN gateway. It exits at once.
    Both are removed afterwards, whatever happens.
    """
    room = f"scamcheck-room-{secrets.token_hex(6)}"
    try:
        code, _ = await _docker(
            "run", "-d", "--rm", "--name", room, "--network", BROWSER_NET,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
            "--user", "65534:65534", "--memory", "32m", "--pids-limit", "8",
            "--entrypoint", "sleep", BROWSER_IMAGE, str(VISIT_TIMEOUT_S + 60))
        if code != 0:
            raise SandboxUnavailable("The browser's private room couldn't be created.")
        code, _ = await _docker(
            "run", "--rm", "--network", f"container:{room}",
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges", "--read-only",
            "--entrypoint", "ip", GLUETUN_IMAGE, "route", "add", "default", "via", GATEWAY_IP)
        if code != 0:
            raise SandboxUnavailable("The browser's private room couldn't be connected to the VPN.")
        yield f"container:{room}"
    finally:
        await _docker("rm", "-f", room)


async def run(action: str, url: str, *, network: str | None = None, hosts: dict[str, str] | None = None) -> dict:
    """One job in a fresh container, in its own private room. `network`/`hosts`: tests only."""
    if network is not None:
        return await _run_in(action, url, network, gateway_dns=False, hosts=hosts)
    if not await vpn_ready():
        raise SandboxUnavailable("The VPN gateway isn't running, so links can't be opened safely.")
    async with private_room() as room:
        return await _run_in(action, url, room, gateway_dns=True)


async def _run_in(action: str, url: str, network: str, *, gateway_dns: bool,
                  hosts: dict[str, str] | None = None) -> dict:
    name = f"scamcheck-visit-{secrets.token_hex(6)}"
    timeout = VISIT_TIMEOUT_S if action == "visit" else EXPAND_TIMEOUT_S
    process = await asyncio.create_subprocess_exec(
        *container_args(name, network, gateway_dns=gateway_dns, hosts=hosts),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        # The link goes in on stdin, not the command line, so it never shows in process lists.
        out, _ = await asyncio.wait_for(process.communicate(json.dumps({"action": action, "url": url}).encode()),
                                        timeout)
    except TimeoutError:
        return {"result": "error", "error": "Timeout"}
    finally:
        await _docker("rm", "-f", name)  # normally already gone (--rm); this makes sure
        if process.returncode is None:
            process.kill()
    if len(out) > MAX_ANSWER_BYTES:
        return {"result": "error", "error": "sandbox_too_large"}
    try:
        answer = json.loads(out)
    except ValueError:
        return {"result": "error", "error": "sandbox_unreadable"}
    if not isinstance(answer, dict):
        return {"result": "error", "error": "sandbox_unreadable"}
    return answer


def clean_visit(answer: dict) -> tuple[dict, bytes | None]:
    """The container's answer -> (short facts for the agent, a clean PNG screenshot)."""
    if answer.get("result") != "visited":
        facts = {"result": "error", "details": plain_error(answer.get("error"))}
        if _count(answer.get("blocked_local_requests")):
            facts["blocked_local_requests"] = _count(answer.get("blocked_local_requests"))
        return facts, None
    final = _clean(answer.get("final_address"), 4_000)
    final_host = host_of(final)
    forms = []
    for form in answer.get("forms") if isinstance(answer.get("forms"), list) else []:
        if not isinstance(form, dict):
            continue
        sends_to = host_of(_clean(form.get("sends_to"), 4_000))
        forms.append({
            "sends_to_site": sends_to or "(unknown)",
            "same_site_as_page": sends_to == final_host,
            "password_fields": _count(form.get("password_fields")),
            "card_fields": _count(form.get("card_fields")),
            "sign_in_fields": _count(form.get("sign_in_fields")),
        })
    facts: dict[str, Any] = {
        "result": "visited",
        "final_address": shorten(final),
        "status": _count(answer.get("status")) or None,
        "http_redirects": [_address(u) for u in (answer.get("http_redirects") or [])[:10]],
        "page_moved_to": [_address(u) for u in (answer.get("page_moved_to") or [])[:5]],
        "title": _clean(answer.get("title"), 150),
        "password_fields": _count(answer.get("password_fields")),
        "card_fields": _count(answer.get("card_fields")),
        "sign_in_fields": _count(answer.get("sign_in_fields")),
        "forms": forms[:10],
        "text_excerpt": _clean(answer.get("text"), TEXT_CHARS),
    }
    for key in ("blocked_local_requests", "tried_to_download", "popups_closed", "dialogs_dismissed"):
        if _count(answer.get(key)):
            facts[key] = _count(answer.get(key))
    screenshot = None
    try:
        screenshot = clean_copy(base64.b64decode(answer.get("screenshot_jpeg_base64") or "", validate=True))
    except (NotAPicture, PictureBoxUnavailable, ValueError):
        facts["screenshot"] = "not available"
    return facts, screenshot


def clean_expand(answer: dict) -> dict:
    if answer.get("result") != "expanded":
        return {"result": "error", "details": plain_error(answer.get("error"))}
    hops = []
    for hop in answer.get("hops") if isinstance(answer.get("hops"), list) else []:
        if not isinstance(hop, dict):
            continue
        item: dict[str, Any] = {"address": _address(hop.get("address"))}
        if _count(hop.get("status")):
            item["status"] = _count(hop.get("status"))
        for key in ("moves_on_by", "blocked", "error"):
            if hop.get(key):
                item[key] = _clean(hop.get(key), 80)
        hops.append(item)
    return {
        "result": "expanded",
        "hops": hops[:12],
        "final_address": _address(answer.get("final_address")),
        "stopped_because": _clean(answer.get("stopped_because"), 80),
    }
