"""visit_page and expand_link run here: in a throwaway browser container (rule 3).

This computer never contacts a link from a message. It hands the link to a brand-new
container that shares the VPN gateway's network, so every connection goes through the
VPN (and with the VPN down there's no network at all), then reads back short facts and a
screenshot. The container is deleted after every visit.

Container restrictions: no extra privileges, read-only files except two small scratch
areas wiped with the container, memory/process/CPU limits, a non-admin user, a hard
time limit. The browser inside refuses local and private addresses written as such
(sandbox/browser/visit.py); names that point to them are stopped by the VPN gateway (its DNS
refuses private answers; its firewall drops private ranges).
Page content is untrusted. Only short, cleaned facts come back; the screenshot is
confirmed to be a real picture and redrawn in the sealed picture box, like family pictures (rule 4).
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import subprocess
from pathlib import Path
from typing import Any

from .images import NotAPicture, PictureBoxUnavailable, clean_copy
from .links import host_of, shorten

BROWSER_IMAGE = "scamcheck-browser:1"
# Docker's default syscall filter plus the four calls Chrome's own sandbox needs (see the file).
SECCOMP_PROFILE = Path(__file__).resolve().parents[2] / "sandbox" / "browser" / "seccomp.json"
VPN_CONTAINER = "scamcheck-vpn"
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


def container_args(name: str, network: str) -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "--name", name,
        "--network", network,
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
    code, out = await _docker("inspect", "-f", "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                              VPN_CONTAINER)
    return code == 0 and out == "true healthy"


async def run(action: str, url: str, *, network: str | None = None) -> dict:
    """One job in a fresh container. `network` is only overridden by tests."""
    if network is None:
        if not await vpn_ready():
            raise SandboxUnavailable("The VPN gateway isn't running, so links can't be opened safely.")
        network = f"container:{VPN_CONTAINER}"
    name = f"scamcheck-visit-{secrets.token_hex(6)}"
    timeout = VISIT_TIMEOUT_S if action == "visit" else EXPAND_TIMEOUT_S
    process = await asyncio.create_subprocess_exec(
        *container_args(name, network),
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
