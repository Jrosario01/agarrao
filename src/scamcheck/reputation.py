"""Is a link, phone number, email address, or attachment already reported as malicious?

Each source answers separately so the agent can weigh them. A source that doesn't
list something is never saying it's safe (rule 5): new scams often aren't listed yet.

- Links: OpenPhish (public list checked on this computer, nothing leaves), Google Safe
  Browsing (only short fingerprint pieces leave, never the link), Malwarebytes, and
  abuse.ch URLhaus and ThreatFox. Links lose everything after "?" and "#" first.
- Phone numbers and email addresses: Malwarebytes.
- Attachments: abuse.ch MalwareBazaar, ThreatFox, and YARAify, by fingerprint only.
  The file itself never leaves this computer.
Malwarebytes is asked from our own code, never connected to the agent (rule 2); only
its facts are kept, its advice text is dropped. Spamhaus was skipped (owner decision).
A source whose key isn't in .env is reported under "not_set_up_yet".
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import anyio
import httpx

from . import abusech, safebrowsing
from .brands import ANYONE_CAN_POST_HOSTS, ANYONE_CAN_POST_OWNERS, BRANDS
from .domains import registered_domain, split_host
from .links import host_of
from .net import cached_download, shareable_link

OPENPHISH_URL = "https://openphish.com/feed.txt"
OPENPHISH_MAX_AGE_HOURS = 12  # the free feed is updated every 12 hours
MALWAREBYTES_URL = "https://scamguard.malwarebytes.com/claude/mcp"
MALWAREBYTES_TIMEOUT_SECONDS = 20
MAX_DETAIL_CHARS = 300

NOTE = ("A source that doesn't list something isn't saying it's safe: new scams often "
        "aren't on any list yet.")

_OFFICIAL = {d for b in BRANDS for d in b.official_domains}


def _shared_service(host: str) -> bool:
    """Big services where unrelated people's pages live side by side (docs.google.com...)."""
    owner = split_host(host).owner
    return host in ANYONE_CAN_POST_HOSTS or owner in ANYONE_CAN_POST_OWNERS or owner in _OFFICIAL


def match_openphish(feed_text: str, link: str) -> dict:
    """Compare one link with the OpenPhish list, on this computer."""
    target = shareable_link(link)
    host = host_of(link)
    feed = [line.strip() for line in feed_text.splitlines() if line.strip().lower().startswith("http")]
    if any(shareable_link(url) == target for url in feed):
        return {"result": "this_link_is_listed_as_phishing"}
    if _shared_service(host):
        return {"result": "not_listed", "details": abusech.SHARED_NOTE}
    same_site = sum(1 for url in feed if host_of(url) == host)
    if same_site:
        return {"result": "other_links_on_this_site_are_listed_as_phishing", "details": f"{same_site} listed"}
    return {"result": "not_listed"}


async def openphish(client: httpx.AsyncClient, link: str) -> dict:
    raw, note = await cached_download(client, "openphish-feed.txt", OPENPHISH_URL, OPENPHISH_MAX_AGE_HOURS)
    if raw is None:
        return {"source": "OpenPhish", "result": "error", "details": note}
    return {"source": "OpenPhish", **match_openphish(raw.decode("utf-8", "replace"), link), "list_age": note}


# --- Malwarebytes ----------------------------------------------------------------

_MB_TOOLS = {"link": ("reputation-check_link", "url"), "phone": ("reputation-check_phone", "phone"),
             "email": ("reputation-check_email", "email")}
_MB_VERDICTS = {
    "malicious": "listed_as_malicious",
    "suspicious": "listed_as_suspicious",
    "safe": "no_threat_found",  # never pass the word "safe" along (rule 5)
}

McpCall = Callable[[str, dict], Awaitable[tuple[bool, str]]]


async def _call_malwarebytes(tool: str, arguments: dict) -> tuple[bool, str]:
    """One call to the Malwarebytes server. Returns (is_error, text). Its own
    instructions to AI assistants are never read or passed on."""
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with anyio.fail_after(MALWAREBYTES_TIMEOUT_SECONDS):
        async with streamable_http_client(MALWAREBYTES_URL) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                result = await session.call_tool(tool, arguments)
    text = "".join(getattr(item, "text", "") for item in result.content)
    return bool(result.is_error), text


def parse_malwarebytes(text: str) -> dict:
    """Keep the facts (the JSON at the start); drop the "User Guidance" advice after it."""
    data, _ = json.JSONDecoder().raw_decode(text.lstrip())
    result = _MB_VERDICTS.get(str(data.get("verdict", "")).lower(), "no_information")
    details = {
        key: (value[:MAX_DETAIL_CHARS] if isinstance(value, str) else value)
        for key, value in data.items()
        if key not in ("type", "verdict") and not key.startswith("scanned_")
    }
    return {"result": result, "details": details}


async def malwarebytes(kind: str, value: str, call: McpCall | None = None) -> dict:
    tool, argument = _MB_TOOLS[kind]
    try:
        is_error, text = await (call or _call_malwarebytes)(tool, {argument: value})
        if is_error:
            return {"source": "Malwarebytes", "result": "error", "details": "Malwarebytes reported an error."}
        return {"source": "Malwarebytes", **parse_malwarebytes(text)}
    except Exception as error:  # network trouble, timeout, unexpected answer
        return {"source": "Malwarebytes", "result": "error",
                "details": f"Couldn't get an answer from Malwarebytes ({type(error).__name__})."}


# --- All sources -----------------------------------------------------------------

def threatfox_terms(link: str, host: str, shared: bool) -> list[tuple[str, str]]:
    """What to ask ThreatFox about a link, most specific first. It lists exact items:
    whole links, site names, and servers as "address:port"."""
    terms = [("this_link", link)]
    if shared:
        return terms  # on a shared service, only the exact link says anything
    try:
        ipaddress.ip_address(host)
    except ValueError:
        terms.append(("this_site", host))
        owner = split_host(host).owner  # "login.evil.example.com" -> "evil.example.com"
        if owner and owner != host:
            terms.append(("its_main_domain", owner))
        return terms
    parts = urlsplit(link)
    try:
        port = parts.port
    except ValueError:
        port = None
    terms.append(("this_server", f"{host}:{port or (443 if parts.scheme == 'https' else 80)}"))
    return terms


async def check_reputation(client: httpx.AsyncClient, kind: str, value: str, *,
                           mb_call: McpCall | None = None) -> dict[str, Any]:
    """`value` is already checked and normalized by the tool: a link, an E.164 phone
    number, a lowercase email address, or a SHA-256 fingerprint."""
    checks: list[Awaitable[dict]] = []
    sent = value
    if kind == "link":
        sent = shareable_link(value)
        host = host_of(value)
        shared = _shared_service(host)
        checks = [
            openphish(client, value),
            safebrowsing.check(client, sent),
            malwarebytes("link", sent, mb_call),
            abusech.urlhaus(client, sent, host, shared=shared),
            abusech.threatfox(client, threatfox_terms(sent, host, shared)),
        ]
    elif kind in ("phone", "email"):
        checks = [malwarebytes(kind, value, mb_call)]
    elif kind == "attachment":
        checks = [
            abusech.malwarebazaar(client, value),
            abusech.threatfox(client, [("this_file", value)]),
            abusech.yaraify(client, value),
        ]
    results = list(await asyncio.gather(*checks))
    for result in results:
        details = result.get("details")
        if kind == "link" and isinstance(details, dict) and ("domain_rank" in details or "description" in details):
            # Popularity and age describe the whole domain, not the page someone made on it.
            details["rank_and_age_describe"] = (f"the whole domain {registered_domain(host_of(value))}, "
                                                "not this particular page")
    answer: dict[str, Any] = {
        "kind": kind,
        "sent_to_outside_services": sent,
        "sources": [r for r in results if r["result"] != "not_set_up"],
    }
    missing = [r["source"] for r in results if r["result"] == "not_set_up"]
    if missing:
        answer["not_set_up_yet"] = missing
    answer["note"] = NOTE
    return answer
