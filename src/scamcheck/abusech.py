"""abuse.ch lookups, all with one free Auth-Key (abuse.ch is run together with Spamhaus).

Lookups only. Never: uploading a file (YARAify shares uploads with other companies),
submitting anything, or downloading malware samples.

- URLhaus: links that spread malware (this exact link, or other links on the same site).
- ThreatFox: links, sites, servers, and files tied to malware.
- MalwareBazaar: known malware files, by fingerprint, with antivirus-lab verdicts.
- YARAify: which malware-pattern (YARA) rules a file with this fingerprint matched.

Only short facts are kept: names, numbers, dates. Free text written by whoever
reported an entry (comments, descriptions, file names) is dropped, because it could
say anything, including words aimed at the agent.
Checked 2026-12-07: brand-new ThreatFox entries take a while to become searchable.
"""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Awaitable, Callable, Iterable
from typing import Any

import httpx

KEY_NAME = "ABUSE_CH_AUTH_KEY"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST = "https://urlhaus-api.abuse.ch/v1/host/"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR = "https://mb-api.abuse.ch/api/v1/"
YARAIFY = "https://yaraify-api.abuse.ch/api/v1/"

_NOT_FOUND = {"no_results", "no_result", "hash_not_found"}
SHARED_NOTE = "Shared service where anyone can post: only this exact link would count."
RULES_NOTE = ("Pattern rules range from plain descriptions (such as the programming language a "
              "file was written in) to names of known malware families. Having been scanned "
              "before doesn't by itself mean a file is harmful.")
THREATFOX_MEANINGS = {
    "payload_delivery": "spreads malware",
    "botnet_cc": "controls computers infected with malware",
    "payload": "malware file",
}


class Refused(Exception):
    """abuse.ch answered with an error status (key not accepted, bad input...)."""


def _short(value: Any, limit: int = 60) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    return re.sub(r"\s+", " ", str(value)).strip()[:limit] or None


def _names(values: Iterable[Any] | None, limit: int = 8) -> list[str]:
    names = (_short(v) for v in values or [] if isinstance(v, (str, int, float)))
    return list(dict.fromkeys(n for n in names if n))[:limit]


def _number(value: Any) -> int | None:
    try:
        return None if isinstance(value, bool) or value is None else int(value)
    except (TypeError, ValueError):
        return None


def _compact(details: dict) -> dict:
    return {k: v for k, v in details.items() if v is not None and v != [] and v != {}}


async def _ask(client: httpx.AsyncClient, url: str, *, json: dict | None = None,
               data: dict | None = None) -> tuple[bool, dict]:
    """One lookup. Returns (found, answer); raises Refused on an error status."""
    response = await client.post(url, json=json, data=data,
                                 headers={"Auth-Key": os.environ.get(KEY_NAME, "").strip()})
    if response.status_code in (401, 403):
        raise Refused("the key was not accepted")
    response.raise_for_status()
    answer = response.json()
    if not isinstance(answer, dict):
        raise ValueError("unexpected answer")
    status = str(answer.get("query_status", ""))
    if status == "ok":
        return True, answer
    if status in _NOT_FOUND:
        return False, answer
    raise Refused(re.sub(r"[^a-z_]", "", status.lower())[:40] or "unexpected answer")


async def _run(name: str, work: Callable[[], Awaitable[dict]]) -> dict:
    if not os.environ.get(KEY_NAME, "").strip():
        return {"source": name, "result": "not_set_up", "details": f"{KEY_NAME} is not in .env"}
    try:
        return {"source": name, **await work()}
    except Refused as why:
        return {"source": name, "result": "error", "details": f"{name} refused the lookup ({why})."}
    except Exception as error:  # network trouble, timeout, unexpected answer: "no answer", never "not listed"
        return {"source": name, "result": "error", "details": f"No answer from {name} ({type(error).__name__})."}


# --- Links -----------------------------------------------------------------------

async def urlhaus(client: httpx.AsyncClient, link: str, host: str, *, shared: bool) -> dict:
    async def work() -> dict:
        found, answer = await _ask(client, URLHAUS_URL, data={"url": link})
        if found:
            return {"result": "this_link_is_listed_as_spreading_malware", "details": _compact({
                "status_now": _short(answer.get("url_status"), 20),  # online or offline
                "threat": _short(answer.get("threat"), 40),
                "listed_on": _short(answer.get("date_added"), 30),
                "tags": _names(answer.get("tags")),
            })}
        if shared:
            return {"result": "not_listed", "details": SHARED_NOTE}
        found, answer = await _ask(client, URLHAUS_HOST, data={"host": host})
        if found:
            urls = [u for u in answer.get("urls") or [] if isinstance(u, dict)]
            return {"result": "other_links_on_this_site_are_listed_as_spreading_malware", "details": _compact({
                "links_listed": _number(answer.get("url_count")),
                "still_online": sum(u.get("url_status") == "online" for u in urls),
                "first_listed": _short(answer.get("firstseen"), 30),
            })}
        return {"result": "not_listed"}

    return await _run("URLhaus", work)


def _threatfox_entries(answer: dict) -> list[dict]:
    entries = []
    for item in (answer.get("data") if isinstance(answer.get("data"), list) else [])[:3]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("threat_type") or "")
        confidence = _number(item.get("confidence_level"))
        entries.append(_compact({
            "listed_item": _short(item.get("ioc"), 120),
            "what_it_is": THREATFOX_MEANINGS.get(kind, _short(kind, 40)),
            "malware": _short(item.get("malware_printable")),
            "confidence_percent": confidence,
            "first_seen": _short(item.get("first_seen"), 30),
            "last_seen": _short(item.get("last_seen"), 30),
            "a_real_site_that_was_hacked": True if item.get("is_compromised") is True else None,
        }))
    return entries


async def threatfox(client: httpx.AsyncClient, terms: list[tuple[str, str]]) -> dict:
    """`terms`: (scope, exact item) from most to least specific, e.g.
    [("this_link", link), ("this_site", host), ("its_main_domain", domain)]."""
    async def work() -> dict:
        answers = await asyncio.gather(*(
            _ask(client, THREATFOX, json={"query": "search_ioc", "search_term": term, "exact_match": True})
            for _, term in terms))
        for (scope, _), (found, answer) in zip(terms, answers):
            if found:
                return {"result": f"{scope}_is_listed", "details": _threatfox_entries(answer)}
        return {"result": "not_listed"}

    return await _run("ThreatFox", work)


# --- Attachment fingerprints -----------------------------------------------------

_VERDICT_KEYS = ("verdict", "status", "detection")
_FAMILY_KEYS = ("threat_name", "malware_family", "family_name")


def _lab_verdicts(vendor_intel: Any) -> dict[str, str]:
    """{"ReversingLabs": "MALICIOUS, family Win64.Malware, 2 of 36 scanners", ...}"""
    verdicts: dict[str, str] = {}
    if not isinstance(vendor_intel, dict):
        return verdicts
    for lab, info in list(vendor_intel.items())[:15]:
        if isinstance(info, list):
            info = info[0] if info and isinstance(info[0], dict) else {}
        if not isinstance(info, dict):
            continue
        verdict = next(filter(None, (_short(info.get(k), 40) for k in _VERDICT_KEYS)), None)
        family = next(filter(None, (_short(info.get(k), 40) for k in _FAMILY_KEYS)), None)
        score = info.get("score") if isinstance(info.get("score"), (int, float)) and not isinstance(info.get("score"), bool) else None
        matched, scanners = _number(info.get("scanner_match")), _number(info.get("scanner_count"))
        parts = [verdict, family and f"family {family}", score is not None and f"score {score}/10",
                 scanners and matched is not None and f"{matched} of {scanners} scanners"]
        if any(parts):
            verdicts[_short(lab, 30) or "lab"] = ", ".join(p for p in parts if p)
    return verdicts


async def malwarebazaar(client: httpx.AsyncClient, sha256: str) -> dict:
    async def work() -> dict:
        found, answer = await _ask(client, MALWAREBAZAAR, data={"query": "get_info", "hash": sha256})
        if not found:
            return {"result": "not_listed"}
        items = answer.get("data") if isinstance(answer.get("data"), list) else []
        item = items[0] if items and isinstance(items[0], dict) else {}
        intel = item.get("intelligence") if isinstance(item.get("intelligence"), dict) else {}
        rules = item.get("yara_rules") if isinstance(item.get("yara_rules"), list) else []
        return {"result": "listed_as_a_malware_sample", "details": _compact({
            "malware_family": _short(item.get("signature")),
            "file_type": _short(item.get("file_type"), 20),
            "first_seen": _short(item.get("first_seen"), 30),
            "tags": _names(item.get("tags")),
            "antivirus_names": _names(intel.get("clamav") if isinstance(intel.get("clamav"), list) else []),
            "pattern_rules_matched": _names(r.get("rule_name") for r in rules if isinstance(r, dict)),
            "lab_verdicts": _lab_verdicts(item.get("vendor_intel")),
        })}

    return await _run("MalwareBazaar", work)


async def yaraify(client: httpx.AsyncClient, sha256: str) -> dict:
    async def work() -> dict:
        found, answer = await _ask(client, YARAIFY, json={"query": "lookup_hash", "search_term": sha256})
        if not found:
            return {"result": "not_listed"}
        data = answer.get("data") if isinstance(answer.get("data"), dict) else {}
        tasks = [t for t in data.get("tasks") or [] if isinstance(t, dict)]
        rules = _names((r.get("rule_name") for t in tasks for r in t.get("static_results") or []
                        if isinstance(r, dict)), limit=12)
        antivirus = _names(v for t in tasks for v in t.get("clamav_results") or [])
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        return {"result": "matched_pattern_rules" if rules or antivirus else "scanned_before_nothing_matched",
                "details": _compact({
                    "pattern_rules_matched": rules,
                    "antivirus_names": antivirus,
                    "first_seen": _short(meta.get("first_seen"), 30),
                    "times_seen": _number(meta.get("sightings")),
                    "what_the_rules_mean": RULES_NOTE,
                })}

    return await _run("YARAify", work)
