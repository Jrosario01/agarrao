"""Registration facts for a domain, from the official registries (RDAP).

RDAP is the registries' free, public lookup system (the modern replacement for
WHOIS). IANA publishes which registry answers for each ending; that list is
cached for a week. Only the registered domain is sent, never the link.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx

from .domains import registered_domain, split_host
from .net import cached_download

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
VERY_NEW_DAYS = 30
NEW_DAYS = 180
# Registry statuses that mean the domain has been switched off or is being deleted:
# what registries do to reported phishing sites.
_SUSPENDED = {"client hold", "server hold", "pending delete", "redemption period", "inactive"}

LIMITS = (
    "Registration facts only. An old domain can still be bought or hacked by scammers, "
    "and many real small businesses have new ones, so age alone proves nothing."
)


def _registry_url(bootstrap: dict, domain: str) -> str | None:
    ending = domain.rsplit(".", 1)[-1]
    for endings, urls in bootstrap.get("services", []):
        if ending in endings and urls:
            https = [u for u in urls if u.startswith("https://")]
            return (https or urls)[0]
    return None


def _vcard_value(entity: dict, field: str) -> str:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == field:
            if field == "adr":
                country = (item[1] or {}).get("cc") or (item[3][-1] if isinstance(item[3], list) else "")
                return str(country or "")
            return str(item[3])
    return ""


def _entity(data: dict, role: str) -> dict:
    for entity in data.get("entities", []):
        if role in entity.get("roles", []):
            return entity
    return {}


def summarize(data: dict, domain: str, today: datetime | None = None) -> dict:
    """The facts that matter for scam checks, from one registry answer."""
    today = today or datetime.now(UTC)
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    facts: dict = {"domain": domain}
    flags = []
    registered = events.get("registration")
    if registered:
        when = datetime.fromisoformat(registered.replace("Z", "+00:00"))
        age = (today - when).days
        facts["registered_on"] = when.date().isoformat()
        facts["age_days"] = age
        if age < VERY_NEW_DAYS:
            flags.append("very_new_registered_within_30_days")
        elif age < NEW_DAYS:
            flags.append("new_registered_within_6_months")
    else:
        facts["registered_on"] = "not given by the registry"
    if events.get("expiration"):
        facts["expires_on"] = events["expiration"][:10]
    registrar = _vcard_value(_entity(data, "registrar"), "fn")
    facts["registrar"] = registrar or "not given"
    country = _vcard_value(_entity(data, "registrant"), "adr")
    facts["owner_country"] = country or "hidden or not given (common, often for privacy)"
    status = sorted({s.lower() for s in data.get("status", [])})
    facts["status"] = status
    if _SUSPENDED & set(status):
        flags.append("switched_off_or_being_deleted_by_the_registry")
    facts["flags"] = flags
    facts["limits"] = LIMITS
    return facts


async def domain_facts(client: httpx.AsyncClient, address: str) -> dict:
    host = split_host(address.split("@")[-1] if "@" in address and "/" not in address else address).host
    domain = registered_domain(host)
    if not domain:
        return {"address": address, "error": "No registered domain in that address (a number or local name)."}
    result_note = {}
    owner = split_host(host).owner
    if owner and owner != domain:  # e.g. evil.github.io: the registration is github.io's
        result_note["note"] = (f"{owner} is a site on {domain}, a service where anyone can make one. "
                               f"These facts are about {domain}, not about whoever made {owner}.")

    raw, list_note = await cached_download(client, "rdap-dns.json", BOOTSTRAP_URL, max_age_hours=24 * 7)
    if raw is None:
        return {"domain": domain, "error": f"Registry directory unavailable: {list_note}."}
    url = _registry_url(json.loads(raw), domain)
    if not url:
        return {"domain": domain, **result_note,
                "error": "This ending's registry doesn't offer public lookups, so no registration facts."}
    try:
        response = await client.get(f"{url.rstrip('/')}/domain/{domain}", headers={"Accept": "application/rdap+json"})
    except httpx.HTTPError as error:
        return {"domain": domain, **result_note, "error": f"The registry didn't answer ({type(error).__name__})."}
    if response.status_code == 404:
        return {"domain": domain, **result_note, "flags": ["not_registered_now"],
                "note": "The registry has no record of this domain: it was never registered, or has "
                        "already been deleted (often what happens to reported scam sites)."}
    if response.status_code != 200:
        return {"domain": domain, **result_note, "error": f"The registry answered with code {response.status_code}."}
    try:
        data = response.json()
    except ValueError:
        return {"domain": domain, **result_note, "error": "The registry's answer couldn't be read."}
    return {**summarize(data, domain), **result_note}
