"""Does a web address belong to a well-known company, or imitate one?

Plain code, no AI, no network: it reads the address text and compares it with the
brand list in brands.py.
"""

from __future__ import annotations

import re
import unicodedata

from .brands import ANYONE_CAN_POST_HOSTS, ANYONE_CAN_POST_OWNERS, BRANDS, FREE_EMAIL, Brand
from .domains import split_host
from .links import Link, host_of, shorten

MAX_INPUT_CHARS = 500
# Endings only US government bodies can register, so they can't be a scammer's lookalike.
GOVERNMENT_ENDINGS = frozenset({"gov", "mil"})

# Characters that look like plain letters (Cyrillic, Greek, look-alike Latin, digits).
_LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ɡ": "g",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k",
    "ı": "i", "ł": "l", "ɩ": "i", "ℓ": "l",
    "0": "o", "1": "l", "3": "e", "5": "s",
})


def skeleton(text: str) -> str:
    """How a name looks, ignoring tricks: 'pаypa1' (Cyrillic а, digit 1) -> 'paypal'."""
    text = unicodedata.normalize("NFKD", text.lower())
    text = "".join(ch for ch in text if not unicodedata.combining(ch))  # é -> e
    text = text.translate(_LOOKALIKES)
    return text.replace("rn", "m").replace("vv", "w").replace("i", "l")  # i, l, 1 look alike


def _one_typo(name: str, real: str) -> bool:
    """The typos scammers register: one letter swapped ("amazom"), a letter doubled
    ("paypall") or undoubled ("gogle"), or two neighbours switched ("payapl").
    Adding a different letter ("discover" -> "discovery") is just another word."""
    if len(name) == len(real):
        diff = [i for i, (a, b) in enumerate(zip(name, real)) if a != b]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and name[diff[0]] == real[diff[1]] and name[diff[1]] == real[diff[0]])
    longer, shorter = (name, real) if len(name) > len(real) else (real, name)
    if len(longer) - len(shorter) != 1:
        return False
    for i in range(len(longer)):
        if longer[:i] + longer[i + 1:] == shorter:
            return (i > 0 and longer[i] == longer[i - 1]) or (i + 1 < len(longer) and longer[i] == longer[i + 1])
    return False


def _readable(host: str) -> str:
    """Decode 'xn--' names into the letters a reader would actually see."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


# Words scammers glue onto a short company name: "uspsdelivery", "mychase", "applesupport".
# Short names count only alone or with one of these, so "purchase" isn't read as "chase".
_ADD_ONS = frozenset({
    "my", "www", "secure", "security", "login", "signin", "verify", "verification", "account",
    "accounts", "id", "help", "helpdesk", "support", "pay", "payment", "payments", "update",
    "service", "services", "online", "bank", "banking", "alert", "alerts", "delivery", "track",
    "tracking", "refund", "refunds", "care", "app", "mail", "web", "info", "center", "team",
    "customer", "official", "auth", "portal", "access", "wallet", "card", "cards", "billing",
    "invoice", "package", "parcel", "post", "notice", "reward", "rewards", "claim", "gift",
    "promo", "ticket", "express", "usa", "us", "do", "rd", "en", "linea", "cuenta", "seguro",
    "seguridad", "verificar", "verificacion", "acceso", "ayuda", "pago", "pagos", "tarjeta",
    "toll", "tolls", "peaje", "peajes", "unpaid", "due", "overdue", "fine", "fines", "penalty",
    "confirm", "confirmar", "validate", "validar", "unlock", "recover", "suspended", "locked",
    "bloqueo", "desbloqueo", "reactivar", "aviso",
})


def _short_name_used(keyword: str, names: list[str]) -> bool:
    for name in names:
        if name == keyword:
            return True
        if name.startswith(keyword) and name[len(keyword):] in _ADD_ONS:
            return True
        if name.endswith(keyword) and name[: -len(keyword)] in _ADD_ONS:
            return True
    return False


def _official_label(domain: str) -> str:
    return split_host(domain).owner.split(".")[0] or domain.split(".")[0]


# Words that turn "the company's name in an address" into a strong sign of imitation.
_SCAM_WORDS = _ADD_ONS - {"my", "www", "usa", "us", "do", "rd", "en", "app", "web", "mail", "info",
                          "post", "linea", "online", "center", "team", "express", "care", "bank",
                          "banking", "id"}
STRONG = "strong sign of imitation"
POSSIBLE = ("possible imitation: the name is used in an address that isn't on the verified list "
            "(it could also be a lesser-known real address of the company)")


# Every listed company's own names: one of them is never a "typo" of another company.
_ALL_REAL_NAMES = frozenset(
    {k for b in BRANDS for k in b.keywords} | {_official_label(d) for b in BRANDS for d in b.official_domains}
)


def _imitation(brand: Brand, host: str, owner: str, labels: list[str], free_hosting: bool) -> tuple[str, str] | None:
    """(why, how strong) when this address imitates the brand, else None."""
    for official in brand.official_domains:
        # The official address must appear as whole pieces: "usps.com-tracking..." counts,
        # "startups.com" (which merely contains "ups.com") does not.
        if re.search(rf"(?:^|[.-]){re.escape(official)}(?=$|[.-])", host):
            return f'puts "{official}" in the address, but the address really belongs to {owner}', STRONG

    parts = [part for label in labels for part in label.split("-") if part]
    joined = [label.replace("-", "") for label in labels]
    for real in {_official_label(d) for d in brand.official_domains}:
        real_look = skeleton(real)
        for name in set(parts + joined):
            if name == real or name in _ALL_REAL_NAMES:
                continue
            look = skeleton(name)
            if look == real_look or (len(real) >= 6 and real_look in look and real not in name):
                return f'"{name}" is spelled to look like "{real}" using look-alike letters or digits', STRONG
            if len(real) >= 5 and _one_typo(look, real_look):
                return f'"{name}" is "{real}" with a typo', STRONG
    for keyword in brand.keywords:
        if len(keyword) >= 6:  # long names are distinctive anywhere: "paypalsecure"
            hits = [name for name in joined if keyword in name]
        else:
            hits = [name for name in parts + joined if _short_name_used(keyword, [name])]
        if hits:
            leftovers = {name.replace(keyword, "", 1) for name in hits} | set(parts)
            strong = free_hosting or bool(leftovers & _SCAM_WORDS)
            return (f'uses the name "{keyword}", but {owner} isn\'t on its list of verified official addresses',
                    STRONG if strong else POSSIBLE)

    return None


def check_address(address: str) -> dict:
    host = host_of(address.strip()[:MAX_INPUT_CHARS])
    if not host:
        return {"address": address[:MAX_INPUT_CHARS], "error": "No web address found in that text."}
    parts = split_host(host)
    readable = _readable(host)
    result: dict = {"address": host}
    if readable != host:
        result["reads_as"] = readable
    if not parts.owner:
        result["flags"] = ["no_name_only_a_number_or_local_address"]
        result["note"] = "This is not a normal web name, so it can't be matched to any company."
        return result

    result["belongs_to"] = parts.owner
    result["added_in_front"] = parts.front
    flags = []
    if parts.free_hosting:
        flags.append("free_site_anyone_can_create")
    if host in ANYONE_CAN_POST_HOSTS or parts.owner in ANYONE_CAN_POST_OWNERS:
        flags.append("service_where_anyone_can_post_pages_forms_or_files")

    if parts.ending in GOVERNMENT_ENDINGS:
        flags.append("us_government_only_ending")

    official_of = [b.name for b in BRANDS if parts.owner in b.official_domains]
    if official_of:
        result["official_address_of"] = official_of
        result["note"] = (
            "This address belongs to that company. That doesn't prove the message came from "
            "them: scam messages often include real company links, and some services let anyone "
            "post pages on them."
        )
        result["flags"] = flags
        return result

    if parts.owner in FREE_EMAIL:
        flags.append("free_email_service_anyone_can_use")
        result["note"] = ("A free email service: anyone can get an address here, so it says nothing "
                          "about who sent the message. Companies don't email customers from these.")
        result["flags"] = flags
        return result

    if parts.ending in GOVERNMENT_ENDINGS:
        result["note"] = "Only US government bodies can register this ending."
        result["flags"] = flags
        return result

    labels = _readable(host.removesuffix("." + parts.ending)).split(".")
    imitations = []
    for brand in BRANDS:
        found = _imitation(brand, readable, parts.owner, labels, parts.free_hosting)
        if found:
            why, strength = found
            imitations.append({"company": brand.name, "why": why, "how_strong": strength,
                               "official_addresses": list(brand.official_domains)})
    if imitations:
        result["imitates"] = imitations
    else:
        result["note"] = (
            f"Not an official address of the {len(BRANDS)} companies on the list, and these "
            "checks found no imitation of them. Companies not on the list, and some disguises, "
            "aren't caught: still judge the name yourself."
        )
    result["flags"] = flags
    return result


GROUP_LINKS_OVER = 8  # more links than this (newsletters, ads) are shown grouped by site
EXAMPLES_PER_GROUP = 2


def group_links(links: list[Link]) -> list[dict]:
    """Many links, shorter to read: links to the same site with the same warnings share one
    row (with a count and two examples). Any different site or warning gets its own row, so
    an odd link out still stands out."""
    groups: dict[tuple[str, tuple[str, ...]], dict] = {}
    for link in links:
        owner = split_host(link.host).owner or link.host
        key = (owner, tuple(sorted(link.flags)))
        if key not in groups:
            groups[key] = {"site": owner, "links": 0, "flags": list(key[1]), "examples": []}
            official_of = [b.name for b in BRANDS if owner in b.official_domains]
            if official_of:
                groups[key]["official_site_of"] = official_of
        group = groups[key]
        group["links"] += 1
        if len(group["examples"]) < EXAMPLES_PER_GROUP:
            group["examples"].append({"url": shorten(link.url), "display_text": shorten(link.display_text)[:80]})
    # Rows with warnings first, then the rarest sites: the odd ones out come first.
    return sorted(groups.values(), key=lambda g: (not g["flags"], g["links"], g["site"]))
