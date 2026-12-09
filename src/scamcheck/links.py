"""Find links in a message and flag common tricks.

Plain code, no AI, no network: this never contacts any link.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from .domains import has_real_ending, split_host

# Link shorteners hide where a link really goes.
SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc", "lnkd.in",
    "bit.do", "qrco.de", "short.io", "tr.im", "v.gd", "x.co", "u.to", "clck.ru", "shorturl.com",
}

SCHEME_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'`]+", re.IGNORECASE)
_LABEL = r"[^\W_](?:[^\W_]|-){0,62}"  # one part of a name, letters from any alphabet
BARE_DOMAIN = re.compile(
    rf"(?<![@\w.-])((?:{_LABEL}\.)+([^\W\d_]{{2,24}}))(/[^\s<>\"'`]*)?", re.IGNORECASE
)
TRAILING = ".,;:!?)]}'\"»”’"


@dataclass
class Link:
    url: str
    host: str
    display_text: str = ""  # for email links: the text the reader sees
    flags: list[str] = field(default_factory=list)


LINK_MARK_START = "[link: "  # where an HTML link goes, written into the email's text
KEEP_OF_LONG = 160  # characters kept of a very long link or code
SHORTENED = "…["  # marks a shortened link: "https://x.example.com/c?upn=abc…[1,050 more characters]"
_VERY_LONG = re.compile(r"\S{200,}")


def shorten(token: str) -> str:
    """A very long link or code, shortened for the agent to read. Newsletters' tracking
    links run to 1,000+ characters of random code; the start is kept, where the site and
    any hidden redirect sit. The full link stays in memory for the lookups."""
    if len(token) < 200:
        return token
    return f"{token[:KEEP_OF_LONG]}{SHORTENED}{len(token) - KEEP_OF_LONG:,} more characters]"


def shorten_long_strings(text: str) -> str:
    return _VERY_LONG.sub(lambda m: shorten(m.group(0)), text)


def host_of(url: str) -> str:
    """The name of the site a link points to, e.g. 'www.example.com'."""
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _same_site(shown: str, real: str) -> bool:
    """Do both names belong to the same owner? (www.paypal.com and paypal.com do.)"""
    shown_owner, real_owner = split_host(shown).owner, split_host(real).owner
    if shown_owner and real_owner:
        return shown_owner == real_owner
    return shown.removeprefix("www.") == real.removeprefix("www.")


_INNER_ADDRESS = re.compile(r"(?:https?://|www\.)[^\s&#\"'<>]+", re.IGNORECASE)


def passes_on_to(url: str, host: str) -> str:
    """A different site named inside the link (e.g. a redirect: "...?url=https://other.example"),
    or "". Many trackers carry the company's own address this way, which isn't flagged."""
    query = url.split("?", 1)[1][:4_000] if "?" in url else ""
    for _ in range(2):  # sometimes encoded twice
        query = unquote(query)
    own = split_host(host).owner or host
    for match in _INNER_ADDRESS.finditer(query):
        inner = host_of(match.group(0))
        if inner and (split_host(inner).owner or inner) != own:
            return inner
    return ""


def _flags(url: str, host: str) -> list[str]:
    flags = []
    try:
        netloc = urlsplit(url if "://" in url else "http://" + url).netloc
    except ValueError:
        netloc = ""
    if "@" in netloc:
        flags.append("text_before_@_hides_the_real_site")
    if url.lower().startswith("http://"):
        flags.append("not_encrypted_http")
    if host in SHORTENERS:
        flags.append("link_shortener_hides_destination")
    if _is_ip(host):
        flags.append("numeric_ip_address_instead_of_a_name")
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("punycode_possible_lookalike_letters")
    if any(ord(ch) > 127 for ch in host):
        flags.append("letters_from_another_alphabet_in_address")
    inner = passes_on_to(url, host)
    if inner:
        flags.append(f"passes_you_on_to_{inner}")
    return flags


def _clean(candidate: str) -> str:
    return candidate.rstrip(TRAILING)


def _add(found: dict[str, Link], url: str, display_text: str = "") -> None:
    host = host_of(url)
    if not host or url in found:
        return
    link = Link(url=url, host=host, display_text=display_text, flags=_flags(url, host))
    if display_text:
        shown = find_links(display_text)
        if shown and not _same_site(shown[0].host, host):
            link.flags.append(f"shows_{shown[0].host}_but_goes_to_{host}")
    found[url] = link


def find_links(text: str) -> list[Link]:
    """Every web address in plain text, with or without 'http'."""
    found: dict[str, Link] = {}
    taken = []
    for m in SCHEME_URL.finditer(text):
        taken.append(m.span())
        _add(found, _clean(m.group(0)))
    for m in BARE_DOMAIN.finditer(text):
        if any(start <= m.start() < end for start, end in taken):
            continue  # already part of a full link
        if not has_real_ending(m.group(1)):
            continue  # e.g. "notes.txt" is not a web address
        _add(found, _clean(m.group(0)))
    return list(found.values())


class _HtmlReader(HTMLParser):
    """Turns email HTML into readable text and records every link with its visible text."""

    SKIP = {"script", "style", "title"}
    BREAKS = {"p", "div", "br", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self._skipping = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skipping += 1
        elif tag == "a":
            self._href = (dict(attrs).get("href") or "").strip()
            self._anchor_text = []
        elif tag in self.BREAKS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skipping:
            self._skipping -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._anchor_text).strip()))
            if self._href:
                # Make hidden destinations visible. The space after keeps the next words from
                # being read as part of the address.
                self.parts.append(f" {LINK_MARK_START}{self._href}] ")
            self._href = None
        elif tag in self.BREAKS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skipping:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def read_html(html: str) -> tuple[str, list[Link]]:
    """Readable text of an HTML email, plus its links (each with the text the reader sees)."""
    reader = _HtmlReader()
    reader.feed(html)
    reader.close()
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(reader.parts))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()

    found: dict[str, Link] = {}
    for href, shown in reader.anchors:
        if href.lower().startswith(("http://", "https://", "www.")):
            _add(found, href, display_text=shown)
    # Addresses only shown as a link's visible text are not links of their own.
    shown_only = {link.url for _, shown in reader.anchors for link in find_links(shown)}
    for link in find_links(text):  # addresses written out in the text itself
        if link.url not in found and link.url not in shown_only:
            found[link.url] = link
    return text, list(found.values())
