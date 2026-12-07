"""Find links in a message and flag common tricks.

Plain code, no AI, no network: this never contacts any link.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

# Link shorteners hide where a link really goes.
SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc", "lnkd.in",
    "bit.do", "qrco.de", "short.io", "tr.im", "v.gd", "x.co", "u.to", "clck.ru", "shorturl.com",
}

# Endings accepted for web addresses written without "http" (common in text messages).
# Step 2 replaces this short list with the full public list of endings.
COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "co", "io", "me", "us", "do", "es", "mx", "uk", "ca",
    "app", "xyz", "top", "site", "online", "shop", "store", "click", "link", "live", "life",
    "support", "help", "services", "center", "page", "today", "world", "cc", "ru", "cn", "tk",
    "ml", "ga", "cf", "gq", "icu", "vip", "win", "bid", "loan", "work", "cfd", "sbs", "pro",
    "mobi", "gov", "edu",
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
    shown, real = shown.removeprefix("www."), real.removeprefix("www.")
    return real == shown or real.endswith("." + shown)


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
        if m.group(2).lower() not in COMMON_TLDS:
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
                self.parts.append(f" [link: {self._href}]")  # make hidden destinations visible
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
