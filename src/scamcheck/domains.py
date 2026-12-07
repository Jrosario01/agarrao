"""Who really owns a web address.

A web address is like a street address read right to left: the ending (".com"),
then the owner's name ("example"), then anything the owner chose to put in front
("usps.com-tracking"). Only the owner part says whose site it is.

Uses the Public Suffix List (the official list of address endings) bundled with
tldextract. Offline: it never downloads a newer list and never writes a cache file.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import tldextract

_EXTRACT = tldextract.TLDExtract(
    cache_dir=None,  # never write a cache file
    suffix_list_urls=(),  # never download: use the copy bundled with the library
    include_psl_private_domains=True,  # know free-hosting endings like web.app or github.io
)


@dataclass(frozen=True)
class Address:
    host: str
    owner: str  # e.g. "example.com": the part someone registered and controls
    front: str  # e.g. "usps.com-tracking": whatever the owner put in front
    ending: str  # e.g. "com", "com.do", or "web.app"
    free_hosting: bool  # a site on a service where anyone can make one (web.app, github.io...)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def split_host(host: str) -> Address:
    host = host.lower().rstrip(".")
    if not host or _is_ip(host):
        return Address(host, "", "", "", False)
    parts = _EXTRACT(host)
    if not parts.suffix:  # not a real ending, e.g. "localhost" or "notes.txt"
        return Address(host, "", "", "", False)
    if not parts.domain:  # the address is the hosting service itself, e.g. "web.app"
        return Address(host, host, "", parts.suffix, False)
    owner = f"{parts.domain}.{parts.suffix}"
    return Address(host, owner, parts.subdomain, parts.suffix, bool(parts.is_private))


_REGISTRY_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), include_psl_private_domains=False)


def registered_domain(host: str) -> str:
    """The name actually registered with a registry: for "evil.github.io" that's
    "github.io" (the hosting company's), for "usps.com-tracking.example.com" it's "example.com"."""
    host = host.lower().rstrip(".")
    if not host or _is_ip(host):
        return ""
    parts = _REGISTRY_EXTRACT(host)
    return f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else ""


def has_real_ending(host: str) -> bool:
    """True when the name ends in a real web ending (".com", ".com.do", ".top"...)."""
    return bool(split_host(host).owner)
