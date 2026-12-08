"""Google Safe Browsing, privacy-preserving mode (v5 hashes.search, no-storage real-time).

Google never sees the link. We rewrite the link into Google's standard forms
(canonicalization), take the SHA-256 fingerprint of each, and send only the first
4 bytes of each fingerprint. Google answers with the full fingerprints of listed
sites starting with those bytes; the comparison happens here.
Rules: developers.google.com/safe-browsing/reference/URLs.and.Hashing

Terms: free for non-commercial use. Warnings based on it must be hedged ("suspected")
and credited "Advisory provided by Google"; never credit Google for other sources'
warnings.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket

import httpx

ENDPOINT = "https://safebrowsing.googleapis.com/v5/hashes:search"
KEY_NAME = "GOOGLE_SAFE_BROWSING_KEY"
ADVISORY = "Advisory provided by Google: https://developers.google.com/safe-browsing/v4/advisory"
# Our code adds the credit to the family reply when Google's warning was found (the
# reply can't hold a web address, rule 5); the full credit, with the link, goes in the
# owner's report.
# Numbers from Google's official definition (googleapis: google/security/safebrowsing/v5/safebrowsing.proto).
_THREAT_NUMBERS = {1: "MALWARE", 2: "SOCIAL_ENGINEERING", 3: "UNWANTED_SOFTWARE", 4: "POTENTIALLY_HARMFUL_APPLICATION"}
_ATTRIBUTE_NUMBERS = {1: "CANARY", 2: "FRAME_ONLY"}
THREATS = {
    "SOCIAL_ENGINEERING": "suspected phishing or deceptive site",
    "MALWARE": "suspected malware site",
    "UNWANTED_SOFTWARE": "suspected unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "suspected harmful app",
}

_ESCAPE = re.compile(rb"%([0-9A-Fa-f]{2})")


def _unescape_fully(data: bytes) -> bytes:
    while True:
        unescaped = _ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), data)
        if unescaped == data:
            return data
        data = unescaped


def _escape(data: bytes) -> str:
    return "".join(f"%{b:02X}" if b <= 32 or b >= 127 or b in (0x23, 0x25) else chr(b) for b in data)


def _ipv4(host: bytes) -> bytes | None:
    """Normalize numeric hosts like "3279880203" or "0x7f.1" to dotted form."""
    if not re.fullmatch(rb"[0-9a-fA-FxX.]+", host) or not re.search(rb"[0-9]", host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host.decode("ascii"))).encode()
    except OSError:
        return None


def _path(path: bytes) -> bytes:
    segments = path.split(b"/")[1:]
    kept: list[bytes] = []
    for segment in segments:
        if segment == b"..":
            if kept:
                kept.pop()
        elif segment not in (b".", b""):
            kept.append(segment)
    result = b"/" + b"/".join(kept)
    if kept and (path.endswith(b"/") or segments[-1] in (b".", b"..")):
        result += b"/"
    return result


def canonicalize(url: str) -> tuple[str, str, str | None]:
    """(host, path, query) in Google's canonical form; query is None when there's no '?'."""
    data = url.strip().encode("utf-8")
    data = re.sub(rb"[\t\r\n]", b"", data)
    data = data.split(b"#", 1)[0]
    data = _unescape_fully(data)
    if b"://" not in data:
        data = b"http://" + data
    rest = data.split(b"://", 1)[1]
    split = re.match(rb"([^/?]*)(.*)", rest, re.DOTALL)
    authority, rest = split.group(1), split.group(2)
    host = authority.rsplit(b"@", 1)[-1]
    host = host.split(b"]")[0] + b"]" if host.startswith(b"[") else host.split(b":")[0]
    host = re.sub(rb"\.{2,}", b".", host.strip(b".")).lower()
    host = _ipv4(host) or host
    try:  # names in other alphabets are looked up in their "xn--" form, as browsers send them
        text = host.decode("utf-8")
        if not text.isascii():
            host = text.encode("idna")
    except (UnicodeError, ValueError):
        pass
    path, query = (rest.split(b"?", 1) + [None])[:2] if b"?" in rest else (rest, None)
    return _escape(host), _escape(_path(path or b"/")), None if query is None else _escape(query)


def expressions(url: str) -> list[str]:
    """The host/path combinations Google lists sites under (at most 30)."""
    host, path, query = canonicalize(url)
    hosts = [host]
    if not _ipv4(host.encode()):
        labels = host.split(".")[-5:]
        hosts += [".".join(labels[i:]) for i in range(len(labels) - 1) if ".".join(labels[i:]) != host]
    paths = ([f"{path}?{query}"] if query is not None else []) + [path, "/"]
    prefix = "/"
    for segment in path.split("/")[1:-1][:3]:
        prefix += segment + "/"
        paths.append(prefix)
    unique_paths = list(dict.fromkeys(paths))[:6]
    return [h + p for h in hosts[:5] for p in unique_paths]


def full_hashes(url: str) -> dict[bytes, str]:
    return {hashlib.sha256(e.encode("latin-1")).digest(): e for e in expressions(url)}


def _varint(data: bytes, i: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if i >= len(data) or shift > 63:
            raise ValueError("bad varint")
        byte = data[i]
        i += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, i


def _fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    """Split one protobuf message into (field number, wire type, value)."""
    fields, i = [], 0
    while i < len(data):
        tag, i = _varint(data, i)
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            value, i = _varint(data, i)
        elif wire == 2:
            length, i = _varint(data, i)
            if i + length > len(data):
                raise ValueError("truncated field")
            value, i = data[i:i + length], i + length
        elif wire in (1, 5):
            value, i = 0, i + (8 if wire == 1 else 4)
        else:
            raise ValueError(f"unsupported wire type {wire}")
        fields.append((number, wire, value))
    return fields


def _decode_protobuf(data: bytes) -> list[tuple[bytes, list[tuple[str, list[str]]]]]:
    """SearchHashesResponse -> [(full hash, [(threat type, [attributes])])].
    A detail with any unknown number is dropped whole, as Google's definition requires."""
    entries = []
    for number, wire, value in _fields(data):
        if number != 1 or wire != 2:
            continue  # field 2 is the cache duration, not needed without storage
        full, details = b"", []
        for f_number, f_wire, f_value in _fields(value):
            if f_number == 1 and f_wire == 2:
                full = f_value
            elif f_number == 2 and f_wire == 2:
                threat, attributes, valid = None, [], True
                for d_number, d_wire, d_value in _fields(f_value):
                    if d_number == 1 and d_wire == 0:
                        threat = _THREAT_NUMBERS.get(d_value)
                        valid &= threat is not None
                    elif d_number == 2:
                        numbers = [d_value] if d_wire == 0 else []
                        if d_wire == 2:  # packed list of numbers
                            j = 0
                            while j < len(d_value):
                                n, j = _varint(d_value, j)
                                numbers.append(n)
                        for n in numbers:
                            name = _ATTRIBUTE_NUMBERS.get(n)
                            valid &= name is not None
                            attributes.append(name or "")
                if valid and threat:
                    details.append((threat, attributes))
        entries.append((full, details))
    return entries


def _decode_json(data: dict) -> list[tuple[bytes, list[tuple[str, list[str]]]]]:
    entries = []
    for item in data.get("fullHashes", []):
        full = base64.b64decode(item.get("fullHash", ""))
        details = [(d.get("threatType", ""), list(d.get("attributes", []))) for d in item.get("fullHashDetails", [])]
        entries.append((full, details))
    return entries


async def check(client: httpx.AsyncClient, link: str) -> dict:
    key = os.environ.get(KEY_NAME, "").strip()
    if not key:
        return {"source": "Google Safe Browsing", "result": "not_set_up", "details": f"{KEY_NAME} is not in .env"}
    hashes = full_hashes(link)
    prefixes = sorted({base64.b64encode(h[:4]).decode() for h in hashes})
    try:
        response = await client.get(
            ENDPOINT,
            params=[("hashPrefixes", p) for p in prefixes],
            headers={"X-Goog-Api-Key": key},  # in a header, so the key never appears in a URL
        )
        response.raise_for_status()
        if "json" in response.headers.get("content-type", ""):
            entries = _decode_json(response.json())
        else:  # Google's compact binary format (protobuf), the only one v5 currently sends
            entries = _decode_protobuf(response.content)
    except (httpx.HTTPError, ValueError) as error:
        # An error is "no answer", never "not listed".
        return {"source": "Google Safe Browsing", "result": "error",
                "details": f"No answer from Google ({type(error).__name__})."}
    threats = set()
    for full, details in entries:
        if full not in hashes:
            continue  # a different site that merely shares the first 4 bytes
        for threat_type, attributes in details:
            if "CANARY" in attributes:
                continue  # "should not be used for enforcement"
            threats.add(THREATS.get(threat_type, "suspected dangerous site"))
    if threats:
        return {"source": "Google Safe Browsing", "result": "listed", "details": sorted(threats)}
    return {"source": "Google Safe Browsing", "result": "not_listed"}
