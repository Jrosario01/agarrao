"""Read an email file. Attachments are never opened (rule 4).

For attachments we only read raw bytes: to compute a fingerprint (SHA-256 hash)
and to peek at the first few bytes, which reveal what kind of file it really is.
Nothing is parsed, decoded, or run.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

from .links import Link, find_links, read_html

# A file's first bytes reveal its real type, whatever its name says.
_HEIC_BRANDS = {b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"hevm", b"hevs", b"mif1", b"msf1"}
_SIGNATURES = [
    (b"%PDF", "PDF document"),
    (b"\x89PNG", "PNG picture"),
    (b"\xff\xd8\xff", "JPEG picture"),
    (b"GIF8", "GIF picture"),
    (b"PK\x03\x04", "ZIP archive (Word/Excel files are ZIPs too)"),
    (b"MZ", "Windows program"),
    (b"\x7fELF", "Linux program"),
    (b"\xd0\xcf\x11\xe0", "old Microsoft Office document"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf", "7-Zip archive"),
    (b"{\\rtf", "RTF document"),
]
# How mail apps mark a forward: Gmail, Yahoo and Outlook use dashed lines, Apple Mail a
# "Begin forwarded message:" line, Outlook a line of underscores or just a "From:" line
# followed by "Sent:" (its HTML forwards use a drawn line, which leaves no text).
_FORWARD_MARKER = re.compile(
    r"-{2,}\s*(forwarded message|original message|mensaje reenviado|mensaje original)\s*-{2,}"
    r"|^[ \t>]*(begin forwarded message|inicio del mensaje reenviado|mensaje reenviado)\s*:"
    r"|^[ \t]*_{10,}[ \t]*\n\s*(from|de)\s*:"
    r"|^[ \t>*]*(from|de)\s*:[^\n]*\n[ \t>*]*(sent|enviado|date|fecha)\s*:",
    re.IGNORECASE | re.MULTILINE,
)
_FORWARDED_FROM = re.compile(r"^\s*(?:from|de)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_AUTH_RESULT = re.compile(r"\b(spf|dkim|dmarc)=(\w+)", re.IGNORECASE)


def load_email(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)


def looks_forwarded(text: str) -> bool:
    return _FORWARD_MARKER.search(text) is not None


def real_file_type(head: bytes) -> str:
    for signature, name in _SIGNATURES:
        if head.startswith(signature):
            return name
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP picture"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "WAV audio"
    if head[4:8] == b"ftyp":  # Apple and MP4-style files: the brand says which kind
        brand = head[8:12]
        if brand in _HEIC_BRANDS:
            return "HEIC picture"
        if brand in {b"M4A ", b"M4B "}:
            return "M4A audio"
        return "MP4 or MOV video"
    if head.startswith(b"OggS"):
        return "Ogg audio"
    if head.startswith(b"caff"):
        return "CAF audio"
    if head.startswith(b"#!AMR"):
        return "AMR audio"
    if head.startswith(b"ID3"):
        return "MP3 audio"
    if head.lstrip().lower().startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "web page or script (HTML/SVG)"
    return "unknown"


def body_and_links(msg: EmailMessage) -> tuple[str, list[Link]]:
    """The message text a person would read, plus every link in it.

    HTML is preferred over plain text because that's where scams hide real link
    destinations behind innocent-looking text.
    """
    html_part = msg.get_body(preferencelist=("html",))
    if html_part is not None:
        return read_html(html_part.get_content())
    plain_part = msg.get_body(preferencelist=("plain",))
    text = plain_part.get_content() if plain_part is not None else ""
    return text, find_links(text)


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def attachments(msg: EmailMessage) -> list[dict]:
    found = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""  # raw bytes only; nothing is opened
        found.append({
            "name": part.get_filename() or "(no name)",
            "claimed_type": part.get_content_type(),
            "real_type_from_first_bytes": real_file_type(payload[:32]),
            "size_bytes": len(payload),
            "sha256_fingerprint": hashlib.sha256(payload).hexdigest(),
        })
    return found


def email_facts(msg: EmailMessage, body_text: str) -> dict:
    """Sender details, authentication, forwarding, and attachments, with warning flags."""
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to = [addr for _, addr in getaddresses([str(msg.get("Reply-To", ""))]) if addr]
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    from_domain = _domain(from_addr)

    flags = []
    if any(_domain(addr) != from_domain for addr in reply_to):
        flags.append("replies_go_to_a_different_domain_than_the_sender")
    if return_path and _domain(return_path) != from_domain:
        flags.append("return_path_differs_from_sender (weak sign: bulk mailers do this too)")
    if "@" in from_name and from_addr.lower() not in from_name.lower():
        flags.append("display_name_shows_a_different_email_address")

    # Only the topmost Authentication-Results header was added by the receiving
    # mail server; lower ones could have been written by the sender.
    auth = {}
    auth_headers = msg.get_all("Authentication-Results") or []
    if auth_headers:
        auth = {k.lower(): v.lower() for k, v in _AUTH_RESULT.findall(str(auth_headers[0]))}

    forwarded = None
    marker = _FORWARD_MARKER.search(body_text)
    if marker:
        original = _FORWARDED_FROM.search(body_text, marker.end())
        forwarded = {
            "note": "This email was forwarded. The outer sender is the person who forwarded it.",
            "original_sender_as_written": original.group(1).strip() if original else "(not found)",
            "caution": "The original sender line is plain text in the body and cannot be verified.",
        }

    files = attachments(msg)
    for f in files:
        claimed_picture = f["claimed_type"].startswith("image/")
        if f["real_type_from_first_bytes"] in {"Windows program", "Linux program"}:
            flags.append(f"attachment_{f['name']}_is_really_a_program")
        elif claimed_picture and "picture" not in f["real_type_from_first_bytes"]:
            flags.append(f"attachment_{f['name']}_claims_to_be_a_picture_but_is_not")

    return {
        "from_name": from_name,
        "from_address": from_addr,
        "reply_to": reply_to,
        "return_path": return_path,
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "authentication": auth or "not available (normal for forwarded emails)",
        "forwarded": forwarded,
        "attachments": files,
        "warning_flags": flags,
    }
