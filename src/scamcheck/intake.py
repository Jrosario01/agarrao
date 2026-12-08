"""Turn the file being checked into evidence for the agent.

Everything stays in memory. Nothing from the message is written anywhere (rule 6).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import getaddresses
from pathlib import Path

from .emailparse import attachments, body_and_links, load_email, real_file_type
from .images import NotAPicture, clean_copy
from .links import Link, find_links
from .phones import find_phones

PICTURE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MAX_TEXT_CHARS = 30_000  # very long messages are cut, to cap the cost of one check
MAX_EMAIL_PICTURES = 10


@dataclass
class Evidence:
    kind: str  # "email", "text", or "screenshot"
    source_name: str
    text: str = ""
    pictures: list[bytes] = field(default_factory=list)  # clean PNG copies only
    links: list[Link] = field(default_factory=list)
    email: EmailMessage | None = None
    notes: list[str] = field(default_factory=list)
    # What the message contains, so lookups to outside services accept only these
    # (a scam can't trick the agent into sending anything else out).
    known_hosts: set[str] = field(default_factory=set)
    known_phones: set[str] = field(default_factory=set)  # standard form, e.g. +18095550147
    known_emails: set[str] = field(default_factory=set)
    known_fingerprints: set[str] = field(default_factory=set)
    # The recipient's own addresses: never sent to any outside service.
    # (M4: the family's approved sender addresses get added here too.)
    private_emails: set[str] = field(default_factory=set)
    # Sources whose terms require a credit line in the reply (e.g. Google Safe Browsing).
    credits: set[str] = field(default_factory=set)
    # Web searches made for this check (capped), and their cost from Exa's free credit.
    web_searches: int = 0
    # M2: links reached through the message's own links (redirects, form targets), the
    # sealed browser's visits, and landing-page screenshots for the owner's report.
    derived_links: list[str] = field(default_factory=list)
    visits: int = 0
    expands: int = 0
    page_screenshots: list[bytes] = field(default_factory=list)
    search_cost: float = 0.0

    def remember_links(self, links: list[Link]) -> None:
        self.known_hosts.update(link.host for link in links)

    def remember_text(self, text: str) -> None:
        """Note every link, phone number, and email address written in some text."""
        self.remember_links(find_links(text))
        self.known_phones.update(find_phones(text))
        for address in _EMAIL_ADDRESS.findall(text):
            self._remember_email(address)

    def _remember_email(self, address: str) -> None:
        address = address.strip().lower()
        if "@" in address and address not in self.private_emails:
            self.known_emails.add(address)
            self.known_hosts.add(address.rsplit("@", 1)[1])


_EMAIL_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_SENDER_HEADERS = ("From", "Reply-To", "Return-Path", "Sender")
_RECIPIENT_HEADERS = ("To", "Cc", "Bcc", "Delivered-To", "X-Original-To")


class CannotCheck(ValueError):
    pass


def _cap(evidence: Evidence) -> None:
    if len(evidence.text) > MAX_TEXT_CHARS:
        evidence.text = evidence.text[:MAX_TEXT_CHARS]
        evidence.notes.append(f"The message was cut to its first {MAX_TEXT_CHARS} characters.")


def _email_pictures(msg: EmailMessage) -> list[bytes]:
    """Clean copies of the pictures inside an email, judged by their contents (rule 4).

    Used only to read QR codes; the pictures themselves aren't shown to the agent.
    """
    pictures = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes) or not real_file_type(payload[:32]).endswith(" picture"):
            continue
        try:
            pictures.append(clean_copy(payload))
        except NotAPicture:
            continue  # claimed to be a picture but isn't: parse_email reports it
        if len(pictures) == MAX_EMAIL_PICTURES:
            break
    return pictures


def _remember_email_contents(evidence: Evidence, msg: EmailMessage) -> None:
    for header in _RECIPIENT_HEADERS:  # first, so they're never treated as lookup-able
        for _, address in getaddresses(msg.get_all(header, [])):
            if "@" in address:
                evidence.private_emails.add(address.strip().lower())
    for header in _SENDER_HEADERS:
        for _, address in getaddresses(msg.get_all(header, [])):
            evidence._remember_email(address)
    evidence.remember_links(evidence.links)
    evidence.remember_text(evidence.text)
    evidence.known_fingerprints.update(item["sha256_fingerprint"] for item in attachments(msg))


def load(path: Path) -> Evidence:
    if not path.is_file():
        raise CannotCheck(f"No file at {path}")
    raw = path.read_bytes()
    suffix = path.suffix.lower()

    if suffix in PICTURE_SUFFIXES:
        try:
            picture = clean_copy(raw)
        except NotAPicture as error:
            raise CannotCheck(f"{path.name} is not a picture that can be checked: {error}") from None
        return Evidence(kind="screenshot", source_name=path.name, pictures=[picture])

    if suffix == ".eml":
        msg = load_email(raw)
        text, links = body_and_links(msg)
        evidence = Evidence(kind="email", source_name=path.name, text=text, links=links, email=msg,
                            pictures=_email_pictures(msg))
        _remember_email_contents(evidence, msg)
        if evidence.pictures:
            evidence.notes.append(
                f"The email contains {len(evidence.pictures)} picture(s). They aren't shown to "
                "you, but decode_qr can read any QR codes in them."
            )
        _cap(evidence)
        return evidence

    text = raw.decode("utf-8", errors="replace")
    evidence = Evidence(kind="text", source_name=path.name, text=text, links=find_links(text))
    _cap(evidence)
    evidence.remember_text(evidence.text)
    return evidence
