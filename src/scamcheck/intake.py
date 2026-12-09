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
from .images import CleanPicture, NotAPicture, PictureBoxUnavailable, clean_many, clean_one
from .links import Link, find_links
from .phones import find_phones

PICTURE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MAX_TEXT_CHARS = 30_000  # very long messages are cut, to cap the cost of one check
MAX_EMAIL_PICTURES = 10
PICTURE_BOX_MISSING = ("The picture checker isn't available. Is Docker running? Build it with: "
                       "docker build -t scamcheck-pictures:1 sandbox/pictures")


@dataclass
class Evidence:
    kind: str  # "email", "text", or "screenshot"
    source_name: str
    text: str = ""
    pictures: list[bytes] = field(default_factory=list)  # clean PNG copies only
    picture_codes: list[list[dict]] = field(default_factory=list)  # QR codes per picture, read in the box
    links: list[Link] = field(default_factory=list)
    email: EmailMessage | None = None
    notes: list[str] = field(default_factory=list)
    # What the message contains, so lookups to outside services accept only these
    # (a scam can't trick the agent into sending anything else out).
    known_hosts: set[str] = field(default_factory=set)
    known_phones: set[str] = field(default_factory=set)  # standard form, e.g. +18095550147
    known_emails: set[str] = field(default_factory=set)
    known_fingerprints: set[str] = field(default_factory=set)
    # The recipient's own addresses: never sent to any outside service. For emailed
    # checks (M4), every address on the family list and the checker's own address too.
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


def _email_pictures(msg: EmailMessage) -> list[CleanPicture]:
    """Clean copies of the pictures inside an email, judged by their contents (rule 4).

    Used only to read QR codes; the pictures themselves aren't shown to the agent. All of
    them go through the sealed picture box in one run.
    """
    candidates = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes) and real_file_type(payload[:32]).endswith(" picture"):
            candidates.append(payload)
        if len(candidates) == MAX_EMAIL_PICTURES:
            break
    # Claimed to be a picture but isn't: skipped here, parse_email reports it.
    return [result for result in clean_many(candidates, read_codes=True) if isinstance(result, CleanPicture)]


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


def from_email(msg: EmailMessage, source_name: str, *, private_emails: set[str] = frozenset()) -> Evidence:
    """Evidence from one email. Its pictures are only read for QR codes; if the picture box
    isn't available, the check goes on without them (with a note for the agent)."""
    text, links = body_and_links(msg)
    evidence = Evidence(kind="email", source_name=source_name, text=text, links=links, email=msg,
                        private_emails=set(private_emails))
    try:
        found = _email_pictures(msg)
    except PictureBoxUnavailable:
        found = []
        evidence.notes.append("The pictures inside this email couldn't be checked for QR codes "
                              "(the picture checker isn't available).")
    evidence.pictures = [picture.png for picture in found]
    evidence.picture_codes = [picture.codes for picture in found]
    _remember_email_contents(evidence, msg)
    if evidence.pictures:
        evidence.notes.append(
            f"The email contains {len(evidence.pictures)} picture(s). They aren't shown to "
            "you, but decode_qr can read any QR codes in them."
        )
    _cap(evidence)
    return evidence


def from_screenshots(raws: list[bytes], source_name: str, *, words: str = "",
                     private_emails: set[str] = frozenset()) -> Evidence:
    """Evidence from emailed screenshots, plus any words written in the same email.

    Raises PictureBoxUnavailable if the picture box can't run (try again later), and
    CannotCheck if none of the files is a picture that can be read.
    """
    results = clean_many(raws, read_codes=True)
    pictures = [result for result in results if isinstance(result, CleanPicture)]
    if not pictures:
        raise CannotCheck("none of the attached files is a picture that can be read")
    evidence = Evidence(kind="screenshot", source_name=source_name, text=words.strip(),
                        pictures=[picture.png for picture in pictures],
                        picture_codes=[picture.codes for picture in pictures],
                        private_emails=set(private_emails))
    if len(pictures) < len(raws):
        evidence.notes.append(f"{len(raws) - len(pictures)} of the attached files weren't pictures "
                              "that could be read, so they were left out.")
    _cap(evidence)
    evidence.remember_text(evidence.text)
    return evidence


def load(path: Path) -> Evidence:
    if not path.is_file():
        raise CannotCheck(f"No file at {path}")
    raw = path.read_bytes()
    suffix = path.suffix.lower()

    if suffix in PICTURE_SUFFIXES:
        try:
            picture = clean_one(raw, read_codes=True)
        except NotAPicture as error:
            raise CannotCheck(f"{path.name} is not a picture that can be checked: {error}") from None
        except PictureBoxUnavailable:
            raise CannotCheck(PICTURE_BOX_MISSING) from None
        return Evidence(kind="screenshot", source_name=path.name, pictures=[picture.png],
                        picture_codes=[picture.codes])

    if suffix == ".eml":
        return from_email(load_email(raw), path.name)

    text = raw.decode("utf-8", errors="replace")
    evidence = Evidence(kind="text", source_name=path.name, text=text, links=find_links(text))
    _cap(evidence)
    evidence.remember_text(evidence.text)
    return evidence
