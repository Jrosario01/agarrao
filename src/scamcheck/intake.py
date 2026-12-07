"""Turn the file being checked into evidence for the agent.

Everything stays in memory. Nothing from the message is written anywhere (rule 6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path

from .emailparse import body_and_links, load_email, real_file_type
from .images import NotAPicture, clean_copy
from .links import Link, find_links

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
    return evidence
