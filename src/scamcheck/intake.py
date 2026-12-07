"""Turn the file being checked into evidence for the agent.

Everything stays in memory. Nothing from the message is written anywhere (rule 6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path

from .emailparse import body_and_links, load_email
from .images import NotAPicture, clean_copy
from .links import Link, find_links

PICTURE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
MAX_TEXT_CHARS = 30_000  # very long messages are cut, to cap the cost of one check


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
        evidence = Evidence(kind="email", source_name=path.name, text=text, links=links, email=msg)
        _cap(evidence)
        return evidence

    text = raw.decode("utf-8", errors="replace")
    evidence = Evidence(kind="text", source_name=path.name, text=text, links=find_links(text))
    _cap(evidence)
    return evidence
