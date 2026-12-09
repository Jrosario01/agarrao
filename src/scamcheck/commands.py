"""Adding and removing people from the owner's phone, by email (M4).

The owner emails the checker with the instruction in the subject line:

    add maria@example.com es Maria     (es = Spanish, en = English; the name is optional)
    remove maria@example.com
    list
    help
    wrong 27 why it was wrong        (M6: correct an answer; replying to its alert works too)
    forget 27                        (undo that correction)
    corrections                      (list them)

Only the owner's own address counts (OWNER_ALERT_ADDRESS in .env), and only when Gmail's
sender check passes, so nobody can add themselves by faking the owner's address. The
Google script (always on) reads the same emails, keeps its own copy of the list, and
replies to the owner; the checker on this computer updates the family list file when it
wakes. Both follow exactly the same rules (a test runs the script's copy too). The
corrections (wrong, forget, corrections) are the checker's alone: the script stays quiet
and the checker replies when it's on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.message import EmailMessage

from .family import ADDRESS, DEFAULT_DAILY_LIMIT, Member
from .incoming import _single_sender, is_automatic, sender_verified

KEYWORDS = ("add", "remove", "list", "help", "wrong", "forget", "corrections")
CHECKER_ONLY = {"wrong", "forget", "corrections"}
_NUMBER = re.compile(r"#?([0-9]{1,9})")
# A reply to one of the checker's emails to the owner: "Re: Scam checker: ..." (any language's "Re:").
_REPLY_TO_CHECKER = re.compile(r"^\s*(?:(?:re|aw|sv|rv|res|r|antw|odp)\s*:\s*)+scam checker:", re.IGNORECASE)
# A name starts with a letter; then letters, digits, spaces, . ' - (40 characters at most).
_NAME = re.compile(r"[^\W\d_](?:[^\W_]|[ .'\-]){0,39}")


class CommandError(ValueError):
    pass


@dataclass(frozen=True)
class Command:
    action: str  # add, remove, list, help
    address: str = ""
    language: str = ""
    name: str = ""
    number: int = 0  # wrong, forget: the check's number
    text: str = ""  # wrong: why (may also be in the email's body)


def parse(subject: str) -> Command:
    """Raises CommandError if the subject starts like a command but can't be read."""
    words = subject.split()
    action = words[0].lower() if words else ""
    if action in {"list", "help", "corrections"}:
        if len(words) != 1:
            raise CommandError(action)
        return Command(action)
    if action in {"wrong", "forget"}:
        number = _NUMBER.fullmatch(words[1]) if len(words) > 1 else None
        if number is None or (action == "forget" and len(words) != 2):
            raise CommandError("number")
        return Command(action, number=int(number.group(1)), text=" ".join(words[2:]))
    address = words[1].lower() if len(words) > 1 else ""
    if action not in {"add", "remove"} or not ADDRESS.fullmatch(address):
        raise CommandError("address")
    if action == "remove":
        if len(words) != 2:
            raise CommandError("remove")
        return Command("remove", address)
    language = words[2].lower() if len(words) > 2 else ""
    if language not in {"en", "es"}:
        raise CommandError("language")
    name = " ".join(words[3:]) or address.split("@")[0]
    if not _NAME.fullmatch(name):
        raise CommandError("name")
    return Command("add", address, language, name)


def from_owner(msg: EmailMessage, owner_address: str) -> bool:
    """The owner's own address, passing Gmail's sender check, and not an automatic email."""
    if not owner_address:
        return False
    try:
        if _single_sender(msg) != owner_address.lower() or is_automatic(msg):
            return False
    except Exception:
        return False
    return sender_verified(msg, owner_address.lower())


def owner_command(msg: EmailMessage, owner_address: str) -> Command | CommandError | None:
    """None: not a command from the owner (handle it like any other email)."""
    subject = str(msg.get("Subject", "")).strip()
    first = subject.split()[0].lower() if subject.split() else ""
    if first not in KEYWORDS or not from_owner(msg, owner_address):
        return None
    try:
        return parse(subject)
    except CommandError as error:
        return error


def replies_to_checker(msg: EmailMessage) -> bool:
    """By its subject: "Re: Scam checker: ..." (also replies to the Google script's emails)."""
    return bool(_REPLY_TO_CHECKER.match(str(msg.get("Subject", ""))))


def apply(family: dict[str, Member], command: Command) -> dict[str, Member]:
    """The family list after an add or remove (unchanged for list and help)."""
    updated = dict(family)
    if command.action == "add":
        limit = next((m.daily_limit for m in family.values() if m.name == command.name), DEFAULT_DAILY_LIMIT)
        updated[command.address] = Member(command.name, command.language, limit)
    elif command.action == "remove":
        updated.pop(command.address, None)
    return updated
