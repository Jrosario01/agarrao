"""The approved senders list (M4): who may use the checker, in which language, how often.
Family and friends alike; "family" is just its name.

Normally kept up to date by email from the owner's phone (see commands.py). It can also be
edited by hand, but people added by hand don't get the Google script's instant "Got it".
Email addresses are personal details, so the list lives outside the project folder and is
never committed: ~/.config/scamcheck/family.csv (or the file named by SCAMCHECK_FAMILY_FILE).
One row per address; the same name on two rows means one person with two addresses, and
their daily limit covers both.

    email,name,language,daily_limit
    someone@example.com,Mami,es,
    other@example.org,Tío Juan,es,5

`language` is en or es. `daily_limit` is optional (default below).
"""

from __future__ import annotations

import csv
import io
import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_FILE = Path.home() / ".config" / "scamcheck" / "family.csv"
DEFAULT_DAILY_LIMIT = 10  # checks per person per day; worst case about $4 a day each
ADDRESS = re.compile(r"[^@\s,<>\"';]+@[^@\s,<>\"';]+\.[^@\s,<>\"';]+")
_HEADER = "email,name,language,daily_limit"


class FamilyListError(ValueError):
    pass


@dataclass(frozen=True)
class Member:
    name: str
    language: str
    daily_limit: int


def family_file() -> Path:
    return Path(os.environ.get("SCAMCHECK_FAMILY_FILE") or DEFAULT_FILE)


def parse(text: str) -> dict[str, Member]:
    """Address (lowercase) -> member. Raises FamilyListError on any mistake, so a typo
    never quietly locks someone out or lets someone in."""
    rows = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    reader = csv.DictReader(rows)
    if reader.fieldnames is None or not {"email", "name", "language"} <= {f.strip() for f in reader.fieldnames}:
        raise FamilyListError("The first line must be: email,name,language,daily_limit")
    members: dict[str, Member] = {}
    limits: dict[str, int] = {}
    for number, row in enumerate(reader, 2):
        row = {(k or "").strip(): (v or "").strip() for k, v in row.items()}
        address, name, language = row["email"].lower(), row["name"], row["language"].lower()
        if not ADDRESS.fullmatch(address):
            raise FamilyListError(f"Line {number}: not an email address.")
        if not name:
            raise FamilyListError(f"Line {number}: the name is missing.")
        if language not in {"en", "es"}:
            raise FamilyListError(f"Line {number}: language must be en or es.")
        if address in members:
            raise FamilyListError(f"Line {number}: that address is listed twice.")
        limit_text = row.get("daily_limit", "")
        if limit_text and not limit_text.isdigit():
            raise FamilyListError(f"Line {number}: daily_limit must be a whole number.")
        limit = int(limit_text) if limit_text else limits.get(name, DEFAULT_DAILY_LIMIT)
        if name in limits and limit_text and limits[name] != limit:
            raise FamilyListError(f"Line {number}: {name} has two different daily limits.")
        limits[name] = limit
        members[address] = Member(name=name, language=language, daily_limit=limit)
    return {address: Member(m.name, m.language, limits[m.name]) for address, m in members.items()}


def load(path: Path | None = None) -> dict[str, Member]:
    """No file yet means no one on the list yet."""
    path = path or family_file()
    try:
        return parse(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def render(family: dict[str, Member]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(_HEADER.split(","))
    for address in sorted(family):
        member = family[address]
        limit = "" if member.daily_limit == DEFAULT_DAILY_LIMIT else str(member.daily_limit)
        writer.writerow([address, member.name, member.language, limit])
    return out.getvalue()


def save(family: dict[str, Member], path: Path | None = None) -> None:
    """Write the list in one step (never half-written), readable only by the owner."""
    path = path or family_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(render(family), encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)
