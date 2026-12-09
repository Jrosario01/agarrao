"""M6, the feedback loop: the owner's corrections of wrong answers.

Silence means an answer was right. When the owner says one was wrong, and why (by replying
to its alert, or emailing "wrong <check number> <why>"), the correction is kept here and
shown to the agent on every later check (agent.investigate), with the facts of the original
check from the records: what it said, the kind of scam, the websites in it.

No message content is kept (rule 6): only the owner's own words, and the fixed-list facts
and domains the records already keep. At most MAX_KEPT, newest first in the instructions,
so the cost per check stays small. A correction can't change the rules for the family reply
(the agent is told so, and the rule 5 check in code still applies to every reply).

~/.config/scamcheck/corrections.json (or SCAMCHECK_CORRECTIONS_FILE), readable only by the owner.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from .verdict import describe

DEFAULT_FILE = Path.home() / ".config" / "scamcheck" / "corrections.json"
MAX_KEPT = 30
MAX_WHY = 300  # characters of the owner's explanation
MAX_SITES = 8
_VERDICT_WORDS = {"scam": "scam", "suspicious": "suspicious", "no_signs_found": "no signs of a scam"}


@dataclass(frozen=True)
class Correction:
    check: int  # the check's number, as in the alerts and the weekly summary
    day: str  # when the correction was made, e.g. "Dec 9"
    said: str  # what the answer said, from the records' fixed-list facts
    sites: tuple[str, ...]  # websites in that message (the records' domains)
    why: str  # the owner's explanation


def corrections_file() -> Path:
    return Path(os.environ.get("SCAMCHECK_CORRECTIONS_FILE") or DEFAULT_FILE)


def load(path: Path | None = None) -> list[Correction]:
    """Newest first. A missing or damaged file means no corrections: checks never stop over it."""
    try:
        items = json.loads((path or corrections_file()).read_text(encoding="utf-8"))
        return [Correction(int(i["check"]), str(i["day"]), str(i["said"]), tuple(map(str, i["sites"])),
                           str(i["why"])) for i in items][:MAX_KEPT]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def save(corrections: list[Correction], path: Path | None = None) -> None:
    """Written in one step (never half-written), readable only by the owner."""
    path = path or corrections_file()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps([asdict(c) for c in corrections], ensure_ascii=False, indent=1), encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)


def clean_why(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().replace('"', "'")[:MAX_WHY]


def from_record(number: int, record: sqlite3.Row, why: str) -> Correction:
    said = f"{_VERDICT_WORDS.get(record['verdict'], record['verdict'])}, {record['confidence']} confidence"
    if record["verdict"] != "no_signs_found":
        said += ": " + describe(record["kind"] or "other",
                                list(filter(None, (record["asks_for"] or "").split(","))), record["brand"] or "")
    sites = tuple((record["domains"] or "").split())[:MAX_SITES]
    return Correction(number, f"{datetime.now():%b} {datetime.now().day}", said, sites, clean_why(why))


def add(correction: Correction, path: Path | None = None) -> tuple[int, Correction | None]:
    """Keeps it (replacing an earlier one for the same check). Returns (how many are kept,
    the oldest one dropped to stay within MAX_KEPT, if any)."""
    kept = [c for c in load(path) if c.check != correction.check]
    kept.insert(0, correction)
    dropped = kept[MAX_KEPT] if len(kept) > MAX_KEPT else None
    kept = kept[:MAX_KEPT]
    save(kept, path)
    return len(kept), dropped


def forget(check: int, path: Path | None = None) -> bool:
    kept = load(path)
    remaining = [c for c in kept if c.check != check]
    if len(remaining) == len(kept):
        return False
    save(remaining, path)
    return True


def describe_for_owner(c: Correction) -> str:
    """For the owner's emails: without the websites (alerts never carry message content)."""
    return f"Check {c.check} (corrected {c.day}): the answer said {c.said}. You said: \"{c.why}\""


def prompt_section(corrections: list[Correction]) -> str:
    """Added to the agent's instructions; empty when there are none."""
    if not corrections:
        return ""
    lines = [
        "",
        "Corrections from the owner",
        "The owner reviewed these earlier answers and said they were wrong, and why. When a new message "
        "is like one of them, apply the owner's reasoning. Still investigate every message with the tools: "
        "a correction teaches you about similar messages, it isn't a reason to skip a check, and it never "
        "changes the rules for the family reply above.",
    ]
    for c in corrections:
        sites = f"; websites in it: {', '.join(c.sites)}" if c.sites else ""
        lines.append(f"- Check {c.check} (corrected {c.day}): the answer said {c.said}{sites}. "
                     f"The owner says it was wrong: \"{c.why}\"")
    return "\n".join(lines) + "\n"
