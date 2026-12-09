"""M6, the owner's emails: the guardian alert, the "may have clicked" alert, and the weekly
summary. Built only from the records (names, times, verdicts, the fixed-list facts, costs),
never from message content (rule 6). The names are the ones on the owner's own list.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from datetime import datetime, timedelta

from .aftercare import ACTIONS, owner_summary, steps_reply
from .verdict import SCAM_KINDS, describe

SEND_WEEKDAY = 6  # Sunday
SEND_HOUR = 18  # 6 pm: the summary covers the week up to then
VERDICT_WORDS = {"scam": ("scam", "scams"), "suspicious": ("suspicious", "suspicious"),
                 "no_signs_found": ("no signs found", "no signs found")}


def when(timestamp: float, now: datetime | None = None) -> str:
    """"3:12 pm" today, otherwise "Mon 3:12 pm" (this computer's local time)."""
    moment = datetime.fromtimestamp(timestamp)
    text = moment.strftime("%I:%M %p").lstrip("0").lower()
    return text if moment.date() == (now or datetime.now()).date() else f"{moment:%a} {text}"


def _facts(record: sqlite3.Row) -> str:
    return describe(record["kind"] or "other", list(filter(None, (record["asks_for"] or "").split(","))),
                    record["brand"] or "")


def guardian_alert(record: sqlite3.Row, number: int | None, answered: float) -> tuple[str, str]:
    name = record["member"]
    arrived = when(record["received"])
    timing = (f"It arrived at {arrived} and was answered late, at {when(answered)} (the checker was off)."
              if record["late"] else f"It arrived at {arrived}.")
    body = (f"{name} was sent a scam ({record['confidence']} confidence). {timing}\n"
            f"Kind: {_facts(record)}.\n"
            f"{name} was told not to click, call, or reply, and to reply to the checker if they already "
            "did something.\n"
            f"Check {number}. If this answer was wrong, reply to this email and say why.")
    return f"{name} was sent a scam", body


def clicked_alert(name: str, actions: list[str], language: str, owner: str, *, about: sqlite3.Row | None,
                  about_number: int | None, steps_sent: bool) -> tuple[str, str]:
    did = owner_summary(actions)
    if about is not None and about["verdict"]:
        context = (f"{name} replied to the answer for check {about_number}, which arrived at "
                   f"{when(about['received'])} ({VERDICT_WORDS[about['verdict']][0]}): {_facts(about)}.")
    else:
        context = f"{name} replied to one of the checker's emails."
    sent = (f"{name} was sent these steps:\n\n{steps_reply(actions, language, owner)}" if steps_sent
            else f"The steps couldn't be emailed to {name}, so they haven't seen them yet.")
    body = (f"{context}\nFrom the reply, the checker thinks {name} may have {did}.\n"
            f"Call {name} now.\n\n{sent}\n\n"
            "Only the checker's own reading of the reply is included, never the reply itself.")
    return f"{name} may have {did}", body


def last_send_time(now: datetime) -> datetime:
    """The latest Sunday 6 pm that has already passed."""
    days_back = (now.weekday() - SEND_WEEKDAY) % 7
    sunday = (now - timedelta(days=days_back)).replace(hour=SEND_HOUR, minute=0, second=0, microsecond=0)
    return sunday if sunday <= now else sunday - timedelta(days=7)


def _counts(rows: list[sqlite3.Row]) -> str:
    counts = Counter(row["verdict"] for row in rows)
    parts = [f"{counts[v]} {VERDICT_WORDS[v][counts[v] != 1]}" for v in VERDICT_WORDS if counts[v]]
    return ", ".join(parts) or "none"


def weekly(rows: list[sqlite3.Row], end: datetime, *, month_cost: float, health: list[str] = (),
           corrections_in_use: int = 0) -> tuple[str, str]:
    start = end - timedelta(days=7)
    rows = [row for row in rows if row["member"] != "(owner)"]  # the owner's add/remove emails
    checks = [row for row in rows if row["verdict"]]
    lines = [f"The week from {start:%a %b %-d} to {end:%a %b %-d}, {end:%-I %p}.".replace("PM", "pm"), ""]

    if checks:
        lines.append(f"Checks: {len(checks)} ({_counts(checks)}).")
        for member in sorted({row["member"] for row in checks}):
            mine = [row for row in checks if row["member"] == member]
            lines.append(f"  {member}: {len(mine)} ({_counts(mine)})")
        scams = [row for row in checks if row["verdict"] == "scam"]
        kinds = Counter(SCAM_KINDS.get(row["kind"] or "other", "other") for row in scams)
        brands = Counter(row["brand"] for row in scams if row["brand"])
        if kinds:
            lines.append("Kinds of scam: " + ", ".join(f"{k} ({n})" for k, n in kinds.most_common()) + ".")
        if brands:
            lines.append("Pretended to be: " + ", ".join(f"{b} ({n})" for b, n in brands.most_common()) + ".")
    else:
        lines.append("No checks this week.")

    replies = [row for row in rows if row["status"] in ("reply_read", "replied")]
    clicked = [row for row in replies if set((row["kind"] or "").split(",")) & set(ACTIONS)]
    if clicked:
        lines.append("Replies saying they did something:")
        for row in clicked:
            actions = [a for a in ACTIONS if a in (row["kind"] or "").split(",")]
            lines.append(f"  {row['member']}, {when(row['received'], end)}: may have {owner_summary(actions)}")
    notes = sum(row["status"] == "notice" for row in rows)
    failed = sum(row["status"] == "failed" for row in rows)
    lines.append(f"Replies read: {len(replies)}. Fixed notes sent (unclear voice notes, empty emails, "
                 f"limits...): {notes}. Couldn't be checked or answered: {failed}.")

    cost = sum(row["cost"] or 0 for row in rows)  # checks, and the small reply reads
    average = f", ${sum(row['cost'] or 0 for row in checks) / len(checks):.3f} a check" if checks else ""
    lines += ["", f"Cost: ${cost:.2f} this week{average}. This month so far: ${month_cost:.2f}."]

    if checks:
        lines += ["", "Every check this week:"]
        for row in checks:
            verdict = VERDICT_WORDS[row["verdict"]][0]
            facts = f": {_facts(row)}" if row["verdict"] != "no_signs_found" else ""
            lines.append(f"  Check {row['number']}, {when(row['received'], end)}, {row['member']}: "
                         f"{verdict} ({row['confidence']}){facts}")
        lines += ["", "An answer was wrong? Email the checker with the subject: wrong <check number> <why>. "
                  "Silence means they were right."]
    lines.append(f"Your corrections in use: {corrections_in_use}" + (" (email \"corrections\" to see them)."
                                                                       if corrections_in_use else "."))
    if health:
        lines += ["", "The checker:", *(f"  {line}" for line in health)]
    return f"weekly summary (to {end:%a %b %-d})", "\n".join(lines)
