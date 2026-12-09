"""The verdict records (SQLite): what was checked, for whom, the result and the cost.

Holds no message content (rule 6, plan section 6): no subjects, no text, no addresses.
Just Gmail's number for the message, the family member's name from the list, times, the
verdict, the domains checked, and the cost. Lives outside the project folder:
~/.local/share/scamcheck/records.db (or SCAMCHECK_RECORDS_DB).
"""

from __future__ import annotations

import os
import sqlite3
import time
from datetime import date, datetime
from pathlib import Path

DEFAULT_PATH = Path.home() / ".local" / "share" / "scamcheck" / "records.db"
# Statuses that count toward the daily limits. "replying": checked, the answer not sent yet.
CHECKED = ("checking", "replying", "answered", "failed")
SENT_IDS_KEPT_DAYS = 180

_SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    key TEXT PRIMARY KEY,        -- Gmail's number for the message (not content)
    member TEXT NOT NULL,        -- the family member's name from the list
    day TEXT NOT NULL,           -- local date it was first seen, for the daily limits
    received REAL NOT NULL,
    status TEXT NOT NULL,        -- new, checking, replying, answered, failed, notice
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt REAL,
    last_error TEXT,             -- an error type only, e.g. TimeoutError
    answered REAL,
    verdict TEXT,
    confidence TEXT,
    domains TEXT,
    cost REAL,
    late INTEGER,
    credits TEXT,                -- credit lines a source requires, by name (e.g. google_safe_browsing)
    kind TEXT,                   -- M6, from fixed lists only: the kind of scam; for a reply, what
    asks_for TEXT,               --   they said they did. What the message asked for. The company
    brand TEXT,                  --   it pretended to be (verified brand list names only).
    about TEXT                   -- for a reply: the key of the check it answers, if known
);
CREATE TABLE IF NOT EXISTS sent (
    message_id TEXT PRIMARY KEY, -- the checker's replies and the family messages it handled,
                                 -- so a reply in the same conversation is recognised
    at REAL NOT NULL,
    key TEXT                     -- which message (check) it belongs to
);
CREATE TABLE IF NOT EXISTS owner_sent (
    message_id TEXT PRIMARY KEY, -- the checker's emails to the owner, so a reply to one is
    at REAL NOT NULL,            -- recognised as the owner's feedback (M6)
    key TEXT                     -- the check it's about (guardian alerts), or NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    day TEXT NOT NULL, kind TEXT NOT NULL, about TEXT NOT NULL,
    PRIMARY KEY (day, kind, about)
);
"""


def records_path() -> Path:
    return Path(os.environ.get("SCAMCHECK_RECORDS_DB") or DEFAULT_PATH)


def today() -> str:
    return date.today().isoformat()


class Records:
    def __init__(self, path: Path | None = None):
        path = path or records_path()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(_SCHEMA)
        for table, added in (("messages", ("credits", "kind", "asks_for", "brand", "about")), ("sent", ("key",))):
            columns = {row[1] for row in self.db.execute(f"PRAGMA table_info({table})")}
            for column in added:
                if column not in columns:  # records made before this column existed
                    self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
        path.chmod(0o600)

    def get(self, key: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM messages WHERE key = ?", (key,)).fetchone()

    def add(self, key: str, member: str, received: float) -> sqlite3.Row:
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO messages (key, member, day, received, status) "
                            "VALUES (?, ?, ?, ?, 'new')", (key, member, today(), received))
        return self.get(key)

    def start_attempt(self, key: str) -> None:
        with self.db:
            self.db.execute("UPDATE messages SET status = 'checking', attempts = attempts + 1, "
                            "last_attempt = ? WHERE key = ?", (time.time(), key))

    def attempt_failed(self, key: str, error_type: str) -> None:
        with self.db:
            self.db.execute("UPDATE messages SET last_error = ? WHERE key = ?", (error_type[:80], key))

    def finish(self, key: str, status: str) -> None:
        with self.db:
            self.db.execute("UPDATE messages SET status = ?, answered = ? WHERE key = ?",
                            (status, time.time(), key))

    def checked(self, key: str, *, verdict: str, confidence: str, domains: list[str], cost: float | None,
                late: bool, credits: set[str], kind: str = "", asks_for: list[str] = (), brand: str = "") -> None:
        """The check is done and paid for: recorded before the answer is sent, so a failed
        send never leads to paying for the same check again. kind, asks_for and brand come
        from fixed lists only (verdict.owner_facts)."""
        with self.db:
            self.db.execute(
                "UPDATE messages SET status = 'replying', verdict = ?, confidence = ?, domains = ?, "
                "cost = ?, late = ?, credits = ?, kind = ?, asks_for = ?, brand = ? WHERE key = ?",
                (verdict, confidence, " ".join(sorted(domains)), cost, int(late), ",".join(sorted(credits)),
                 kind, ",".join(asks_for), brand, key))

    def reply_read(self, key: str, *, did: list[str], about: str | None, cost: float | None) -> None:
        """A reply was read (M6): what they said they did, from the fixed menu only. Saved before
        anything is sent, so a failed send never pays for reading it again."""
        with self.db:
            self.db.execute("UPDATE messages SET status = 'reply_read', kind = ?, about = ?, cost = ? WHERE key = ?",
                            (",".join(did), about, cost, key))

    def replies_today(self, member: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM messages WHERE day = ? AND member = ? "
                               "AND status IN ('reply_read', 'replied')", (today(), member)).fetchone()[0]

    def number(self, key: str) -> int | None:
        """The check's short number for the owner ("check 27")."""
        row = self.db.execute("SELECT rowid FROM messages WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def between(self, start: datetime, end: datetime) -> list[sqlite3.Row]:
        return self.db.execute("SELECT rowid AS number, * FROM messages WHERE received >= ? AND received < ? "
                               "ORDER BY received", (start.timestamp(), end.timestamp())).fetchall()

    def notes_today(self, member: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM messages WHERE day = ? AND member = ? AND status = 'notice'",
                               (today(), member)).fetchone()[0]

    def add_sent(self, message_id: str, key: str = "") -> None:
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO sent (message_id, at) VALUES (?, ?)", (message_id, time.time()))
            if key:
                self.db.execute("UPDATE sent SET key = ? WHERE message_id = ? AND key IS NULL", (key, message_id))
            self.db.execute("DELETE FROM sent WHERE at < ?", (time.time() - SENT_IDS_KEPT_DAYS * 86400,))

    def is_ours(self, message_id: str) -> bool:
        return self.db.execute("SELECT 1 FROM sent WHERE message_id = ?", (message_id,)).fetchone() is not None

    def add_owner_sent(self, message_id: str, key: str = "") -> None:
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO owner_sent (message_id, at, key) VALUES (?, ?, ?)",
                            (message_id, time.time(), key or None))
            self.db.execute("DELETE FROM owner_sent WHERE at < ?", (time.time() - SENT_IDS_KEPT_DAYS * 86400,))

    def owner_email(self, message_ids: list[str]) -> tuple[bool, str | None]:
        """(is it a reply to one of our emails to the owner, the check that email was about)."""
        found = False
        for message_id in message_ids:
            row = self.db.execute("SELECT key FROM owner_sent WHERE message_id = ?", (message_id,)).fetchone()
            if row is not None:
                if row[0]:
                    return True, row[0]
                found = True
        return found, None

    def key_by_number(self, number: int) -> str | None:
        """A finished check's key from its number; None if there's no such check."""
        row = self.db.execute("SELECT key FROM messages WHERE rowid = ? AND verdict IS NOT NULL", (number,)).fetchone()
        return row[0] if row else None

    def key_for(self, message_ids: list[str]) -> str | None:
        """The check a reply belongs to: the first of its referenced emails that we know."""
        for message_id in message_ids:
            row = self.db.execute("SELECT key FROM sent WHERE message_id = ? AND key IS NOT NULL",
                                  (message_id,)).fetchone()
            if row:
                return row[0]
        return None

    def first_time(self, day: str, kind: str, about: str = "") -> bool:
        """True the first time this (day, kind) is marked; e.g. the weekly summary for a week."""
        with self.db:
            cursor = self.db.execute("INSERT OR IGNORE INTO alerts (day, kind, about) VALUES (?, ?, ?)",
                                     (day, kind, about))
        return cursor.rowcount == 1

    def forget(self, day: str, kind: str, about: str = "") -> None:
        with self.db:
            self.db.execute("DELETE FROM alerts WHERE day = ? AND kind = ? AND about = ?", (day, kind, about))

    def checks_today(self, member: str | None = None) -> int:
        marks = ",".join("?" * len(CHECKED))
        sql = f"SELECT COUNT(*) FROM messages WHERE day = ? AND status IN ({marks})"
        args: list = [today(), *CHECKED]
        if member is not None:
            sql += " AND member = ?"
            args.append(member)
        return self.db.execute(sql, args).fetchone()[0]

    def first_alert_today(self, kind: str, about: str = "") -> bool:
        """True the first time this alert is raised today (and remembers it)."""
        with self.db:
            cursor = self.db.execute("INSERT OR IGNORE INTO alerts (day, kind, about) VALUES (?, ?, ?)",
                                     (today(), kind, about))
        return cursor.rowcount == 1

    def forget_alert(self, kind: str, about: str = "") -> None:
        """The alert couldn't be sent: allow it again."""
        with self.db:
            self.db.execute("DELETE FROM alerts WHERE day = ? AND kind = ? AND about = ?", (today(), kind, about))

    def recent(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM messages ORDER BY received DESC LIMIT ?", (limit,)).fetchall()

    def cost_since(self, since: datetime) -> float:
        row = self.db.execute("SELECT COALESCE(SUM(cost), 0) FROM messages WHERE received >= ?",
                              (since.timestamp(),)).fetchone()
        return float(row[0])
