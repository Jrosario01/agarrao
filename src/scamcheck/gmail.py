"""The checker's own Gmail inbox: read what's waiting, send replies, delete for good.

Signs in with an app password (a separate password just for this program, which the owner
can cancel at any time). This account is used for nothing else, so the program keeps it
empty: each message is deleted for good once it's answered or ignored, and so are sent
replies (rule 6). Deleting for good in Gmail takes two steps: move to Trash, then delete
from Trash.

This computer only talks to Gmail's own servers here, never to anything named in a message.
"""

from __future__ import annotations

import imaplib
import re
import smtplib
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage

IMAP_HOST, IMAP_PORT = "imap.gmail.com", 993
MAX_PER_LOOK = 200  # messages looked at per pass, so a flood of junk can't swamp the program
SMTP_HOST, SMTP_PORT = "smtp.gmail.com", 465
TIMEOUT_S = 60  # a connection left dead by sleep is noticed within a minute
TIDY_AFTER_S = 60  # sent copies are deleted once they're this old

_LIST_LINE = re.compile(rb'\((?P<flags>[^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) (?P<name>.+)$')
_FETCH_FIELDS = {
    "uid": re.compile(rb"\bUID (\d+)"),
    "key": re.compile(rb"\bX-GM-MSGID (\d+)"),
    "size": re.compile(rb"\bRFC822\.SIZE (\d+)"),
}

# Network or server trouble: the program reconnects and tries again later.
CONNECTION_ERRORS = (OSError, imaplib.IMAP4.error, EOFError)


class MailboxSetupError(RuntimeError):
    """Something in the account needs fixing by the owner (sign-in, missing folders)."""


class MessageUnreadable(RuntimeError):
    """Gmail wouldn't hand over this one message. A problem with the message, not the connection."""


@dataclass
class Waiting:
    uid: bytes
    key: str  # Gmail's permanent number for the message
    received: float  # when Gmail received it (seconds since 1970)
    size: int
    folder: str = "INBOX"


def quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def special_folders(list_lines: list[bytes]) -> dict[str, str]:
    """{'\\Trash': '[Gmail]/Trash', '\\Sent': '[Gmail]/Sent Mail', ...} from a LIST answer.
    Found by their role, so it works whatever language the account is set to."""
    found = {}
    for line in list_lines:
        match = _LIST_LINE.match(line or b"")
        if not match:
            continue
        name = match["name"].decode("utf-8", "replace")
        if name.startswith('"') and name.endswith('"'):
            name = re.sub(r"\\(.)", r"\1", name[1:-1])
        for flag in match["flags"].decode().split():
            if flag in {"\\Trash", "\\Sent", "\\All", "\\Junk"}:
                found[flag] = name
    return found


def parse_fetch_line(line: bytes) -> Waiting | None:
    values = {name: pattern.search(line) for name, pattern in _FETCH_FIELDS.items()}
    when = imaplib.Internaldate2tuple(line)
    if any(value is None for value in values.values()) or when is None:
        return None
    return Waiting(uid=values["uid"].group(1), key=values["key"].group(1).decode(),
                   received=time.mktime(when), size=int(values["size"].group(1)))


class GmailMailbox:
    def __init__(self, address: str, app_password: str):
        self.address = address
        self._password = app_password
        self._imap: imaplib.IMAP4_SSL | None = None
        self.folders: dict[str, str] = {}

    # Connection

    def connect(self) -> None:
        self.close()
        imap = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, ssl_context=ssl.create_default_context(),
                                 timeout=TIMEOUT_S)
        try:
            imap.login(self.address, self._password)
        except imaplib.IMAP4.error:
            imap.shutdown()
            raise MailboxSetupError("Gmail refused the sign-in. Check MAILBOX_ADDRESS and "
                                    "MAILBOX_APP_PASSWORD in .env (the app password, not the "
                                    "account's normal password).") from None
        self._imap = imap
        _, lines = imap.list()
        self.folders = special_folders(lines)
        missing = {"\\Trash", "\\Sent"} - set(self.folders)
        if missing:
            raise MailboxSetupError(f"Gmail didn't show these folders to the program: {sorted(missing)}. "
                                    "In Gmail settings > Labels, tick 'Show in IMAP' for Sent Mail and Trash.")

    @property
    def connected(self) -> bool:
        return self._imap is not None

    def close(self) -> None:
        if self._imap is not None:
            try:
                self._imap.logout()
            except Exception:
                pass
            self._imap = None

    def _imap_ok(self) -> imaplib.IMAP4_SSL:
        if self._imap is None:
            raise imaplib.IMAP4.abort("not connected")
        return self._imap

    def _select(self, folder: str) -> None:
        status, _ = self._imap_ok().select(quote(folder))
        if status != "OK":
            raise imaplib.IMAP4.error(f"couldn't open a folder ({status})")

    def _uids(self) -> list[bytes]:
        _, data = self._imap_ok().uid("SEARCH", "ALL")
        return data[0].split() if data and data[0] else []

    # Reading

    def _queue_folders(self) -> list[str]:
        # The inbox is the queue. Spam too: a family member's forward of a scam can land
        # there, and junk there gets deleted like any other message from outside the list.
        return ["INBOX"] + ([self.folders["\\Junk"]] if "\\Junk" in self.folders else [])

    def waiting(self) -> list[Waiting]:
        """What's waiting, inbox first, oldest first in each folder (at most MAX_PER_LOOK)."""
        found: list[Waiting] = []
        for folder in self._queue_folders():
            self._select(folder)
            uids = self._uids()[:MAX_PER_LOOK - len(found)]
            if not uids:
                continue
            _, data = self._imap_ok().uid("FETCH", b",".join(uids), "(X-GM-MSGID INTERNALDATE RFC822.SIZE)")
            items = [parse_fetch_line(line if isinstance(line, bytes) else line[0]) for line in data or [] if line]
            for item in sorted((item for item in items if item), key=lambda item: item.received):
                item.folder = folder
                found.append(item)
            if len(found) >= MAX_PER_LOOK:
                break
        return found

    def headers(self, items: list[Waiting]) -> dict[str, bytes]:
        """Just the headers of each message (small), to tell family mail from the rest."""
        found: dict[str, bytes] = {}
        for folder in {item.folder for item in items}:
            in_folder = {item.uid: item for item in items if item.folder == folder}
            self._select(folder)
            _, data = self._imap_ok().uid("FETCH", b",".join(in_folder), "(BODY.PEEK[HEADER])")
            for part in data or []:
                if isinstance(part, tuple) and len(part) == 2:
                    uid = re.search(rb"\bUID (\d+)", part[0])
                    if uid and uid.group(1) in in_folder:
                        found[in_folder[uid.group(1)].key] = part[1]
        return found

    def fetch(self, item: Waiting) -> bytes:
        """The whole message, without marking it read."""
        self._select(item.folder)
        _, data = self._imap_ok().uid("FETCH", item.uid, "(BODY.PEEK[])")
        for part in data or []:
            if isinstance(part, tuple) and len(part) == 2:
                return part[1]
        raise MessageUnreadable("Gmail didn't hand over the message")

    # Deleting for good

    def remove(self, item: Waiting) -> None:
        self.remove_many([item])

    def remove_many(self, items: list[Waiting]) -> None:
        for folder in {item.folder for item in items}:
            self._select(folder)
            uids = b",".join(item.uid for item in items if item.folder == folder)
            self._imap_ok().uid("MOVE", uids, quote(self.folders["\\Trash"]))
        self._empty_trash()

    def tidy(self) -> None:
        """Delete sent copies (the replies and the instant acknowledgments) once they're a
        minute old, then empty the Trash."""
        self._select(self.folders["\\Sent"])
        uids = self._uids()
        if uids:
            _, data = self._imap_ok().uid("FETCH", b",".join(uids), "(INTERNALDATE)")
            old = []
            for line in data or []:
                line = line if isinstance(line, bytes) else line[0]
                uid, when = re.search(rb"\bUID (\d+)", line), imaplib.Internaldate2tuple(line)
                if uid and when and time.time() - time.mktime(when) > TIDY_AFTER_S:
                    old.append(uid.group(1))
            if old:
                self._imap_ok().uid("MOVE", b",".join(old), quote(self.folders["\\Trash"]))
        self._empty_trash()

    def _empty_trash(self) -> None:
        self._select(self.folders["\\Trash"])
        uids = self._uids()
        if uids:
            self._imap_ok().uid("STORE", b",".join(uids), "+FLAGS.SILENT", r"(\Deleted)")
            self._imap_ok().expunge()

    # Sending

    def send(self, msg: EmailMessage) -> None:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ssl.create_default_context(),
                              timeout=TIMEOUT_S) as smtp:
            smtp.login(self.address, self._password)
            smtp.send_message(msg)
