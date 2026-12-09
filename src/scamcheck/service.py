"""`mailbox`: the email channel (M4). Family members email the checker; it answers.

    uv run mailbox run      keep answering (normally started by systemd, see docs/email-setup.md)
    uv run mailbox check    test the setup: .env, the list, Gmail sign-in, a test alert (free, no AI)
    uv run mailbox status   the latest checks, today's counts, this month's cost
    uv run mailbox family   who's on the list (addresses included: run it in your own terminal)

People are added and removed by email from the owner's phone (commands.py).

The inbox is the queue: whatever arrives while this computer is asleep or off waits there
and is answered, oldest first, when it's back. A message is checked at most twice; then the
family member gets a "couldn't finish" note and the owner an alert, so a bad connection
can't run up costs. A finished check is recorded before its answer is sent, so a failed send
is retried without paying for the check again. Nothing from a message is logged (rule 6):
the log says who (their name from the list), what kind of message, and the verdict.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import smtplib
import socket
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

from dotenv import load_dotenv

from . import family as family_list
from .agent import MODEL
from .cli import PROJECT_ROOT, check
from .commands import Command, CommandError, apply, owner_command
from .emailparse import load_email
from .family import FamilyListError, Member
from .gmail import CONNECTION_ERRORS, GmailMailbox, MailboxSetupError, Waiting
from .images import PictureBoxUnavailable
from .incoming import NOT_LISTED, Incoming, classify, evidence_for, sender
from .intake import CannotCheck, Evidence
from .records import Records
from .replies import family_email, notice, owner_alert
from .sandbox import vpn_ready
from .verdict import run_summary, FALLBACK_REPLIES, add_credits

POLL_S = 20  # how often the inbox is looked at
LATE_AFTER_S = 10 * 60  # older than this when answered: the reply says sorry for the wait
MAX_ATTEMPTS = 2
RETRY_AFTER_S = 2 * 60
CHECK_TIMEOUT_S = 5 * 60  # a check that hangs counts as a failed try
VPN_WAIT_S = 60  # after waking up, the VPN gateway may need a moment to reconnect
MAX_MESSAGE_BYTES = 40 * 1024 * 1024  # Gmail's own limit is 25 MB of attachments
TOTAL_DAILY_LIMIT = 40  # checks a day for the whole family together
NOTES_DAILY_LIMIT = 5  # fixed notes a day per person (no AI, but still email sent)
SEND_BACKOFF_S = (2 * 60, 30 * 60)  # after Gmail refuses to send: first wait, longest wait
MAX_SEND_TRIES = 20  # one answer that still can't be sent after this many tries is given up
MAX_BACKOFF_S = 5 * 60
FINISHED = {"answered", "failed", "notice"}
# Someone not on the list yet: their message waits this long before it's deleted, in case
# the owner is adding them from their phone right now.
UNLISTED_WAIT_S = 30 * 60
WOKE_AFTER_S = 120  # a gap this much longer than one look means the computer slept
# The owner's add/remove emails stay this long, so the Google script sees them too.
COMMAND_KEEP_S = 15 * 60
REQUIRED_ENV = ("ANTHROPIC_API_KEY", "MAILBOX_ADDRESS", "MAILBOX_APP_PASSWORD", "OWNER_ALERT_ADDRESS")

CheckFn = Callable[[Evidence, str, str], Awaitable[tuple[dict, dict]]]


def log(text: str) -> None:
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}", flush=True)


def internet_ok() -> bool:
    """Can we reach the AI service? Checked before spending anything on a message."""
    try:
        socket.create_connection(("api.anthropic.com", 443), timeout=5).close()
        return True
    except OSError:
        return False


async def wait_for_vpn(seconds: float = VPN_WAIT_S) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        if await vpn_ready():
            return True
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(5)


def retryable(run: dict) -> bool:
    """The agent never got going (no result came back): a connection problem, try again."""
    return run.get("outcome") == "not started" and bool(run.get("error"))


@dataclass
class Checker:
    mailbox: GmailMailbox
    records: Records
    family: dict[str, Member]
    owner_address: str
    owner_name: str = ""
    send_ack: bool = False  # only if the Google script's instant acknowledgment can't be used
    model: str = MODEL
    check_fn: CheckFn = check
    network_ok: Callable[[], bool] = internet_ok
    vpn_ok: Callable[[float], Awaitable[bool]] = wait_for_vpn
    _troubles: dict[str, int] = field(default_factory=dict)
    _vpn_down_since: float = 0.0
    _pending: dict[str, EmailMessage] = field(default_factory=dict)  # answers not sent yet (memory only)
    _send_retry_at: float = 0.0
    _send_backoff: float = SEND_BACKOFF_S[0]
    _send_tries: dict[str, int] = field(default_factory=dict)

    @property
    def own_address(self) -> str:
        return self.mailbox.address

    # One look at the inbox

    def poll_once(self) -> None:
        if not self.mailbox.connected:
            self.mailbox.connect()
        items = self.mailbox.waiting()
        if items:
            # Headers first (small). The owner's add/remove commands go first, so someone just
            # added is recognised below; then everything not from the list is deleted in one
            # go, so junk never delays an answer.
            headers = {key: _parsed(raw) for key, raw in self.mailbox.headers(items).items()}
            rest = []
            for item in items:
                msg = headers.get(item.key)
                command = owner_command(msg, self.owner_address) if msg is not None else None
                if command is None:
                    rest.append(item)
                else:
                    self._command(item, command)
            junk, family = [], []
            for item in rest:
                verdict = self._who(item, headers.get(item.key))
                if verdict == "junk":
                    junk.append(item)
                elif verdict == "family":
                    family.append(item)
            if junk:
                self.mailbox.remove_many(junk)
            for item in family:
                try:
                    self.handle(item)
                except CONNECTION_ERRORS:
                    raise
                except Exception as error:  # a bug or a strange message: never stop the whole loop
                    self._trouble(item, error)
        self.mailbox.tidy()

    def _command(self, item: Waiting, command: Command | CommandError) -> None:
        """The owner's add/remove email. The Google script replies to it; this side updates
        the list file once, then deletes the email after COMMAND_KEEP_S."""
        if self.records.get(item.key) is None:
            self.records.add(item.key, "(owner)", item.received)
            self.records.finish(item.key, "command")
            if isinstance(command, CommandError):
                log("The owner sent a command that couldn't be read (the Google script replies with help).")
            elif command.action in {"add", "remove"}:
                self.family = apply(self.family, command)
                family_list.save(self.family)
                what = (f"added {command.name} ({'Spanish' if command.language == 'es' else 'English'})"
                        if command.action == "add" else "removed someone")
                log(f"Owner command: {what}. The list now has {len(self.family)} address(es).")
        if time.time() - item.received > COMMAND_KEEP_S:
            self.mailbox.remove(item)

    def _who(self, item: Waiting, msg: EmailMessage | None) -> str:
        if self.records.get(item.key) is not None:
            return "family"  # already under way
        if msg is None:
            return "skip"  # gone since the list was made
        found = sender(msg, self.family, self.own_address)
        if found.action != "ignore":
            return "family"
        if found.why == NOT_LISTED and time.time() - item.received < UNLISTED_WAIT_S:
            return "skip"  # maybe about to be added
        self._log_ignored(found)
        return "junk"

    def _log_ignored(self, incoming: Incoming) -> None:
        if incoming.member is None:
            log(f"Ignored a message: {incoming.why}.")
            return
        log(f"Ignored a message claiming to be from {incoming.member.name}: {incoming.why}.")
        self.alert("a message failed the sender check",
                   f"A message claiming to come from {incoming.member.name}'s address failed the "
                   "sender check, so it got no reply and was deleted. If it was really them, their "
                   "mail service may be set up unusually; tell Claude.",
                   once_per_day=f"unverified:{incoming.member.name}")

    def _trouble(self, item: Waiting, error: Exception) -> None:
        count = self._troubles[item.key] = self._troubles.get(item.key, 0) + 1
        log(f"Problem with a message ({type(error).__name__}), try {count} of 3.")
        if count >= 3:
            self.mailbox.remove(item)
            self.alert("unexpected error", "A message couldn't be handled because of an unexpected "
                       f"error ({type(error).__name__}) and was deleted unanswered.")

    def handle(self, item: Waiting) -> None:
        record = self.records.get(item.key)
        if record is not None and record["status"] in FINISHED:
            self.mailbox.remove(item)  # answered earlier; the delete didn't finish then
            return
        if time.time() < self._send_retry_at:
            return  # Gmail isn't taking our email right now: start nothing new, spend nothing
        if record is not None and record["status"] == "replying":
            self._send_answer(item, record)
            return
        if record is not None and record["last_attempt"] and time.time() - record["last_attempt"] < RETRY_AFTER_S:
            return  # wait a little before the second try
        if item.size > MAX_MESSAGE_BYTES:
            log("Deleted a message too large to be from a normal mail app.")
            self.mailbox.remove(item)
            return
        incoming = classify(self.mailbox.fetch(item), self.family, self.own_address, ours=self.records.is_ours)
        if incoming.action == "ignore":
            self._log_ignored(incoming)
            self.mailbox.remove(item)
            return
        member = incoming.member
        record = self.records.add(item.key, member.name, item.received)
        if incoming.message_id:  # so a reply to the "Got it" for it is recognised later
            self.records.add_sent(incoming.message_id)

        if incoming.action == "notice":
            self._note(item, incoming, incoming.notice)
            return
        if record["attempts"] >= MAX_ATTEMPTS:
            self._give_up(item, incoming)
            return
        if record["status"] == "new" and self._over_limit(item, incoming):
            return
        if not self.network_ok():
            log("No connection to the AI service; the message waits.")
            return
        # Just woken up: give the VPN gateway a minute to reconnect. If it was already down a
        # moment ago, don't make every waiting message sit through that minute again.
        recently_down = time.monotonic() - self._vpn_down_since < 5 * 60 if self._vpn_down_since else False
        if asyncio.run(self.vpn_ok(0 if recently_down else VPN_WAIT_S)):
            self._vpn_down_since = 0.0
        else:
            self._vpn_down_since = self._vpn_down_since if recently_down else time.monotonic()
            log("The VPN gateway isn't ready: checking without opening links.")
            self.alert("VPN gateway down", "The VPN gateway wasn't ready, so a message was checked "
                       "without opening its links. Run: uv run sandbox status", once_per_day="vpn")
        self._check(item, incoming)

    def _note(self, item: Waiting, incoming: Incoming, which: str) -> None:
        member = incoming.member
        if self.records.notes_today(member.name) >= NOTES_DAILY_LIMIT:
            log(f"Message from {member.name}: {incoming.why}; too many notes today, deleted without one.")
        else:
            result = self._send(self._family_msg(incoming, notice(which, member.language, self.owner_name), "note"))
            if result == "later":
                return  # the message waits and the note is tried again later
            if result == "refused":
                self._refused(member)
            else:
                log(f"Message from {member.name}: {incoming.why}; sent a note.")
        self.records.finish(item.key, "notice")
        self.mailbox.remove(item)

    def _over_limit(self, item: Waiting, incoming: Incoming) -> bool:
        member = incoming.member
        if self.records.checks_today(member.name) < member.daily_limit and \
                self.records.checks_today() < TOTAL_DAILY_LIMIT:
            return False
        if self.records.first_alert_today("limit-notice", member.name):
            self._send(self._family_msg(incoming, notice("limit", member.language, self.owner_name), "note"),
                       blocking=False)
            self.alert("daily limit reached",
                       f"{member.name} reached the daily limit of checks (their limit: "
                       f"{member.daily_limit}; whole family: {TOTAL_DAILY_LIMIT}). Further "
                       "messages today are deleted unanswered. If this is unexpected, their "
                       "email account may have been taken over.")
        log(f"Message from {member.name} over today's limit; deleted.")
        self.records.finish(item.key, "notice")
        self.mailbox.remove(item)
        return True

    def _check(self, item: Waiting, incoming: Incoming) -> None:
        member = incoming.member
        if self.send_ack and self.records.get(item.key)["attempts"] == 0:
            self._send(self._family_msg(incoming, notice("ack", member.language, self.owner_name), "ack"),
                       blocking=False)
        self.records.start_attempt(item.key)  # saved before anything is spent
        private = set(self.family) | {self.own_address.lower()}
        try:
            evidence = evidence_for(incoming, private)
        except PictureBoxUnavailable:
            self.records.attempt_failed(item.key, "PictureBoxUnavailable")
            log(f"Message from {member.name}: the picture box isn't available (is Docker running?).")
            return
        except CannotCheck:
            self._note(item, incoming, "unreadable")
            return

        started = time.monotonic()
        try:
            verdict, run = asyncio.run(asyncio.wait_for(
                self.check_fn(evidence, member.language, self.model), CHECK_TIMEOUT_S))
        except TimeoutError:
            verdict, run = None, {"outcome": "not started", "error": "TimeoutError: the check took too long"}
        if verdict is None or retryable(run):
            error_type = (run.get("error") or "").split(":", 1)[0]
            self.records.attempt_failed(item.key, error_type)
            log(f"Message from {member.name}: the check didn't finish ({error_type}); will retry.")
            return

        late = time.time() - item.received > LATE_AFTER_S
        domains = sorted(evidence.known_hosts - {a.rsplit("@", 1)[-1] for a in evidence.private_emails})
        self.records.checked(item.key, verdict=verdict["verdict"], confidence=verdict["confidence"],
                             domains=domains, cost=run.get("cost"), late=late, credits=evidence.credits)
        cost = f"${run['cost']:.3f}" if run.get("cost") is not None else "cost unknown"
        log(f"Message from {member.name} ({incoming.why}): {verdict['verdict']} ({verdict['confidence']}), "
            f"{time.monotonic() - started:.0f} s, {cost}{', late' if late else ''}; {run_summary(run)}.")
        if run.get("outcome") == "stopped":
            self.alert("safety stop", "A check was stopped because the agent could see a tool that "
                       "isn't ours (rule 2). The family member got the cautious reply. Look into "
                       "this before relying on the checker.")
        body = verdict["family_reply"] + ("\n\n" + notice("late", member.language) if late else "")
        self._pending[item.key] = self._family_msg(incoming, body, verdict["verdict"])
        self._send_answer(item, self.records.get(item.key))

    def _send_answer(self, item: Waiting, record) -> None:
        """Send a finished check's answer. After a restart the agent's own wording is gone (it's
        never stored), so the pre-written reply for the recorded verdict is used. No AI."""
        msg = self._pending.get(item.key)
        if msg is None:
            incoming = classify(self.mailbox.fetch(item), self.family, self.own_address)
            if incoming.member is None:  # taken off the family list since
                self.records.finish(item.key, "answered")
                self.mailbox.remove(item)
                return
            language = incoming.member.language
            answer = {"verdict": record["verdict"], "family_reply": FALLBACK_REPLIES[language][record["verdict"]]}
            add_credits(answer, set(filter(None, (record["credits"] or "").split(","))), language)
            body = answer["family_reply"] + ("\n\n" + notice("late", language) if record["late"] else "")
            msg = self._pending[item.key] = self._family_msg(incoming, body, record["verdict"])
        result = self._send(msg)
        if result == "later":
            tries = self._send_tries[item.key] = self._send_tries.get(item.key, 0) + 1
            if tries < MAX_SEND_TRIES:
                return
            self.alert("an answer couldn't be sent",
                       f"An answer for {record['member']} still couldn't be sent after {tries} tries, "
                       "so it was given up and their message deleted. Check the checker's log.")
        elif result == "refused":
            self._refused_name(record["member"])
        self._pending.pop(item.key, None)
        self.records.finish(item.key, "answered" if result == "sent" else "failed")
        self.mailbox.remove(item)

    def _give_up(self, item: Waiting, incoming: Incoming) -> None:
        member = incoming.member
        result = self._send(self._family_msg(incoming, notice("failed", member.language, self.owner_name), "note"))
        if result == "later":
            return
        if result == "refused":
            self._refused(member)
        record = self.records.get(item.key)
        self.records.finish(item.key, "failed")
        self.alert("a message couldn't be checked",
                   f"A message from {member.name} couldn't be checked after {MAX_ATTEMPTS} tries "
                   f"(last problem: {record['last_error'] or 'unknown'}). They were told to hold "
                   "off until it's confirmed some other way.")
        log(f"Message from {member.name}: gave up after {MAX_ATTEMPTS} tries.")
        self.mailbox.remove(item)

    # Sending

    def _family_msg(self, incoming: Incoming, body: str, kind: str) -> EmailMessage:
        return family_email(self.own_address, incoming.address, body, language=incoming.member.language,
                            kind=kind, their_message_id=incoming.message_id)

    def _send(self, msg: EmailMessage, *, blocking: bool = True) -> str:
        """'sent'; 'refused' (Gmail turned down this address for good: not worth retrying); or
        'later' (for example Gmail's daily sending limit). After 'later', nothing is sent or
        started for a while, and waiting answers go out afterwards. Alerts and other extras
        are sent with blocking=False: their failure never holds up the family's answers."""
        if blocking and time.time() < self._send_retry_at:
            return "later"
        try:
            self.mailbox.send(msg)
        except smtplib.SMTPRecipientsRefused:
            log("Gmail refused an address as a recipient.")
            return "refused"
        except CONNECTION_ERRORS as error:
            if not blocking:
                log(f"Couldn't send an email ({type(error).__name__}).")
                return "later"
            log(f"Couldn't send an email ({type(error).__name__}); trying again in "
                f"{self._send_backoff / 60:.0f} min.")
            self._send_retry_at = time.time() + self._send_backoff
            self._send_backoff = min(self._send_backoff * 2, SEND_BACKOFF_S[1])
            return "later"
        if blocking:
            self._send_backoff = SEND_BACKOFF_S[0]
        if msg["To"] != self.owner_address:
            self.records.add_sent(str(msg["Message-ID"]))
        return "sent"

    def _refused(self, member: Member) -> None:
        self._refused_name(member.name)

    def _refused_name(self, name: str) -> None:
        self.alert("an address was refused",
                   f"Gmail refused to send to {name}'s address, so they got no answer. Probably a typo: "
                   "email the checker \"list\" to see it, then \"remove\" it and \"add\" the right one.",
                   once_per_day=f"refused:{name}")

    def alert(self, subject: str, body: str, *, once_per_day: str = "") -> None:
        if once_per_day and not self.records.first_alert_today("owner", once_per_day):
            return
        if self._send(owner_alert(self.own_address, self.owner_address, subject, body), blocking=False) != "sent":
            log("Couldn't email the owner an alert.")
            if once_per_day:
                self.records.forget_alert("owner", once_per_day)


def _parsed(raw: bytes) -> EmailMessage | None:
    try:
        return load_email(raw)
    except Exception:
        return None


# Running for good

def _modified(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def slept(last_look: float, now: float) -> bool:
    return now - last_look > POLL_S + WOKE_AFTER_S


def run_forever(checker: Checker) -> None:
    log(f"Answering the checker's inbox ({len(checker.family)} address(es) on the family list).")
    backoff = 10
    family_path = family_list.family_file()
    family_changed = _modified(family_path)
    last_look = time.time()
    while True:
        # The wall clock keeps running while the computer sleeps: a long gap means it just
        # woke up, so the old Gmail connection is dead. Start a fresh one at once instead of
        # waiting a minute for it to time out.
        if slept(last_look, time.time()) and checker.mailbox.connected:
            log(f"The computer woke up after {(time.time() - last_look) / 3600:.1f} hours; reconnecting to Gmail.")
            checker.mailbox.close()
        try:
            if _modified(family_path) != family_changed:  # edited: use the new list, no restart
                family_changed = _modified(family_path)
                checker.family = family_list.load(family_path)
                log(f"Family list reloaded ({len(checker.family)} address(es)).")
            checker.poll_once()
            backoff = 10
        except FamilyListError as error:
            log(f"The family list has a mistake, keeping the previous one: {error}")
        except MailboxSetupError as error:
            log(str(error))
            checker.mailbox.close()
            time.sleep(MAX_BACKOFF_S)
        except CONNECTION_ERRORS as error:  # e.g. after the computer wakes up: reconnect
            log(f"Lost the connection to Gmail ({type(error).__name__}); reconnecting in {backoff} s.")
            checker.mailbox.close()
            time.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF_S)
            continue
        last_look = time.time()  # only the pause is measured, not how long the checks took
        time.sleep(POLL_S)


def _setup() -> tuple[dict[str, Member], GmailMailbox]:
    load_dotenv(PROJECT_ROOT / ".env")
    missing = [name for name in REQUIRED_ENV if not os.environ.get(name)]
    if missing:
        sys.exit(f"Missing in .env: {', '.join(missing)}. See docs/email-setup.md.")
    try:
        family = family_list.load()
    except FamilyListError as error:
        sys.exit(f"Family list: {error}")
    return family, GmailMailbox(os.environ["MAILBOX_ADDRESS"].strip().lower(),
                                os.environ["MAILBOX_APP_PASSWORD"].replace(" ", ""))


def _status() -> None:
    records = Records()
    print(f"Checks today: {records.checks_today()}")
    month_start = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    print(f"Cost this month: ${records.cost_since(month_start):.2f}")
    print("Latest messages (newest first):")
    for row in records.recent():
        when = datetime.fromtimestamp(row["received"]).strftime("%Y-%m-%d %H:%M")
        result = f"{row['verdict']} ({row['confidence']})" if row["verdict"] else row["status"]
        cost = f"${row['cost']:.3f}" if row["cost"] is not None else ""
        extra = f" after {row['attempts']} tries, last problem {row['last_error']}" if row["status"] == "failed" else ""
        print(f"  {when}  {row['member']:<14} {result:<26} {cost}{' late' if row['late'] else ''}{extra}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="mailbox", description="The checker's email channel.")
    parser.add_argument("command", choices=["run", "check", "status", "family"])
    args = parser.parse_args()

    if args.command == "status":
        _status()
        return
    family, mailbox = _setup()
    if args.command == "family":
        print(f"On the list ({len(family)} address(es)); add or remove people by email from your phone:")
        for address in sorted(family, key=lambda a: (family[a].name.lower(), a)):
            member = family[address]
            print(f"  {member.name:<20} {'Spanish' if member.language == 'es' else 'English':<8} {address}")
        return
    if args.command == "check":
        if family:
            print(f"The list: {len(family)} address(es), {len({m.name for m in family.values()})} people.")
        else:
            print("No one on the list yet: add people by email from your phone (docs/email-setup.md, step 7).")
        try:
            mailbox.connect()
            waiting = mailbox.waiting()
        except MailboxSetupError as error:
            sys.exit(str(error))
        except CONNECTION_ERRORS as error:
            sys.exit(f"Couldn't reach Gmail ({type(error).__name__}). Is the internet connection up?")
        print(f"Gmail sign-in works. Folders found: {', '.join(sorted(mailbox.folders))}.")
        print(f"Messages waiting (inbox and spam): {len(waiting)}.")
        mailbox.close()
        try:
            mailbox.send(owner_alert(mailbox.address, os.environ["OWNER_ALERT_ADDRESS"].strip(), "test alert",
                                     "If you can read this, alerts from the checker reach you."))
            print("Sent a test alert to OWNER_ALERT_ADDRESS: check that it arrived.")
        except CONNECTION_ERRORS as error:
            print(f"Couldn't send the test alert ({type(error).__name__}). Check OWNER_ALERT_ADDRESS in .env.")
        print("VPN gateway ready." if asyncio.run(vpn_ready()) else
              "VPN gateway not ready (checks will run without opening links): uv run sandbox up")
        return

    checker = Checker(mailbox=mailbox, records=Records(), family=family,
                      owner_address=os.environ["OWNER_ALERT_ADDRESS"].strip(),
                      owner_name=os.environ.get("OWNER_NAME", "").strip(),
                      send_ack=os.environ.get("MAILBOX_SEND_ACK", "").strip() == "1")
    try:
        run_forever(checker)
    except KeyboardInterrupt:
        log("Stopped.")
