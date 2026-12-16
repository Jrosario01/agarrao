"""M4, the email channel: who gets answered, what the agent sees, what gets sent and deleted.

A pretend mailbox and a pretend agent: free, offline. Reserved example domains only.
"""

import asyncio
import calendar
import smtplib
import time
from pathlib import Path
from email.message import EmailMessage

import pytest

from helpers import qr_png
from scamcheck import service
from scamcheck.emailparse import load_email, looks_forwarded
from scamcheck import family as family_list
from scamcheck.commands import Command, CommandError
from scamcheck.commands import parse as parse_command
from scamcheck.family import FamilyListError, Member, parse
from scamcheck.gmail import MessageUnreadable, Waiting, parse_fetch_line, quote, special_folders
from scamcheck.incoming import (NOTE_ATTACHED, NOTE_FORWARDED, NOTE_PASTED, NOTE_SCREENSHOT, authentication_results,
                                classify, sender_verified)
from scamcheck.prompts import user_content
from scamcheck.records import Records
from scamcheck.replies import NOTICES, SUBJECTS, notice
from scamcheck.verdict import FALLBACK_REPLIES, check_family_reply

CHECKER = "checker@example.com"
OWNER = "owner@example.net"
MAMI, TIO = "mami@example.org", "tio@example.org"
FAMILY = {MAMI: Member("Mami", "es", 10), TIO: Member("Tio", "en", 10)}
PASS = "mx.google.com; dkim=pass header.i=@example.org; spf=pass smtp.mailfrom=x@example.org; " \
       "dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=example.org"
FORWARD = ("Is this real?\n\n---------- Forwarded message ---------\nFrom: Bank <alerts@bank-alerts.example.net>\n"
           "To: Mami <mami@example.org>\nSubject: Account locked\n\nVerify now: https://bank-alerts.example.net/x")


def mail(*, sender=MAMI, auth=PASS, body=FORWARD, subject="Fwd: Account locked", pictures=(), audio=False,
         attached: EmailMessage | None = None, extra: dict | None = None) -> bytes:
    msg = EmailMessage()
    if auth:
        msg["Authentication-Results"] = auth
    msg["Received"] = "from mail.example.org by mx.google.com"
    msg["From"] = f"Family <{sender}>"
    msg["To"] = CHECKER
    msg["Subject"] = subject
    msg["Message-ID"] = "<abc123@mail.example.org>"
    for name, value in (extra or {}).items():
        msg[name] = value
    msg.set_content(body)
    for number, picture in enumerate(pictures):
        msg.add_attachment(picture, maintype="image", subtype="png", filename=f"shot{number}.png")
    if audio:
        msg.add_attachment(b"OggS fake voice", maintype="audio", subtype="ogg", filename="voice.opus")
    if attached is not None:
        msg.add_attachment(attached)
    return bytes(msg)


class FakeMailbox:
    def __init__(self):
        self.address = CHECKER
        self.connected = True
        self.items: dict[str, tuple[Waiting, bytes]] = {}
        self.sent: list[EmailMessage] = []
        self.removed: list[str] = []
        self.batches: list[int] = []
        self.tidied = 0
        self.refuse_sending = False
        self.failing: set[str] = set()  # addresses Gmail won't send to right now
        self.refused: set[str] = set()  # addresses Gmail turns down for good
        self.unreadable: set[str] = set()

    def deliver(self, raw: bytes, *, age_s: float = 5) -> str:
        key = str(1000 + len(self.items))
        self.items[key] = (Waiting(uid=key.encode(), key=key, received=time.time() - age_s, size=len(raw)), raw)
        return key

    def connect(self):
        self.connected = True

    def close(self):
        self.connected = False

    def waiting(self):
        return [item for key, (item, _) in self.items.items() if key not in self.removed]

    def headers(self, items):
        return {item.key: self.items[item.key][1].split(b"\n\n", 1)[0] for item in items}

    def fetch(self, item):
        if item.key in self.unreadable:
            raise MessageUnreadable("x")
        return self.items[item.key][1]

    def remove(self, item):
        self.remove_many([item])

    def remove_many(self, items):
        self.batches.append(len(items))
        self.removed.extend(item.key for item in items)

    def tidy(self):
        self.tidied += 1

    def send(self, msg):
        if self.refuse_sending or msg["To"] in self.failing:
            raise smtplib.SMTPDataError(550, b"Daily user sending limit exceeded")
        if msg["To"] in self.refused:
            raise smtplib.SMTPRecipientsRefused({msg["To"]: (550, b"no such user")})
        self.sent.append(msg)

    def to(self, address):
        return [msg for msg in self.sent if msg["To"] == address]


# A scam answer: the agent's reply plus our own "tell me what you did" line (M6).
SCAM_ANSWER = {language: FALLBACK_REPLIES[language]["scam"] + "\n\n" + NOTICES[language]["tell_me"]
               for language in ("en", "es")}


def is_guardian(msg) -> bool:
    return msg["To"] == OWNER and msg["Subject"].endswith("was sent a scam")


def alerts(box) -> list:
    """The owner's alerts other than the guardian alert sent with every scam answer (M6)."""
    return [msg for msg in box.to(OWNER) if not is_guardian(msg)]


def verdict_for(language="es", kind="scam"):
    return {"verdict": kind, "confidence": "high", "reasons": ["r"], "evidence": [], "action": "a",
            "family_reply": FALLBACK_REPLIES[language][kind], "language": language}


@pytest.fixture(autouse=True)
def family_file(tmp_path, monkeypatch):
    """Never touch the real list in ~/.config."""
    path = tmp_path / "config" / "family.csv"
    monkeypatch.setenv("SCAMCHECK_FAMILY_FILE", str(path))
    return path


@pytest.fixture
def setup(tmp_path):
    box = FakeMailbox()
    seen: list = []
    outcomes: list = []  # runs to hand back, in order; default: a normal finished check

    async def fake_check(evidence, language, model):
        seen.append(evidence)
        if outcomes:
            return outcomes.pop(0)
        return verdict_for(language), {"outcome": "success", "cost": 0.04, "error": None}

    async def vpn_ok(seconds):
        return True

    checker = service.Checker(mailbox=box, records=Records(tmp_path / "records.db"), family=dict(FAMILY),
                              owner_address=OWNER, owner_name="Jason", check_fn=fake_check,
                              network_ok=lambda: True, vpn_ok=vpn_ok, read_reply_fn=FakeReader(),
                              weekly_summary=False, health=lambda: [])
    return checker, box, seen, outcomes


class FakeReader:
    """Stands in for the AI read of a family member's reply (M6). `answer`: the menu choices
    to hand back (None: the read failed). `words`: what it was given."""

    def __init__(self):
        self.answer: list[str] | None = ["nothing_done"]
        self.words: list[str] = []

    async def __call__(self, words, model):
        self.words.append(words)
        if self.answer is None:
            return None, {"outcome": "error_during_execution", "error": "APIError: boom"}
        return list(self.answer), {"outcome": "success", "cost": 0.008}


def test_pasted_text_is_not_called_forwarded(setup):
    checker, box, seen, _ = setup
    box.deliver(mail(body="BANRESERVAS: Su cuenta fue bloqueada. Confirme en https://banreservas-x.example.net",
                     subject="mire esto"))
    checker.poll_once()
    [evidence] = seen
    assert evidence.notes[0] == NOTE_PASTED and "wasn't forwarded" in evidence.notes[0]


# Who gets answered

def test_forwarded_email_is_checked_and_answered_then_deleted(setup):
    checker, box, seen, _ = setup
    key = box.deliver(mail())
    checker.poll_once()

    [evidence] = seen
    assert evidence.kind == "email" and evidence.notes[0] == NOTE_FORWARDED
    # The family member's own email details are gone; the forwarded content is there.
    for header in ("From", "To", "Received", "Authentication-Results", "Message-ID"):
        assert evidence.email.get(header) is None
    assert "bank-alerts.example.net" in evidence.known_hosts
    assert {MAMI, TIO, CHECKER} <= evidence.private_emails

    [reply] = box.to(MAMI)
    assert reply["To"] == MAMI and reply["From"] == CHECKER
    assert reply["Subject"] == SUBJECTS["es"]["scam"]  # our words, never the message's subject
    assert reply["In-Reply-To"] == "<abc123@mail.example.org>"
    assert reply["Auto-Submitted"] == "auto-replied"
    assert reply["Message-ID"].endswith("@example.com>")  # never this computer's name
    assert reply.get_content().strip() == SCAM_ANSWER["es"]
    assert box.removed == [key] and box.tidied == 1
    record = checker.records.get(key)
    assert (record["status"], record["verdict"], record["cost"], record["member"]) == ("answered", "scam", 0.04, "Mami")


def test_unregistered_sender_gets_nothing(setup):
    checker, box, seen, _ = setup
    key = box.deliver(mail(sender="stranger@example.org"), age_s=service.UNLISTED_WAIT_S + 1)
    checker.poll_once()
    assert seen == [] and box.sent == [] and box.removed == [key]
    assert checker.records.get(key) is None


def test_an_unlisted_sender_waits_half_an_hour_in_case_they_are_being_added(setup):
    checker, box, seen, _ = setup
    box.deliver(mail(sender="stranger@example.org"), age_s=60)
    checker.poll_once()
    assert seen == [] and box.sent == [] and box.removed == []


@pytest.mark.parametrize("auth", [
    None,
    "mx.google.com; dkim=fail header.i=@example.org; spf=fail; dmarc=fail header.from=example.org",
    "mx.google.com; dkim=pass header.i=@other.example.net; dmarc=fail header.from=example.org",
    "evil.example.net; dkim=pass header.i=@example.org; dmarc=pass header.from=example.org",
])
def test_fake_family_sender_gets_nothing_and_owner_is_told_once(setup, auth):
    checker, box, seen, _ = setup
    box.deliver(mail(auth=auth))
    box.deliver(mail(auth=auth))
    checker.poll_once()
    assert seen == [] and box.to(MAMI) == []
    [alert] = box.to(OWNER)
    assert "Mami" in alert.get_content() and "Account locked" not in alert.get_content()
    assert len(box.removed) == 2


def test_only_the_topmost_authentication_results_counts():
    msg = load_email(mail(auth="mx.google.com; dmarc=fail header.from=example.org",
                          extra={"Authentication-Results": PASS}))
    assert not sender_verified(msg, MAMI)
    assert sender_verified(load_email(mail()), MAMI)
    server, results = authentication_results(PASS)
    assert server == "mx.google.com" and ("dmarc", "pass", {"header.from": "example.org"}) in results


@pytest.mark.parametrize("extra", [{"Auto-Submitted": "auto-replied"}, {"Precedence": "bulk"},
                                   {"X-Autoreply": "yes"}, {"List-Id": "<family.example.org>"}])
def test_automatic_messages_are_never_answered(setup, extra):
    checker, box, seen, _ = setup
    box.deliver(mail(extra=extra))
    checker.poll_once()
    assert seen == [] and box.sent == []


def test_the_checkers_own_messages_are_ignored():
    assert classify(mail(sender=CHECKER), FAMILY, CHECKER).action == "ignore"


def test_reply_goes_to_the_listed_address_not_reply_to(setup):
    checker, box, _, _ = setup
    box.deliver(mail(extra={"Reply-To": "someone-else@example.net"}))
    checker.poll_once()
    assert [msg["To"] for msg in box.sent if not is_guardian(msg)] == [MAMI]


# What the agent sees

def test_screenshot_email_shows_the_pictures_and_the_words(setup):
    checker, box, seen, _ = setup
    box.deliver(mail(body="Me llegó este mensaje, es verdad?", pictures=[qr_png("https://pay.example.net/x")]))
    checker.poll_once()
    [evidence] = seen
    assert evidence.kind == "screenshot" and len(evidence.pictures) == 1
    assert evidence.notes[0] == NOTE_SCREENSHOT
    assert evidence.picture_codes[0][0]["text"] == "https://pay.example.net/x"
    blocks = user_content(evidence, "es")
    assert "es verdad?" in blocks[-1]["text"] and blocks[-1]["text"].endswith("</message_evidence>")


def test_email_forwarded_as_attachment_keeps_its_own_headers(setup):
    checker, box, seen, _ = setup
    original = EmailMessage()
    original["Authentication-Results"] = "mx.google.com; dmarc=fail header.from=bank.example.net"
    original["From"] = "Bank <alerts@bank.example.net>"
    original["To"] = MAMI
    original["Subject"] = "Locked"
    original.set_content("Verify: https://bank-alerts.example.net/x")
    box.deliver(mail(body="look", attached=original))
    checker.poll_once()
    [evidence] = seen
    assert evidence.notes[0] == NOTE_ATTACHED
    assert evidence.email["From"] == "Bank <alerts@bank.example.net>"
    assert "dmarc=fail" in evidence.email["Authentication-Results"]
    assert MAMI not in evidence.known_emails


@pytest.mark.parametrize("text", [
    "FYI\n\nBegin forwarded message:\n\nFrom: Bank <a@b.example.net>",
    "Mire\n\nInicio del mensaje reenviado:\n\nDe: Banco",
    "see below\n________________________________\nFrom: Bank <a@b.example.net>\nSent: Monday",
    "FYI\n\nFrom: Bank <a@b.example.net>\nSent: Monday, December 7\nSubject: x",
    "-----Original Message-----\nFrom: x",
])
def test_forwards_from_other_mail_apps_are_recognised(text):
    assert looks_forwarded(text)


@pytest.mark.parametrize("raw, which", [
    (mail(body="", subject=""), "empty"),
])
def test_empty_emails_get_a_fixed_note(setup, raw, which):
    checker, box, seen, _ = setup
    box.deliver(raw)
    checker.poll_once()
    assert seen == []
    [reply] = box.sent
    assert reply.get_content().strip() == notice(which, "es", "Jason")


# Retries, limits, lateness

def test_a_message_is_tried_at_most_twice(setup, monkeypatch):
    checker, box, seen, outcomes = setup
    monkeypatch.setattr(service, "RETRY_AFTER_S", 0)
    failed = (verdict_for("es", "suspicious"), {"outcome": "not started", "error": "CLIConnectionError: x", "cost": None})
    outcomes.extend([failed, failed, failed])
    key = box.deliver(mail())
    for _ in range(4):
        checker.poll_once()
    assert len(seen) == 2
    assert [msg.get_content().strip() for msg in box.to(MAMI)] == [notice("failed", "es", "Jason")]
    [alert] = box.to(OWNER)
    assert "CLIConnectionError" in alert.get_content()
    assert box.removed == [key] and checker.records.get(key)["status"] == "failed"


def test_second_try_waits_a_little(setup):
    checker, box, seen, outcomes = setup
    outcomes.append((verdict_for(), {"outcome": "not started", "error": "OSError: x", "cost": None}))
    box.deliver(mail())
    checker.poll_once()
    checker.poll_once()
    assert len(seen) == 1 and box.sent == []


def test_no_connection_means_no_attempt(setup):
    checker, box, seen, _ = setup
    checker.network_ok = lambda: False
    key = box.deliver(mail())
    checker.poll_once()
    assert seen == [] and box.sent == [] and box.removed == []
    assert checker.records.get(key)["attempts"] == 0


def test_daily_limit_sends_one_note_and_one_alert(setup):
    checker, box, seen, _ = setup
    checker.family[MAMI] = Member("Mami", "es", 1)
    for _ in range(3):
        box.deliver(mail())
    checker.poll_once()
    assert len(seen) == 1
    replies = [msg.get_content().strip() for msg in box.to(MAMI)]
    assert replies == [SCAM_ANSWER["es"], notice("limit", "es", "Jason")]
    assert len(alerts(box)) == 1 and len(box.removed) == 3


def test_late_answers_say_sorry(setup):
    checker, box, _, _ = setup
    box.deliver(mail(), age_s=3 * 3600)
    checker.poll_once()
    assert box.sent[0].get_content().strip().endswith(NOTICES["es"]["late"])


def test_already_answered_message_is_just_deleted(setup):
    checker, box, seen, _ = setup
    key = box.deliver(mail())
    checker.records.add(key, "Mami", time.time())
    checker.records.finish(key, "answered")
    checker.poll_once()
    assert seen == [] and box.sent == [] and box.removed == [key]


def test_vpn_down_still_answers_and_tells_the_owner_once(setup):
    checker, box, seen, _ = setup

    waits = []

    async def vpn_down(seconds):
        waits.append(seconds)
        return False

    checker.vpn_ok = vpn_down
    box.deliver(mail())
    box.deliver(mail())
    checker.poll_once()
    assert len(seen) == 2 and len(box.to(MAMI)) == 2 and len(alerts(box)) == 1
    assert waits == [service.VPN_WAIT_S, 0]  # only the first message waits for it


def test_without_a_vpn_set_up_it_checks_at_once_and_never_alerts(setup):
    checker, box, seen, _ = setup

    async def never_asked(seconds):
        raise AssertionError("the VPN shouldn't be waited for when none is set up")

    checker.vpn_ok = never_asked
    checker.use_vpn = False
    box.deliver(mail())
    checker.poll_once()
    assert len(seen) == 1 and len(box.to(MAMI)) == 1 and alerts(box) == []


def test_the_vpn_counts_as_set_up_only_with_a_key(monkeypatch):
    monkeypatch.setenv("WIREGUARD_PRIVATE_KEY", "  ")
    assert not service.vpn_set_up()
    monkeypatch.setenv("WIREGUARD_PRIVATE_KEY", "made-up-key")
    assert service.vpn_set_up()


def test_optional_acknowledgment_comes_first(setup):
    checker, box, _, _ = setup
    checker.send_ack = True
    box.deliver(mail())
    checker.poll_once()
    assert [msg.get_content().strip() for msg in box.to(MAMI)] == [notice("ack", "es", "Jason"), SCAM_ANSWER["es"]]


# The texts themselves

@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("owner", ["", "Jason"])
def test_every_fixed_note_passes_the_reply_check(language, owner):
    for name in NOTICES[language]:
        text = notice(name, language, owner)
        assert check_family_reply(text) == [], (name, text)
        assert "{" not in text


def test_subjects_never_repeat_the_message():
    for language in SUBJECTS:
        for subject in SUBJECTS[language].values():
            assert check_family_reply(subject) == []


def test_owner_alerts_never_carry_message_content(setup):
    checker, box, _, _ = setup
    checker.alert("test", "body")
    assert box.to(OWNER)[0]["Subject"] == "Scam checker: test"


# The family list

def test_family_list_reads_and_shares_a_persons_limit():
    family = parse("email,name,language,daily_limit\n# a comment\nA@Example.org,Mami,es,3\n"
                   "b@example.net,Mami,es,\nc@example.org,Tio,en,\n")
    assert family["a@example.org"] == Member("Mami", "es", 3)
    assert family["b@example.net"].daily_limit == 3
    assert family["c@example.org"].daily_limit == 10


@pytest.mark.parametrize("text", [
    "email,name\nx@example.org,Mami",
    "email,name,language\nnot-an-address,Mami,es",
    "email,name,language\nx@example.org,,es",
    "email,name,language\nx@example.org,Mami,fr",
    "email,name,language\nx@example.org,Mami,es\nX@example.org,Mami,es",
    "email,name,language,daily_limit\nx@example.org,Mami,es,lots",
    "email,name,language,daily_limit\nx@example.org,Mami,es,3\ny@example.org,Mami,es,4",
])
def test_family_list_mistakes_are_refused(text):
    with pytest.raises(FamilyListError):
        parse(text)


# Gmail plumbing

def test_gmail_folders_are_found_by_role():
    lines = [b'(\\HasNoChildren) "/" "INBOX"',
             b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Sent Mail"',
             b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Papelera"',
             b'(\\All \\HasNoChildren) "/" "[Gmail]/All Mail"']
    assert special_folders(lines) == {"\\Sent": "[Gmail]/Sent Mail", "\\Trash": "[Gmail]/Papelera",
                                      "\\All": "[Gmail]/All Mail"}
    assert quote('[Gmail]/Sent "Mail"') == '"[Gmail]/Sent \\"Mail\\""'


def test_gmail_fetch_line_is_read():
    item = parse_fetch_line(b'3 (X-GM-MSGID 1786123456789 UID 42 INTERNALDATE "08-Dec-2026 14:05:09 +0000" '
                            b'RFC822.SIZE 5120)')
    assert (item.uid, item.key, item.size) == (b"42", "1786123456789", 5120)
    assert item.received == calendar.timegm((2026, 12, 8, 14, 5, 9, 0, 0, 0))


def test_records_count_checks_per_person(tmp_path):
    records = Records(tmp_path / "r.db")
    records.add("1", "Mami", time.time())
    records.start_attempt("1")
    records.add("2", "Tio", time.time())
    records.finish("2", "notice")
    assert records.checks_today("Mami") == 1 and records.checks_today("Tio") == 0 and records.checks_today() == 1
    assert records.first_alert_today("owner", "x") and not records.first_alert_today("owner", "x")


# Found in the M4 security review

GMAIL_WITH_ARC = ("mx.google.com; dkim=pass header.i=@example.org header.s=s1 header.b=abc; "
                  "arc=pass (i=1 spf=pass spfdomain=example.org dkim=pass dkdomain=example.org dmarc=pass "
                  "fromdomain=example.org); spf=pass (google.com: domain of mami@example.org designates "
                  "192.0.2.1 as permitted sender) smtp.mailfrom=mami@example.org; "
                  "dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=example.org")


@pytest.mark.parametrize("auth", [
    # An outsider's own address, repeated by Gmail, smuggling in a fake result.
    'mx.google.com; spf=pass smtp.mailfrom="x;dmarc=pass header.from=example.org x"@evil.example.net; '
    "dmarc=fail header.from=example.org",
    'mx.google.com; spf=pass smtp.mailfrom="x;dkim=pass header.d=example.org x"@evil.example.net; '
    "dmarc=fail header.from=example.org",
    "mx.google.com; spf=pass smtp.mailfrom=dmarc=pass@evil.example.net; dmarc=fail header.from=example.org",
    "mx.google.com; dmarc=pass header.from=example.org; dmarc=fail header.from=example.org",
    "mx.google.com; spf=pass (unbalanced ( comment; dmarc=pass header.from=example.org",
])
def test_tampered_authentication_results_are_refused(auth):
    assert not sender_verified(load_email(mail(auth=auth)), MAMI)


def test_real_gmail_results_with_a_forwarding_trail_pass():
    assert sender_verified(load_email(mail(auth=GMAIL_WITH_ARC)), MAMI)


def test_an_attached_email_inside_a_forward_doesnt_replace_it(setup):
    checker, box, seen, _ = setup
    decoy = EmailMessage()
    decoy["Authentication-Results"] = "mx.google.com; dmarc=pass header.from=bank.example.net"
    decoy["From"] = "Bank <alerts@bank.example.net>"
    decoy.set_content("All is well.")
    box.deliver(mail(attached=decoy))  # an ordinary forward that also carries an attached email
    checker.poll_once()
    [evidence] = seen
    assert evidence.notes[0] == NOTE_FORWARDED and "Verify now" in evidence.text


def test_a_failed_send_never_pays_for_the_check_again(setup):
    checker, box, seen, _ = setup
    box.refuse_sending = True
    key = box.deliver(mail())
    other = box.deliver(mail())
    checker.poll_once()
    assert len(seen) == 1 and box.sent == [] and box.removed == []
    record = checker.records.get(key)
    assert (record["status"], record["verdict"], record["cost"]) == ("replying", "scam", 0.04)
    box.refuse_sending = False
    checker._send_retry_at = 0  # the wait is over
    checker.poll_once()
    assert len(seen) == 2  # the second message only now, and the first wasn't checked again
    assert [msg.get_content().strip() for msg in box.to(MAMI)] == [SCAM_ANSWER["es"]] * 2
    assert box.removed == [key, other]


def test_after_a_restart_the_unsent_answer_goes_out_without_a_new_check(setup):
    checker, box, seen, _ = setup
    box.refuse_sending = True
    key = box.deliver(mail())
    checker.poll_once()
    box.refuse_sending = False
    restarted = service.Checker(mailbox=box, records=checker.records, family=dict(FAMILY), owner_address=OWNER,
                                check_fn=checker.check_fn, network_ok=lambda: True, vpn_ok=checker.vpn_ok,
                                weekly_summary=False)
    restarted.poll_once()
    assert len(seen) == 1
    [reply] = box.to(MAMI)
    assert reply.get_content().strip() == SCAM_ANSWER["es"]
    assert checker.records.get(key)["status"] == "answered"


def test_a_message_gmail_wont_hand_over_doesnt_block_the_rest(setup):
    checker, box, seen, _ = setup
    stuck = box.deliver(mail())
    box.unreadable.add(stuck)
    box.deliver(mail())
    for _ in range(3):
        checker.poll_once()
    assert len(seen) == 1 and stuck in box.removed
    assert len(alerts(box)) == 1


def test_fixed_notes_have_a_daily_limit(setup):
    checker, box, _, _ = setup
    for _ in range(service.NOTES_DAILY_LIMIT + 3):
        box.deliver(mail(body="", subject=""))
    checker.poll_once()
    assert len(box.to(MAMI)) == service.NOTES_DAILY_LIMIT
    assert len(box.removed) == service.NOTES_DAILY_LIMIT + 3


def test_a_reply_to_an_answer_gets_a_note_not_a_check(setup):
    checker, box, seen, _ = setup
    box.deliver(mail())
    checker.poll_once()
    answer_id = box.sent[0]["Message-ID"]
    box.deliver(mail(body="Gracias!", subject="Re: Verificador", extra={"In-Reply-To": answer_id}))
    checker.poll_once()
    assert len(seen) == 1
    assert box.sent[-1].get_content().strip() == notice("reply", "es", "Jason")


def test_a_check_that_hangs_counts_as_a_try(setup, monkeypatch):
    checker, box, seen, _ = setup
    monkeypatch.setattr(service, "CHECK_TIMEOUT_S", 0.01)

    async def hangs(evidence, language, model):
        await asyncio.sleep(10)

    checker.check_fn = hangs
    key = box.deliver(mail())
    checker.poll_once()
    record = checker.records.get(key)
    assert (record["attempts"], record["last_error"]) == (1, "TimeoutError") and box.sent == []


def test_junk_is_cleared_in_one_go_before_family_mail(setup):
    checker, box, seen, _ = setup
    for number in range(30):
        box.deliver(mail(sender=f"spam{number}@example.net"), age_s=service.UNLISTED_WAIT_S + 1)
    family_key = box.deliver(mail())
    checker.poll_once()
    assert box.batches[0] == 30 and len(seen) == 1 and box.removed[-1] == family_key


def test_other_attachments_with_a_screenshot_are_fingerprinted_not_opened(setup):
    checker, box, seen, _ = setup
    raw = EmailMessage()
    raw["Authentication-Results"] = PASS
    raw["From"] = MAMI
    raw.set_content("mire esto")
    raw.add_attachment(qr_png("https://pay.example.net/x"), maintype="image", subtype="png", filename="shot.png")
    raw.add_attachment(b"%PDF-1.4 fake", maintype="application", subtype="pdf", filename="factura.pdf")
    box.deliver(bytes(raw))
    checker.poll_once()
    [evidence] = seen
    assert evidence.kind == "screenshot" and "factura.pdf: PDF document" in evidence.text
    assert len(evidence.known_fingerprints) == 1


def test_google_script_sends_the_same_acknowledgment():
    script = (Path(__file__).resolve().parents[1] / "deploy" / "google-apps-script" / "Code.gs").read_text()
    for language in ("en", "es"):
        for line in NOTICES[language]["ack"].replace("{owner}", "${owner}").splitlines():
            assert line in script, line
        assert SUBJECTS[language]["ack"] in script


def test_an_outlook_style_thank_you_is_a_reply_not_a_forward(setup):
    checker, box, seen, _ = setup
    box.deliver(mail())
    checker.poll_once()
    answer_id = box.sent[0]["Message-ID"]
    quoted = f"Gracias!\n\nFrom: Scam check <{CHECKER}>\nSent: Monday, December 7\nTo: {MAMI}\nSubject: x"
    box.deliver(mail(body=quoted, subject="RE: x", extra={"In-Reply-To": answer_id}))
    checker.poll_once()
    assert len(seen) == 1 and box.sent[-1].get_content().strip() == notice("reply", "es", "Jason")


def test_a_reply_to_the_scripts_got_it_is_recognised(setup):
    checker, box, seen, _ = setup
    box.deliver(mail())  # its Message-ID is <abc123@mail.example.org>
    checker.poll_once()
    box.deliver(mail(body="ok gracias", subject="Re: Verificador: recibido",
                     extra={"References": "<abc123@mail.example.org> <ack-1@mail.gmail.example>"}))
    checker.poll_once()
    assert len(seen) == 1 and box.sent[-1].get_content().strip() == notice("reply", "es", "Jason")


def test_a_refused_address_doesnt_hold_up_anyone_else(setup):
    checker, box, seen, _ = setup
    box.refused.add(MAMI)
    mami = box.deliver(mail())
    box.deliver(mail(sender=TIO, auth=PASS))
    checker.poll_once()
    assert len(seen) == 2 and [m["To"] for m in box.sent if not is_guardian(m)] == [OWNER, TIO]
    assert checker.records.get(mami)["status"] == "failed" and mami in box.removed


def test_a_failing_alert_never_holds_up_answers(setup):
    checker, box, seen, _ = setup
    box.failing.add(OWNER)
    box.deliver(mail(auth="mx.google.com; dmarc=fail header.from=example.org"))  # triggers an alert
    box.deliver(mail())
    checker.poll_once()
    assert [m["To"] for m in box.sent] == [MAMI] and len(seen) == 1


# Adding and removing people by email from the owner's phone

OWNER_PASS = PASS.replace("example.org", "example.net")
MARIA = "maria@example.org"


def command(subject, *, sender=OWNER, auth=OWNER_PASS, **kwargs) -> bytes:
    return mail(sender=sender, auth=auth, subject=subject, body="", **kwargs)


def test_owner_adds_someone_and_their_waiting_message_is_answered(setup, family_file):
    checker, box, seen, _ = setup
    first = box.deliver(mail(sender=MARIA, auth=PASS), age_s=120)  # she wrote before being added
    order = box.deliver(command(f"add {MARIA} es María José"), age_s=60)
    checker.poll_once()
    assert checker.family[MARIA] == Member("María José", "es", 10)
    assert family_list.load(family_file)[MARIA] == Member("María José", "es", 10)
    assert family_file.stat().st_mode & 0o777 == 0o600
    assert len(seen) == 1 and len(box.to(MARIA)) == 1 and first in box.removed
    assert order not in box.removed  # kept a while so the Google script sees it too
    assert alerts(box) == []  # the Google script replies to commands, not this side


def test_a_command_is_carried_out_once_and_deleted_later(setup, family_file):
    checker, box, _, _ = setup
    key = box.deliver(command(f"add {MARIA} en"), age_s=service.COMMAND_KEEP_S + 1)
    checker.poll_once()
    assert checker.family[MARIA].name == "maria" and key in box.removed
    checker.family.pop(MARIA)
    box.removed.remove(key)
    checker.poll_once()
    assert MARIA not in checker.family  # not done twice


def test_owner_removes_someone(setup, family_file):
    checker, box, seen, _ = setup
    box.deliver(command(f"remove {TIO}"))
    box.deliver(mail(sender=TIO), age_s=1)
    checker.poll_once()
    assert TIO not in checker.family and MAMI in checker.family
    assert TIO not in family_list.load(family_file) and seen == []


@pytest.mark.parametrize("kwargs", [
    {"auth": "mx.google.com; dmarc=fail header.from=example.net"},  # someone faking the owner
    {"auth": None},
    {"sender": MAMI, "auth": PASS},  # only the owner can add people
    {"extra": {"Auto-Submitted": "auto-replied"}},
])
def test_only_the_real_owner_can_add_people(setup, family_file, kwargs):
    checker, box, _, _ = setup
    box.deliver(command(f"add {MARIA} es Maria", **kwargs))
    checker.poll_once()
    assert MARIA not in checker.family and not family_file.exists()


def test_an_unreadable_command_changes_nothing(setup, family_file):
    checker, box, seen, _ = setup
    box.deliver(command("add maria es"))
    checker.poll_once()
    assert checker.family == FAMILY and not family_file.exists() and seen == [] and box.sent == []


@pytest.mark.parametrize("subject, expected", [
    ("add maria@example.org es María José", Command("add", "maria@example.org", "es", "María José")),
    ("ADD Maria@Example.org EN", Command("add", "maria@example.org", "en", "maria")),
    ("remove maria@example.org", Command("remove", "maria@example.org")),
    ("list", Command("list")),
    ("Help", Command("help")),
    ("add maria@example.org fr Maria", None),
    ("add maria es Maria", None),
    ("add <maria@example.org> es Maria", None),
    ("add maria@example.org es Maria, Tio", None),
    ("add maria@example.org es 123", None),
    ("remove maria@example.org now", None),
    ("list everyone", None),
])
def test_commands_are_read_strictly(subject, expected):
    if expected is None:
        with pytest.raises(CommandError):
            parse_command(subject)
    else:
        assert parse_command(subject) == expected


def test_the_family_list_file_round_trips():
    family = {MAMI: Member("Mami", "es", 3), TIO: Member("Tío Juan", "en", 10)}
    assert parse(family_list.render(family)) == family
    assert family_list.load(Path("/nonexistent/family.csv")) == {}


def test_a_long_gap_between_looks_means_the_computer_slept():
    assert not service.slept(1000, 1000 + service.POLL_S + 5)  # a normal pause, or a slow check
    assert service.slept(1000, 1000 + 8 * 3600)  # overnight sleep: reconnect at once


def test_a_picture_pasted_into_the_email_counts_like_an_attached_one(setup):
    checker, box, seen, _ = setup
    msg = EmailMessage()
    msg["Authentication-Results"] = PASS
    msg["From"] = MAMI
    msg["Subject"] = "mire"
    msg.set_content("mire esto")
    msg.add_alternative('<p>mire esto</p><img src="cid:shot1@example.org">', subtype="html")
    msg.get_payload()[1].add_related(qr_png("https://pay.example.net/x"), maintype="image", subtype="png",
                                     cid="<shot1@example.org>")
    box.deliver(bytes(msg))
    checker.poll_once()
    [evidence] = seen
    assert evidence.kind == "screenshot" and len(evidence.pictures) == 1
