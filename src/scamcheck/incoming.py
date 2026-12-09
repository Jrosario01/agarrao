"""What to do with one email that arrived in the checker's inbox (M4). Plain code, no AI.

Three outcomes: check it, answer with a fixed note (nothing to check, a voice note, a reply
to an earlier answer), or ignore it (not from someone on the family list, failed the sender
check, or an automatic message such as a bounce or an out-of-office reply). Ignored
messages get no reply at all.

Everything stays in memory (rule 6).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import getaddresses

from .domains import registered_domain
from .emailparse import attachments, body_and_links, load_email, looks_forwarded, real_file_type
from .family import Member
from .intake import AUDIO_SUFFIXES, MAX_RECORDINGS, Evidence, from_email, from_screenshots, from_voice

# The receiving mail server (Gmail) writes this name at the start of the authentication
# results it adds on top of every arriving email.
GMAIL_AUTHSERV = "mx.google.com"
MAX_SCREENSHOTS = 5
# The family member's own email: only these headers are kept when it's checked. The rest
# (sender, recipients, delivery trail, authentication) describes the family member, not
# the suspicious message.
_KEPT_HEADERS = {"subject", "date", "mime-version", "content-type", "content-transfer-encoding"}
_AUDIO_SUFFIXES = tuple(sorted(AUDIO_SUFFIXES))
_VIDEO_SUFFIXES = (".mov", ".mp4", ".m4v", ".avi", ".mkv", ".webm")
_COMMENT = re.compile(r"\([^()]*\)")
_METHODS = ("dmarc", "dkim", "spf")
_MESSAGE_ID = re.compile(r"<[^<>\s]+>")

NOT_LISTED = "sender not on the family list"

NOTE_FORWARDED = ("A family member emailed this to the checker. Their own email's sender details "
                  "and authentication results were removed: they describe the family member, not "
                  "the suspicious message. Any words the family member added are evidence too.")
NOTE_PASTED = ("A family member wrote or pasted this into an email to the checker; it wasn't forwarded. "
               "It may be a copy of a message they got, or them describing what happened. Their own "
               "email's details were removed: they describe the family member, not the suspicious "
               "message, so who first sent it can't be seen. Don't say it was forwarded.")
NOTE_ATTACHED = ("A family member forwarded this email as an attachment, so its original headers "
                 "are included. Judge them like any other part of the message.")
NOTE_VOICE = ("A family member emailed this voice note, turned into text by speech-to-text, which can "
              "mishear names, numbers and web addresses. It may be them describing something that "
              "happened to them, or a recording someone sent them (forwarded from WhatsApp). Any words "
              "they wrote in the email, other attachments, and pictures come with it; they're evidence too.")
NOTE_SCREENSHOT = ("A family member emailed this screenshot. Any words they wrote in the email, and "
                   "any other attachments, come after the picture(s); they're evidence too.")


@dataclass
class Incoming:
    action: str  # "check", "notice", or "ignore"
    why: str  # short reason for the owner's log; never message content
    member: Member | None = None
    address: str = ""  # the registered address it came from: the reply goes here
    notice: str = ""  # which fixed reply, for action "notice"
    message_id: str = ""  # the family member's email, so the reply joins the same conversation
    msg: EmailMessage | None = field(default=None, repr=False)
    content: str = ""  # "attached_email", "email", or "screenshot"


def authentication_results(header: str) -> tuple[str, list[tuple[str, str, dict[str, str]]]] | None:
    """('mx.google.com', [('dkim', 'pass', {'header.i': '@example.com'}), ...]), or None when
    the header could hide something. Parts of it repeat what the sender chose (the address
    the message came from), so quotes or escapes, which could smuggle a ';' and a fake result
    into an address, are refused, and every result name must stand where a result goes."""
    if '"' in header or "\\" in header:
        return None
    text = _COMMENT.sub(" ", header)
    if "(" in text or ")" in text:  # nested or unbalanced comments
        return None
    parts = [part.strip() for part in text.split(";")]
    server = parts[0].split()[0].lower() if parts and parts[0] else ""
    results = []
    for part in parts[1:]:
        tokens = part.split()
        if not tokens or "=" not in tokens[0]:
            continue
        method, _, result = tokens[0].partition("=")
        properties = {}
        for token in tokens[1:]:
            name, equals, value = token.partition("=")
            if equals:
                properties[name.lower()] = value.lower()
        results.append((method.lower(), result.lower(), properties))
    for method in _METHODS:
        written = len(re.findall(rf"\b{method}=", text, re.IGNORECASE))
        if written != sum(1 for found, _, _ in results if found == method):
            return None
    return server, results


def sender_verified(msg: EmailMessage, address: str, server: str = GMAIL_AUTHSERV) -> bool:
    """Did the sender's own mail service vouch for this address (DMARC, or a matching DKIM
    signature)? Read only from the topmost authentication results, which Gmail added on
    arrival; lower ones could have been written by anyone."""
    headers = msg.get_all("Authentication-Results") or []
    parsed = authentication_results(str(headers[0])) if headers else None
    if parsed is None or parsed[0] != server:
        return False
    _, results = parsed
    if sum(1 for method, _, _ in results if method == "dmarc") > 1:
        return False
    domain = address.rsplit("@", 1)[-1].lower()
    for method, result, properties in results:
        if result != "pass":
            continue
        if method == "dmarc" and properties.get("header.from") == domain:
            return True
        if method == "dkim":
            signer = properties.get("header.d") or properties.get("header.i", "").rsplit("@", 1)[-1]
            if signer and registered_domain(signer) == registered_domain(domain):
                return True
    return False


def is_automatic(msg: EmailMessage) -> bool:
    """Bounces, out-of-office replies, mailing lists: never answered (no reply loops)."""
    if str(msg.get("Auto-Submitted", "no")).strip().lower() not in {"", "no"}:
        return True
    if str(msg.get("Precedence", "")).strip().lower() in {"bulk", "junk", "list", "auto_reply"}:
        return True
    if msg.get("X-Autoreply") or msg.get("X-Autorespond") or msg.get("List-Id"):
        return True
    return msg.get_content_type() == "multipart/report"


def _single_sender(msg: EmailMessage) -> str | None:
    addresses = [address for _, address in getaddresses([str(v) for v in msg.get_all("From", [])])]
    if len(addresses) != 1 or "@" not in addresses[0]:
        return None
    return addresses[0].strip().lower()


def sender(msg: EmailMessage, family: dict[str, Member], own_address: str) -> Incoming:
    """Who sent it, from the headers alone: 'ignore', or 'check' with the family member."""
    try:
        address = _single_sender(msg)
    except Exception:  # a broken header can't come from a family member's normal mail app
        return Incoming("ignore", "unreadable sender")
    if address is None:
        return Incoming("ignore", "no single sender address")
    if address == own_address.lower():
        return Incoming("ignore", "sent by the checker itself")
    if is_automatic(msg):
        return Incoming("ignore", "automatic message (bounce, out-of-office, list)")
    member = family.get(address)
    if member is None:
        return Incoming("ignore", NOT_LISTED)
    if not sender_verified(msg, address):
        return Incoming("ignore", "failed the sender check (possibly a fake sender)", member=member,
                        address=address)
    return Incoming("check", "", member=member, address=address,
                    message_id=str(msg.get("Message-ID", "")).strip())


def _attached_email(msg: EmailMessage) -> EmailMessage | None:
    """An email the family member attached themselves (their app's "forward as attachment"):
    only one attached directly to their own message counts, never one buried deeper."""
    for part in msg.iter_attachments():
        if part.get_content_type() == "message/rfc822":
            inner = part.get_content()
            if isinstance(inner, EmailMessage):
                return inner
    return None


def _is_video(part: EmailMessage, name: str, kind: str) -> bool:
    return (part.get_content_maintype() == "video" or name.endswith(_VIDEO_SUFFIXES)
            or (kind == "MP4 or MOV video" and part.get_content_maintype() != "audio"))


def _videos(msg: EmailMessage) -> int:
    """How many videos (e.g. an iPhone screen recording): never opened, and not checked."""
    count = 0
    for part in msg.walk():
        payload = None if part.is_multipart() else part.get_payload(decode=True)
        if isinstance(payload, bytes):
            name = (part.get_filename() or "").lower()
            kind = real_file_type(payload[:32])
            if not _is_recording(part, name, kind) and _is_video(part, name, kind):
                count += 1
    return count


def _is_recording(part: EmailMessage, name: str, kind: str) -> bool:
    """By its type, its name, or its first bytes (some phones send recordings with no type
    or name). The voice box confirms it from the contents."""
    return (part.get_content_maintype() == "audio" or name.endswith(_AUDIO_SUFFIXES)
            or kind.endswith(" audio"))


def _parts(msg: EmailMessage) -> tuple[list[bytes], list[bytes]]:
    """(picture files, voice recordings). Pictures are judged by their contents here;
    recordings by their type, name, or first bytes here, and by their contents in the
    voice box."""
    pictures, audio = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        name = (part.get_filename() or "").lower()
        kind = real_file_type(payload[:32])
        if kind.endswith(" picture"):
            pictures.append(payload)
        elif _is_recording(part, name, kind):
            audio.append(payload)
    return pictures, audio


def _other_attachments(msg: EmailMessage) -> list[dict]:
    """Attachments that aren't pictures or recordings: reported by fingerprint only (rule 4)."""
    return [item for item in attachments(msg)
            if not item["real_type_from_first_bytes"].endswith(" picture")
            and not item["real_type_from_first_bytes"].endswith(" audio")
            and not item["claimed_type"].startswith("audio/")
            and not item["name"].lower().endswith(_AUDIO_SUFFIXES)]


def _replies_to_us(msg: EmailMessage, ours: Callable[[str], bool]) -> bool:
    references = f"{msg.get('In-Reply-To', '')} {msg.get('References', '')}"
    return any(ours(message_id) for message_id in _MESSAGE_ID.findall(references))


def classify(raw: bytes, family: dict[str, Member], own_address: str, *,
             ours: Callable[[str], bool] = lambda message_id: False) -> Incoming:
    """`ours` says whether a Message-ID belongs to a conversation the checker already
    answered: its own replies, and the family messages it handled (a reply to the Google
    script's "Got it" refers back to the family member's original message)."""
    try:
        msg = load_email(raw)
    except Exception:
        return Incoming("ignore", "unreadable email")
    found = sender(msg, family, own_address)
    if found.action == "ignore":
        return found
    found.msg = msg
    text, _ = body_and_links(msg)
    pictures, audio = _parts(msg)
    forwarded = looks_forwarded(text)
    attached = _attached_email(msg) is not None
    # First: a reply to one of the checker's answers or acknowledgments (some mail apps quote
    # a reply the same way they quote a forward, so this comes before the forward test).
    if _replies_to_us(msg, ours) and not (pictures or audio or attached or _other_attachments(msg)):
        found.action, found.notice, found.why = "notice", "reply", "a reply to an earlier answer"
    elif not forwarded and attached:
        found.content, found.why = "attached_email", "email forwarded as an attachment"
    elif forwarded:
        found.content, found.why = "email", "forwarded email"
    elif audio:
        found.content, found.why = "voice", f"{min(len(audio), MAX_RECORDINGS)} voice note(s)" + (
            f" and {min(len(pictures), MAX_SCREENSHOTS)} picture(s)" if pictures else "")
    elif pictures:
        found.content, found.why = "screenshot", f"{min(len(pictures), MAX_SCREENSHOTS)} screenshot(s)"
    elif not text.strip() and _videos(msg):
        found.action, found.notice, found.why = "notice", "video", "a video (can't be checked)"
    elif text.strip() or _other_attachments(msg):
        found.content, found.why = "email", "message written or pasted in the email"
    else:
        found.action, found.notice, found.why = "notice", "empty", "nothing to check"
    return found


def evidence_for(incoming: Incoming, private_emails: set[str]) -> Evidence:
    """The evidence for the agent. May raise PictureBoxUnavailable or VoiceBoxUnavailable
    (try again later), or CannotCheck (nothing readable; UnclearVoice and UnreadableVoice for
    voice notes)."""
    msg = incoming.msg
    assert msg is not None and incoming.action == "check"
    if incoming.content == "attached_email":
        evidence = from_email(_attached_email(msg), "emailed message", private_emails=private_emails)
        evidence.notes.insert(0, NOTE_ATTACHED)
        return evidence
    if incoming.content in {"screenshot", "voice"}:
        pictures, recordings = _parts(msg)
        words, _ = body_and_links(msg)
        others = _other_attachments(msg)
        if others:  # never opened: name, type and fingerprint only (rule 4)
            words += "\n\nOther attachments (never opened):\n" + "\n".join(
                f"- {item['name']}: {item['real_type_from_first_bytes']}, {item['size_bytes']} bytes, "
                f"fingerprint {item['sha256_fingerprint']}" for item in others)
    if incoming.content == "voice":
        evidence = from_voice(recordings, "emailed voice note", words=words, pictures=pictures[:MAX_SCREENSHOTS],
                              language_hint=incoming.member.language, private_emails=private_emails)
        evidence.known_fingerprints.update(item["sha256_fingerprint"] for item in others)
        evidence.notes.insert(0, NOTE_VOICE)
        return evidence
    if incoming.content == "screenshot":
        evidence = from_screenshots(pictures[:MAX_SCREENSHOTS], "emailed screenshot", words=words,
                                    private_emails=private_emails)
        evidence.known_fingerprints.update(item["sha256_fingerprint"] for item in others)
        evidence.notes.insert(0, NOTE_SCREENSHOT)
        if len(pictures) > MAX_SCREENSHOTS:
            evidence.notes.append(f"Only the first {MAX_SCREENSHOTS} pictures are shown.")
        return evidence
    forwarded = looks_forwarded(body_and_links(msg)[0])
    for name in {key.lower() for key in msg.keys()} - _KEPT_HEADERS:
        del msg[name]
    evidence = from_email(msg, "emailed message", private_emails=private_emails)
    evidence.notes.insert(0, NOTE_FORWARDED if forwarded else NOTE_PASTED)
    return evidence
