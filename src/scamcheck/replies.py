"""The emails the checker sends: verdict replies, fixed notes, and alerts to the owner.

Every family-facing text here passes the same rule 5 check as the agent's replies (a test
checks). Alerts to the owner never contain message content: who, when, what went wrong.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid


DEFAULT_OWNER_NAME = {"en": "the person who set this up for you", "es": "la persona que le preparó esto"}

# Fixed notes for the family. {owner} is OWNER_NAME from .env.
NOTICES = {
    "en": {
        # Same words as the Google script (deploy/google-apps-script/Code.gs), which normally
        # sends it; a test checks they match.
        "ack": "Got it, checking now.\n"
        "Until you get my answer, don't click, call, or reply to anything in it.\n"
        "If the answer takes more than 10 minutes, the checker may be off: it will answer when "
        "it's back. If it's urgent, ask {owner}.",
        "empty": "I didn't find a message to check.\n"
        "Forward the suspicious email to this address, or attach a screenshot of the text or "
        "WhatsApp message.",
        "voice": "I can't listen to voice notes yet.\n"
        "Please send a screenshot of the message, or type what it said.\n"
        "Until then, don't click, call, or reply to anything in it.",
        "unreadable": "I couldn't read the picture you sent.\n"
        "Please try another screenshot.\n"
        "Until then, don't click, call, or reply to anything in the message.",
        "limit": "You've reached today's limit of checks, so I can't check this one.\n"
        "Until it's confirmed some other way, don't click, call, or reply to anything in it.\n"
        "If it's urgent, ask {owner}.",
        "failed": "I couldn't finish checking this message.\n"
        "Until it's confirmed some other way, don't click, call, or reply to anything in it.\n"
        "{owner_cap} has been told.",
        "reply": "Thanks for your reply. I'm an automatic checker, so I can't read replies.\n"
        "To check another message, forward it to me or send a screenshot.\n"
        "If you already clicked a link or shared a password or code, contact {owner} now.",
        "late": "(Sorry for the slow answer: the checker was offline when your message arrived.)",
    },
    "es": {  # Dominican Spanish, "usted"
        "ack": "Recibido, lo estoy revisando.\n"
        "Hasta que reciba mi respuesta, no toque, no llame ni responda a nada de ese mensaje.\n"
        "Si la respuesta tarda más de 10 minutos, puede que el revisador esté apagado: le "
        "responderá cuando vuelva. Si es urgente, pregúntele a {owner}.",
        "empty": "No encontré ningún mensaje para revisar.\n"
        "Reenvíe el correo sospechoso a esta dirección, o adjunte una captura de pantalla del "
        "mensaje de texto o de WhatsApp.",
        "voice": "Todavía no puedo escuchar notas de voz.\n"
        "Por favor envíe una captura de pantalla del mensaje, o escriba lo que decía.\n"
        "Mientras tanto, no toque, no llame ni responda a nada de ese mensaje.",
        "unreadable": "No pude leer la imagen que me envió.\n"
        "Por favor intente con otra captura de pantalla.\n"
        "Mientras tanto, no toque, no llame ni responda a nada de ese mensaje.",
        "limit": "Ya llegó al límite de revisiones de hoy, así que no puedo revisar este.\n"
        "Hasta que se confirme de otra forma, no toque, no llame ni responda a nada de ese mensaje.\n"
        "Si es urgente, pregúntele a {owner}.",
        "failed": "No pude terminar de revisar este mensaje.\n"
        "Hasta que se confirme de otra forma, no toque, no llame ni responda a nada de ese mensaje.\n"
        "Ya le avisé a {owner}.",
        "reply": "Gracias por su respuesta. Soy un revisador automático, así que no puedo leer "
        "respuestas.\n"
        "Para revisar otro mensaje, reenvíemelo o envíe una captura de pantalla.\n"
        "Si ya tocó un enlace o compartió una contraseña o un código, comuníquese con {owner} ahora.",
        "late": "(Disculpe la demora: el revisador estaba apagado cuando llegó su mensaje.)",
    },
}
# Subjects are always our own words, never the message's (a scam's subject repeated from the
# checker's address could read like an endorsement). The verdict comes first, so it can be
# read in the inbox list without opening the email.
SUBJECTS = {
    "en": {"scam": "Scam check: this is a scam", "suspicious": "Scam check: this looks suspicious",
           "no_signs_found": "Scam check: no signs of a scam found", "ack": "Scam check: got it",
           "note": "Scam check"},
    "es": {"scam": "Revisión: esto es una estafa", "suspicious": "Revisión: esto parece sospechoso",
           "no_signs_found": "Revisión: no encontré señales de estafa", "ack": "Revisión: recibido",
           "note": "Revisión de estafa"},
}
ALERT_SUBJECT = "Scam checker: "
_MESSAGE_ID = re.compile(r"<[^<>\s]{1,250}>")


def notice(name: str, language: str, owner_name: str = "") -> str:
    owner = owner_name or DEFAULT_OWNER_NAME[language]
    return NOTICES[language][name].format(owner=owner, owner_cap=owner[:1].upper() + owner[1:])


def family_email(own_address: str, to: str, body: str, *, language: str, kind: str,
                 their_message_id: str = "") -> EmailMessage:
    """`kind`: a verdict, "ack", or "note" (picks the subject)."""
    msg = EmailMessage()
    msg["From"] = own_address
    msg["To"] = to  # the address on the family list, never a Reply-To from the message
    msg["Subject"] = SUBJECTS[language][kind]
    if _MESSAGE_ID.fullmatch(their_message_id):  # keeps it in the same conversation in most mail apps
        msg["In-Reply-To"] = their_message_id
        msg["References"] = their_message_id
    _automatic(msg, own_address)
    msg.set_content(body)
    return msg


def owner_alert(own_address: str, owner_address: str, subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = own_address
    msg["To"] = owner_address
    msg["Subject"] = ALERT_SUBJECT + subject
    _automatic(msg, own_address)
    msg.set_content(body + "\n\nNo message content is included in alerts. "
                    "Details: uv run mailbox status, and journalctl --user -u scamcheck-mailbox")
    return msg


def _automatic(msg: EmailMessage, own_address: str) -> None:
    # Tells other mail programs not to auto-reply (no out-of-office loops).
    msg["Auto-Submitted"] = "auto-replied"
    msg["Date"] = format_datetime(datetime.now(UTC))  # UTC: doesn't reveal this computer's time zone
    # Made from the checker's own domain, not this computer's name.
    msg["Message-ID"] = make_msgid(domain=own_address.rsplit("@", 1)[-1])
