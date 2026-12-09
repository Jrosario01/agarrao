"""M6, "I already clicked": a family member replies to an answer saying what they did.

A small AI read of their reply (agent.read_reply) can only pick from the fixed menu below,
so nothing in the reply can make the checker say anything new. Each choice has pre-written
steps, in English and Dominican Spanish ("usted"). The owner is alerted with the choices
only, never the reply's words (rule 6).
"""

from __future__ import annotations

import re
from email.message import EmailMessage

from .emailparse import body_and_links

MAX_REPLY_CHARS = 1500  # a reply saying what happened is short; the rest is quoting or junk

# What they report having done. The descriptions are what the AI reads; the labels go in
# the owner's alert ("Mami may have given a code").
DID = {
    "nothing_done": ("they say thanks, ask a question, or say they didn't do anything", ""),
    "tapped_link": ("they tapped or opened a link", "tapped a link"),
    "typed_password": ("they typed or gave a password or PIN", "typed a password"),
    "gave_code": ("they gave or read out a code that was sent to them (bank, WhatsApp, email...)", "given a code"),
    "sent_money": ("they sent or paid money: a transfer, a payment app, gift cards, or crypto", "sent money"),
    "gave_card_details": ("they gave card numbers or details", "given card details"),
    "gave_personal_details": ("they gave an ID number (cédula, Social Security), date of birth, address, "
                              "or similar", "given personal details"),
    "installed_app": ("they installed an app, or let someone see or control their phone or computer",
                      "installed something or given remote access"),
    "talked_to_them": ("they called the number, answered, or replied to the scammer, without giving any of "
                       "the above", "talked to the scammer"),
    "something_else": ("they did something else, or it's unclear what or whether they did something",
                       "done something (unclear what)"),
}
ACTIONS = [key for key in DID if key != "nothing_done"]

STEPS = {
    "en": {
        "intro": "Thank you for telling me. Do this now:",
        "tapped_link": "- You opened the link: close that page and don't type anything on it. If something "
        "downloaded, don't open it.",
        "typed_password": "- You typed a password: change it now in the company's official app, and anywhere "
        "else you use the same one.",
        "gave_code": "- You gave a code: contact that company now, through its official app or the number on "
        "the back of your card, and tell them someone else has your code. Ask them to lock the account. If it "
        "was a WhatsApp code, open WhatsApp and turn on two-step verification (Settings, then Account).",
        "sent_money": "- You sent money: call your bank now, at the number on the back of your card, and ask "
        "them to stop the payment. If you used a money transfer company or gift cards, call that company too. "
        "The sooner, the better.",
        "gave_card_details": "- You gave card details: call the number on the back of the card now and ask "
        "them to cancel it and send you a new one.",
        "gave_personal_details": "- You gave personal details: be extra careful with calls and messages in the "
        "coming weeks. Scammers may use those details to sound real.",
        "installed_app": "- You installed something or let someone into your phone or computer: turn off its "
        "internet (Wi-Fi and data), and don't open your bank apps on it until {owner} helps you.",
        "talked_to_them": "- You talked to them: don't answer them again. Block the number if you can.",
        "something_else": "- Tell {owner} exactly what happened.",
        "closing": "{owner_cap} has been told and will contact you. Don't reply to the scammer, and never "
        "share passwords or codes with anyone.",
    },
    "es": {  # Dominican Spanish, "usted"
        "intro": "Gracias por avisarme. Haga esto ahora:",
        "tapped_link": "- Abrió el enlace: cierre esa página y no escriba nada en ella. Si se descargó algo, "
        "no lo abra.",
        "typed_password": "- Escribió una contraseña: cámbiela ahora en la aplicación oficial de esa empresa, "
        "y en cualquier otro lugar donde use la misma.",
        "gave_code": "- Dio un código: comuníquese ahora con esa empresa, por su aplicación oficial o al número "
        "que está detrás de su tarjeta, y dígales que otra persona tiene su código. Pídales que bloqueen la "
        "cuenta. Si era un código de WhatsApp, abra WhatsApp y active la verificación en dos pasos (Ajustes, "
        "luego Cuenta).",
        "sent_money": "- Mandó dinero: llame ahora a su banco, al número que está detrás de su tarjeta, y "
        "pídales que detengan el pago. Si lo mandó por una remesadora o con tarjetas de regalo, llame también "
        "a esa empresa. Mientras más rápido, mejor.",
        "gave_card_details": "- Dio los datos de su tarjeta: llame ahora al número que está detrás de la "
        "tarjeta y pida que la cancelen y le manden una nueva.",
        "gave_personal_details": "- Dio datos personales: tenga mucho cuidado con llamadas y mensajes en las "
        "próximas semanas. Los estafadores pueden usar esos datos para parecer reales.",
        "installed_app": "- Instaló algo o dejó que alguien entrara a su celular o computadora: apáguele el "
        "internet (wifi y datos), y no abra las aplicaciones del banco ahí hasta que {owner} le ayude.",
        "talked_to_them": "- Habló con ellos: no les responda más. Bloquee el número si puede.",
        "something_else": "- Cuéntele a {owner} exactamente lo que pasó.",
        "closing": "{owner_cap} ya sabe y se comunicará con usted. No le responda al estafador, y nunca "
        "comparta contraseñas ni códigos con nadie.",
    },
}

# Where the quoted earlier email starts in a reply: Gmail and Apple Mail ("On ... wrote:",
# "El ... escribió:", sometimes wrapped over two lines), Outlook ("From: ... Sent:", a line
# of underscores, "-----Original Message-----").
_QUOTE_START = re.compile(
    r"^[ \t]*(on|el)\b[^\n]{0,300}(\n[^\n]{0,300})?\b(wrote|escribió)\s*:[ \t]*$"
    r"|^[ \t]*-{2,}\s*(original message|mensaje original|forwarded message|mensaje reenviado)"
    r"|^[ \t]*_{10,}[ \t]*$"
    r"|^[ \t>*]*(from|de)\s*:[^\n]*\n[ \t>*]*(sent|enviado|date|fecha)\s*:",
    re.IGNORECASE | re.MULTILINE,
)


# Mail apps' own signature lines ("Sent with Proton Mail secure email.", "Sent from my iPhone").
# Only these known app lines: a person's own "Sent with Zelle $500" must never be cut.
_SIGNATURE = re.compile(
    r"^\s*(?:(?:sent|enviado)\s+(?:from|with|desde|con)\s+(?:my\s+|mi\s+)?"
    r"(?:iphone|ipad|android|galaxy|samsung|proton\s*mail|yahoo(?:\s+mail)?|outlook|aol|gmail|mail\s+for)\b.{0,60}"
    r"|(?:get|obtener)\s+outlook\s+(?:for|para)\s+\w+|--)\s*$", re.IGNORECASE)


# Invisible or unusual spaces some mail apps put in quote lines (no-break, narrow, zero-width).
_ODD_SPACES = re.compile(r"[\u00a0\u2000-\u200a\u202f\u205f\u3000]")
_INVISIBLE = re.compile(r"[\u200b-\u200d\u2060\ufeff]")
_HEADER_OPENING = re.compile(r"\b(?:On|El)\s")
_DATE_OR_TIME = re.compile(r"\b\d{1,2}:\d{2}\b|\b(?:19|20)\d\d\b")


def _quote_start(text: str, own_address: str) -> int:
    """Where the quoted earlier email starts. Besides the usual "On ... wrote:" lines: the
    first mention of the checker's own address, since what they reply to came from it (this
    also catches quote lines a mail app joined to the end of their sentence)."""
    match = _QUOTE_START.search(text)
    cut = match.start() if match else len(text)
    at = text.lower().find(own_address.lower()) if own_address else -1
    if 0 <= at < cut:
        line_start = text.rfind("\n", 0, at) + 1
        window = line_start
        for _ in range(2):  # a quote line can wrap over up to three lines
            window = text.rfind("\n", 0, max(window - 1, 0)) + 1
        # Its "On ..." or "El ...": a real quote line has a date or time before the address,
        # so everyday words ("El banco me llamó") are never taken for one.
        openings = [m for m in _HEADER_OPENING.finditer(text, window, at) if _DATE_OR_TIME.search(text, m.start(), at)]
        cut = openings[-1].start() if openings else line_start
    return cut


def reply_words(msg: EmailMessage, own_address: str = "") -> str:
    """Their own words: the reply without the quoted earlier emails or the mail app's signature.
    `own_address`: the checker's address."""
    text, _ = body_and_links(msg)
    text = _INVISIBLE.sub("", _ODD_SPACES.sub(" ", text.replace("\r\n", "\n").replace("\r", "\n")))
    text = text[:_quote_start(text, own_address)]
    kept = [line for line in text.splitlines() if not line.lstrip().startswith(">")]
    for number, line in enumerate(kept):
        if _SIGNATURE.match(line):
            kept = kept[:number]
            break
    return "\n".join(kept).strip()[:MAX_REPLY_CHARS]


_MESSAGE_ID = re.compile(r"<[^<>\s]{1,250}>")


def referenced(msg: EmailMessage) -> list[str]:
    """The emails a reply refers to, the one it directly answers first."""
    direct = _MESSAGE_ID.findall(str(msg.get("In-Reply-To", "")))
    return direct + _MESSAGE_ID.findall(str(msg.get("References", "")))[::-1]


def actions_in(did: list[str]) -> list[str]:
    """The things they did, in menu order; empty if they did nothing."""
    return [key for key in ACTIONS if key in did]


def steps_reply(actions: list[str], language: str, owner: str) -> str:
    texts = STEPS[language]
    lines = [texts["intro"], *(texts[a] for a in actions), "", texts["closing"]]
    return "\n".join(lines).format(owner=owner, owner_cap=owner[:1].upper() + owner[1:])


def owner_summary(actions: list[str]) -> str:
    """For the owner: "given a code and typed a password"."""
    labels = [DID[a][1] for a in actions]
    return ", ".join(labels[:-1]) + " and " + labels[-1] if len(labels) > 1 else labels[0]
