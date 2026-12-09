"""The verdict format, the rule 5 check on the family reply, and the owner's report."""

from __future__ import annotations

import re

from .links import find_links
from .safebrowsing import ADVISORY

VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["scam", "suspicious", "no_signs_found"]},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "reasons": {
            "type": "array",
            "items": {"type": "string"},
            "description": "The two or three strongest findings, in plain words.",
        },
        "evidence": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding": {"type": "string"},
                    "source": {"type": "string", "description": "Tool name, or 'message content'."},
                },
                "required": ["finding", "source"],
                "additionalProperties": False,
            },
        },
        "action": {"type": "string", "description": "The one thing the person should do."},
        "family_reply": {"type": "string",
                         "description": "The reply for the family member: the verdict, then Why: with 2 to 4 short points, then what to do; under 150 words."},
        "language": {"type": "string", "enum": ["en", "es"]},
    },
    "required": ["verdict", "confidence", "reasons", "evidence", "action", "family_reply", "language"],
    "additionalProperties": False,
}

# Pre-written replies, used whenever the agent's own reply fails the rule 5 check
# or the check could not finish.
FALLBACK_REPLIES = {
    "en": {
        "scam": "This is a scam. Don't click anything, don't reply, and delete it.\n"
        "It shows clear signs of fraud.\n"
        "If you're worried about your account, contact the company using the number on the back "
        "of your card or its official app.",
        "suspicious": "This looks suspicious. Don't click anything or reply.\n"
        "Some things about it don't add up.\n"
        "If you need to check, contact the company using the number on the back of your card or "
        "its official app.",
        "no_signs_found": "I found no signs of a scam in this message.\n"
        "Still, never share passwords or codes with anyone who contacts you.\n"
        "If something feels off, contact the company using its official app or a number you "
        "already trust.",
    },
    "es": {  # Dominican Spanish, "usted" (respectful, as with older relatives)
        "scam": "Esto es una estafa. No toque nada, no responda y bórrelo.\n"
        "Tiene señales claras de fraude.\n"
        "Si le preocupa su cuenta, comuníquese con la empresa al número que aparece detrás de su "
        "tarjeta o por su aplicación oficial.",
        "suspicious": "Esto parece sospechoso. No toque nada ni responda.\n"
        "Hay cosas que no cuadran.\n"
        "Si necesita confirmar, comuníquese con la empresa al número que aparece detrás de su "
        "tarjeta o por su aplicación oficial.",
        "no_signs_found": "No encontré señales de estafa en este mensaje.\n"
        "Aun así, nunca comparta contraseñas ni códigos con nadie que le escriba o le llame.\n"
        "Si algo le parece raro, comuníquese con la empresa por su aplicación oficial o a un "
        "número que ya conoce.",
    },
}

# Credit lines some sources' terms require when their warning is used. Added by our
# code, after the rule 5 check; the owner's report gets the full credit with its link.
GOOGLE_CREDIT = "google_safe_browsing"
CREDIT_LINES = {
    GOOGLE_CREDIT: {"en": "Advisory provided by Google.",
                    "es": "Aviso proporcionado por Google (Advisory provided by Google)."},
}
CREDIT_REPORT = {GOOGLE_CREDIT: ADVISORY}


def add_credits(verdict: dict, credits: set[str], language: str) -> list[str]:
    """Append the required credit lines to a warning reply. Returns the report lines."""
    if verdict["verdict"] == "no_signs_found" or not credits:
        return []
    lines = [CREDIT_LINES[c][language] for c in sorted(credits)]
    verdict["family_reply"] = verdict["family_reply"].rstrip() + "\n\n" + "\n".join(lines)
    return [CREDIT_REPORT[c] for c in sorted(credits)]


# Rule 5 checks. Each pattern is something the family reply must never contain.
_FORBIDDEN = [
    (re.compile(r"\bsafe\b", re.IGNORECASE), 'says "safe"'),
    (re.compile(r"\b(es|son|está|están|parece|luce)\s+(muy\s+)?segur[oa]s?\b", re.IGNORECASE),
     'says "seguro" (safe)'),
    (re.compile(r"\bsin\s+peligro\b", re.IGNORECASE), 'says "sin peligro" (safe)'),
    (re.compile(r"https?://|www\.", re.IGNORECASE), "contains a link"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "contains an email address"),
    (re.compile(r"\+?\d[\d\s().-]{6,}\d"), "contains a phone number"),
]


def check_family_reply(reply: str) -> list[str]:
    """Return the rule 5 problems in a reply (empty list = the reply passes)."""
    problems = [problem for pattern, problem in _FORBIDDEN if pattern.search(reply)]
    if "contains a link" not in problems and find_links(reply):
        problems.append("contains a web address")  # any real web ending, e.g. "bank-help.top"
    return problems


def incomplete_verdict(language: str, why: str) -> dict:
    """The verdict when the check could not finish (plan section 6, Limits)."""
    return {
        "verdict": "suspicious",
        "confidence": "low",
        "reasons": [f"The check could not be completed: {why}."],
        "evidence": [],
        "action": "Don't click anything or reply until it's confirmed some other way.",
        "family_reply": FALLBACK_REPLIES[language]["suspicious"],
        "language": language,
    }


def _source(name: str) -> str:
    """'mcp__scamcheck__parse_email' -> 'parse_email'; 'message_content' -> 'message content'."""
    return name.rsplit("__", 1)[-1].replace("message_content", "message content")


def render_report(verdict: dict, run: dict) -> str:
    lines = [
        f"Verdict:    {verdict['verdict']} (confidence: {verdict['confidence']})",
        f"Action:     {verdict['action']}",
        "Reasons:",
        *[f"  - {reason}" for reason in verdict["reasons"]],
        "Evidence:",
        *[f"  - [{_source(item['source'])}] {item['finding']}" for item in verdict["evidence"]],
        "Steps the agent took:",
    ]
    lines += [f"  {i}. {step}" for i, step in enumerate(run["steps"], 1)] or ["  (none)"]
    lines += [
        f"Model: {run['model']}",
        f"Tools the agent could see: {', '.join(run['tools_seen']) or '(unknown)'}",
        f"Reply check (rule 5): {run['reply_check']}",
        f"Reply length: {len(verdict['family_reply'].split())} words (aim: under 150)",
        *[f"Credit: {credit}" for credit in run.get("credits", [])],
        *([f"Web searches: {run['web_searches']} (Exa, ${run.get('search_cost', 0):.3f} of the free monthly credit)"]
          if run.get("web_searches") else []),
        *([f"Sealed browser: {run.get('visits', 0)} page visit(s), {run.get('expands', 0)} link-follow(s)"]
          if run.get("visits") or run.get("expands") else []),
        *[f"Page screenshot: {path}" for path in run.get("page_screenshots", [])],
        *(["  (private folder, only you can open it; wiped when the computer restarts)"]
          if run.get("page_screenshots") else []),
        f"Run: {run['outcome']}, cost {_money(run['cost'])}; {run_summary(run)}",
    ]
    return "\n".join(lines)


def _money(cost: float | None) -> str:
    return f"${cost:.4f}" if cost is not None else "unknown"


def run_summary(run: dict) -> str:
    """Where a check's cost went: rounds, tool names, token counts. Never what it looked at
    (tool inputs hold message content, so only the names are kept)."""
    counts: dict[str, int] = {}
    for step in run.get("steps") or []:
        name = step.split("(", 1)[0]
        counts[name] = counts.get(name, 0) + 1
    used = ", ".join(f"{n} x{c}" if c > 1 else n for n, c in sorted(counts.items())) or "none"
    usage = run.get("usage") or {}
    cached = usage.get("cache_read_input_tokens") or 0
    read = (usage.get("input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0) + cached
    tokens = (f"; read {read / 1000:.0f}k tokens ({cached / read:.0%} at the cache discount), "
              f"wrote {(usage.get('output_tokens') or 0) / 1000:.1f}k") if read else ""
    return f"{run.get('turns') or 0} rounds, tools: {used}{tokens}"
