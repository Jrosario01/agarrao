"""The agent's tools (rule 2: these are the only tools it gets).

Tools read the message already loaded in memory, so the agent never has to copy
the message into a tool call. None of them contact a link (rule 3).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from claude_agent_sdk import SdkMcpTool, ToolAnnotations, tool

from .emailparse import email_facts
from .intake import Evidence
from .links import find_links
from .lookalike import check_address
from .phones import phone_facts
from .qr import read_codes

READ_ONLY = ToolAnnotations(readOnlyHint=True)  # lets the agent run them side by side


def _ok(data: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data, indent=1, ensure_ascii=False)}]}


def _error(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "is_error": True}


def build_tools(evidence: Evidence) -> list[SdkMcpTool]:
    """Create the tools for one investigation, bound to that message's evidence."""

    @tool(
        "parse_email",
        "Read the email being checked: sender, reply-to, return path, subject, date, "
        "sender authentication results (when present), whether it was forwarded, and each "
        "attachment's name, claimed type, real type, size, and fingerprint. Also returns "
        "warning flags. Attachments are never opened. Takes no input.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        annotations=READ_ONLY,
    )
    async def parse_email(args: dict[str, Any]) -> dict[str, Any]:
        if evidence.email is None:
            return _error("The message being checked is not an email file, so there is nothing to parse.")
        return _ok(email_facts(evidence.email, evidence.text))

    @tool(
        "extract_links",
        "List every link in the message being checked, including links hidden behind "
        "different display text, shorteners, lookalike letters, and other tricks. Never "
        "visits any link. Leave 'text' empty to use the loaded message. For a screenshot, "
        "pass the exact text of any web addresses you can read in it as 'text'.",
        {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Optional. Text to search for links, e.g. addresses read from a screenshot.",
                }
            },
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    )
    async def extract_links(args: dict[str, Any]) -> dict[str, Any]:
        text = (args.get("text") or "").strip()
        if text:
            links = find_links(text)
        elif evidence.kind == "screenshot":
            return _error("This is a screenshot. Pass the web addresses you can read in it as 'text'.")
        else:
            links = evidence.links
        return _ok({"count": len(links), "links": [asdict(link) for link in links]})

    @tool(
        "lookalike_check",
        "Check who really owns a web address or email address, and whether it imitates a "
        "well-known company: the company's name placed in someone else's address, look-alike "
        "letters or digits, one-letter misspellings, free sites anyone can create. Also says "
        "when an address is one of a company's official addresses. Reads the address text "
        "only; never visits it. Pass one address per call.",
        {
            "type": "object",
            "properties": {
                "address": {
                    "type": "string",
                    "description": "A link's real destination, a web address, or an email address.",
                }
            },
            "required": ["address"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    )
    async def lookalike_check(args: dict[str, Any]) -> dict[str, Any]:
        address = str(args.get("address") or "").strip()
        if not address:
            return _error("Pass the address to check as 'address'.")
        return _ok(check_address(address))

    @tool(
        "phone_info",
        "Facts about a phone number from the message: country, area, type of line (mobile, "
        "landline, toll-free, premium-rate), and original carrier. Never calls or texts it, and "
        "can't tell who owns it. Numbers without a country code are read as US numbers. Pass "
        "one number per call, written as in the message.",
        {
            "type": "object",
            "properties": {"number": {"type": "string", "description": "The phone number as written."}},
            "required": ["number"],
            "additionalProperties": False,
        },
        annotations=READ_ONLY,
    )
    async def phone_info(args: dict[str, Any]) -> dict[str, Any]:
        number = str(args.get("number") or "").strip()
        if not number:
            return _error("Pass the phone number as 'number'.")
        return _ok(phone_facts(number))

    @tool(
        "decode_qr",
        "Read every QR code in the screenshot, or in the pictures inside the email, and say "
        "what scanning each one would do (open a web page, call a number, pay in "
        "cryptocurrency...). Never follows them. Takes no input.",
        {"type": "object", "properties": {}, "additionalProperties": False},
        annotations=READ_ONLY,
    )
    async def decode_qr(args: dict[str, Any]) -> dict[str, Any]:
        if not evidence.pictures:
            return _error("The message being checked contains no pictures.")
        codes = []
        for number, picture in enumerate(evidence.pictures, 1):
            for code in read_codes(picture):
                codes.append({"picture": number, **code})
        return _ok({"pictures_checked": len(evidence.pictures), "codes_found": len(codes), "codes": codes})

    return [parse_email, extract_links, lookalike_check, phone_info, decode_qr]
