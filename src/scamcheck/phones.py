"""Facts about a phone number, from Google's offline phone-number data.

Plain code, no AI, no network: it never calls or texts the number. It can't tell
who owns or uses a number; that limit is spelled out in every answer.
"""

from __future__ import annotations

import re

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat, PhoneNumberType, carrier, geocoder

MAX_INPUT_CHARS = 40

_LINE_TYPES = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "mobile or landline (this country's numbers don't say which)",
    PhoneNumberType.TOLL_FREE: "toll-free",
    PhoneNumberType.PREMIUM_RATE: "premium-rate (calling or texting it costs extra)",
    PhoneNumberType.SHARED_COST: "shared-cost",
    PhoneNumberType.VOIP: "internet phone (VoIP)",
    PhoneNumberType.PERSONAL_NUMBER: "personal forwarding number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "company switchboard number",
    PhoneNumberType.VOICEMAIL: "voicemail",
}

LIMITS = (
    "These are facts about the number itself, not about who uses it. Sender numbers and "
    "caller ID can be faked, and numbers can move to another carrier."
)


def phone_facts(written: str, default_region: str = "US") -> dict:
    text = written.strip()[:MAX_INPUT_CHARS]
    digits = re.sub(r"\D", "", text)
    if not digits:
        return {"number_as_written": text, "error": "No digits found."}

    if not text.startswith("+") and 3 <= len(digits) <= 6:
        return {
            "number_as_written": text,
            "kind": "short code",
            "note": "A 3- to 6-digit number. Businesses rent these to send texts in bulk, and "
            "phone companies vet them. A short code alone doesn't prove who sent the message.",
        }

    try:
        number = phonenumbers.parse(text, default_region)
    except NumberParseException:
        return {"number_as_written": text, "error": "Not a phone number that can be read."}

    region = phonenumbers.region_code_for_number(number)
    line_type = phonenumbers.number_type(number)
    valid = phonenumbers.is_valid_number(number)
    flags = []
    if not valid:
        flags.append("not_a_valid_number")
    if line_type == PhoneNumberType.PREMIUM_RATE:
        flags.append("premium_rate_calling_or_texting_costs_extra")
    if number.country_code == 1 and region not in ("US", "CA", None):
        # Looks like a US number, but calls may be charged as international.
        flags.append("plus_1_number_outside_the_us_and_canada")

    return {
        "number_as_written": text,
        "international_format": phonenumbers.format_number(number, PhoneNumberFormat.INTERNATIONAL),
        "valid_number": valid,
        # Toll-free and premium numbers aren't tied to one place, so they have no country name.
        "country": geocoder.country_name_for_number(number, "en") or f"not tied to one place ({region})",
        "area": geocoder.description_for_number(number, "en") or "not tied to one place",
        "line_type": _LINE_TYPES.get(line_type, "unknown"),
        "original_carrier": carrier.name_for_number(number, "en") or "unknown",
        "flags": flags,
        "limits": LIMITS,
    }


def to_e164(written: str, default_region: str = "US") -> str | None:
    """'809-555-0147' -> '+18095550147' (the standard international form), or None."""
    try:
        number = phonenumbers.parse(written.strip()[:MAX_INPUT_CHARS], default_region)
    except NumberParseException:
        return None
    if not phonenumbers.is_possible_number(number):
        return None
    return phonenumbers.format_number(number, PhoneNumberFormat.E164)


def find_phones(text: str, default_region: str = "US") -> set[str]:
    """Every phone number written in a text, in the standard international form."""
    return {
        phonenumbers.format_number(match.number, PhoneNumberFormat.E164)
        for match in phonenumbers.PhoneNumberMatcher(text, default_region)
    }
