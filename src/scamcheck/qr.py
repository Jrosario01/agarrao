"""Read QR codes in pictures. Plain code, no AI, no network.

Only ever reads the clean copies made in images.py (rule 4), and never follows
what a code points to.
"""

from __future__ import annotations

from dataclasses import asdict
from io import BytesIO

import zxingcpp
from PIL import Image

from .links import find_links

MAX_TEXT_CHARS = 2000

# What scanning the code would make a phone do, judged by how its text starts.
_ACTIONS = [
    (("http://", "https://", "www."), "opens a web page"),
    (("tel:",), "calls a phone number"),
    (("sms:", "smsto:", "mms:", "mmsto:"), "starts a text message"),
    (("mailto:", "matmsg:"), "starts an email"),
    (("wifi:",), "joins a Wi-Fi network"),
    (("bitcoin:", "ethereum:", "litecoin:", "bitcoincash:", "dogecoin:", "monero:", "tron:", "usdt:"),
     "asks for a cryptocurrency payment"),
    (("begin:vcard", "mecard:"), "adds a contact"),
    (("geo:",), "opens a map location"),
]


def _action(text: str) -> str:
    start = text.lstrip().lower()
    for prefixes, action in _ACTIONS:
        if start.startswith(prefixes):
            return action
    return "contains a web address" if find_links(text) else "shows text"


def read_codes(picture: bytes) -> list[dict]:
    """Every QR-style code in one clean picture copy."""
    with Image.open(BytesIO(picture)) as image:
        codes = zxingcpp.read_barcodes(image.convert("RGB"), formats=zxingcpp.AllMatrix)
    found = []
    for code in codes:
        text = code.text[:MAX_TEXT_CHARS]
        found.append({
            "type": str(code.format),
            "text": text,
            "what_scanning_it_does": _action(text),
            "links": [asdict(link) for link in find_links(text)],
        })
    return found
