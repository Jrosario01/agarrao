"""Small builders for test pictures and emails (all fake, reserved example domains only)."""

import asyncio
import json
from email.message import EmailMessage
from io import BytesIO

import zxingcpp
from PIL import Image


def qr_png(text: str, size: int = 500) -> bytes:
    """A white picture with one QR code holding `text`."""
    code = zxingcpp.write_barcode_to_image(
        zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode), scale=6
    )
    canvas = Image.new("RGB", (size, size), "white")
    canvas.paste(Image.fromarray(code).convert("RGB"), (40, 40))
    buffer = BytesIO()
    canvas.save(buffer, format="PNG")
    return buffer.getvalue()


def email_with(*, html: str = "<p>Hello</p>", pictures: list[bytes] = (), fake_picture: bool = False) -> bytes:
    msg = EmailMessage()
    msg["From"] = "Notices <notice@sender.example.org>"
    msg["To"] = "you@example.com"
    msg["Subject"] = "Test"
    msg.set_content("Hello")
    msg.add_alternative(html, subtype="html")
    for number, picture in enumerate(pictures):
        msg.add_attachment(picture, maintype="image", subtype="png", filename=f"pic{number}.png")
    if fake_picture:  # claims to be a picture, but its bytes are text
        msg.add_attachment(b"not a picture at all", maintype="image", subtype="png", filename="fake.png")
    return bytes(msg)


def call(tool, args: dict | None = None) -> tuple[bool, object]:
    """Run one agent tool directly. Returns (is_error, parsed result or error text)."""
    result = asyncio.run(tool.handler(args or {}))
    text = result["content"][0]["text"]
    if result.get("is_error"):
        return True, text
    return False, json.loads(text)
