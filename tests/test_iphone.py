"""iPhones (2026-12-09: many family members use them). What iPhones send, checked the same
way as Android: HEIC camera photos, photos taken sideways, recordings with odd names or
none, screen recordings (videos), Apple Mail forwards. Free and offline."""

from email.message import EmailMessage
from io import BytesIO

import pillow_heif
import pytest
from PIL import Image
from test_mailbox import MAMI, PASS, mail, setup  # noqa: F401  (setup is a fixture)

from scamcheck import images
from scamcheck.emailparse import looks_forwarded, real_file_type
from scamcheck.replies import notice

CAF = b"caff\x00\x01\x00\x00desc" + b"\x00" * 40 + b"fake iPhone recording"
M4A = b"\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00" + b"\x00" * 40 + b"fake recording"
MOV = b"\x00\x00\x00\x14ftypqt  \x00\x00\x00\x00" + b"\x00" * 40 + b"fake screen recording"


def heic(size=(300, 200), color="blue") -> bytes:
    out = BytesIO()
    pillow_heif.from_pillow(Image.new("RGB", size, color)).save(out, quality=80)
    return out.getvalue()


def sideways_jpeg() -> bytes:
    """A photo stored wide, with a note saying 'turn me': how phones save upright photos."""
    exif = Image.Exif()
    exif[0x0112] = 6  # Orientation: rotate 90 degrees to show it the right way up
    out = BytesIO()
    Image.new("RGB", (400, 300), "green").save(out, "JPEG", exif=exif.tobytes())
    return out.getvalue()


def email_with(*attachments: tuple[bytes, str, str, str | None], body: str = "") -> bytes:
    msg = EmailMessage()
    msg["Authentication-Results"] = PASS
    msg["From"] = MAMI
    msg["Subject"] = ""
    msg.set_content(body)
    for raw, maintype, subtype, filename in attachments:
        msg.add_attachment(raw, maintype=maintype, subtype=subtype, filename=filename)
    return bytes(msg)


@pytest.mark.parametrize("head, kind", [
    (heic()[:32], "HEIC picture"), (M4A[:32], "M4A audio"), (CAF[:32], "CAF audio"), (MOV[:32], "MP4 or MOV video"),
    (b"OggS\x00\x02" + b"\x00" * 26, "Ogg audio"),
])
def test_iphone_files_are_recognised_by_their_contents(head, kind):
    assert real_file_type(head) == kind


def test_an_iphone_camera_photo_heic_is_checked_like_a_screenshot(setup):
    checker, box, seen, _ = setup
    box.deliver(email_with((heic(), "image", "heic", "IMG_0412.HEIC")))
    checker.poll_once()
    [evidence] = seen
    assert evidence.kind == "screenshot" and evidence.pictures[0].startswith(b"\x89PNG")


def test_a_photo_taken_sideways_is_turned_upright():
    clean = Image.open(BytesIO(images.clean_copy(sideways_jpeg())))
    assert clean.size == (300, 400)  # stored 400 wide, shown 300 wide and 400 tall


@pytest.mark.parametrize("raw, maintype, subtype, filename", [
    (M4A, "audio", "x-m4a", "Audio.m4a"),
    (CAF, "application", "octet-stream", None),  # no type and no name: known by its first bytes
    (b"OggS\x00\x02" + b"\x00" * 26, "application", "octet-stream", "PTT-20261209-WA0003"),
])
def test_iphone_recordings_are_found_whatever_they_are_called(setup, voice_box, raw, maintype, subtype, filename):
    checker, box, seen, _ = setup
    box.deliver(email_with((raw, maintype, subtype, filename)))
    checker.poll_once()
    [evidence] = seen
    assert evidence.kind == "voice" and len(voice_box.requests) == 1
    assert "never opened" not in evidence.text  # the recording isn't listed as an unopened attachment


def test_a_screen_recording_gets_a_note_and_costs_nothing(setup):
    checker, box, seen, _ = setup
    box.deliver(email_with((MOV, "video", "quicktime", "ScreenRecording_12-09-2026.MOV")))
    checker.poll_once()
    assert seen == []
    [reply] = box.sent
    assert reply.get_content().strip() == notice("video", "es", "Jason")


def test_a_screen_recording_with_words_still_gets_the_words_checked(setup):
    checker, box, seen, _ = setup
    box.deliver(email_with((MOV, "video", "quicktime", "clip.MOV"),
                           body="Me llegó esto: Su paquete está retenido, pague en https://usps-fee.example.net"))
    checker.poll_once()
    [evidence] = seen
    assert "usps-fee.example.net" in evidence.known_hosts


@pytest.mark.parametrize("text", [
    "¿Es real?\n\nBegin forwarded message:\n\nFrom: Banco <alerta@banco.example.net>\nSubject: Cuenta",
    "Inicio del mensaje reenviado:\n\nDe: Banco <alerta@banco.example.net>",
])
def test_iphone_mail_forwards_are_recognised(text):
    assert looks_forwarded(text)
