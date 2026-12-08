"""Rule 4: pictures are confirmed by their contents and redrawn before use."""

from io import BytesIO

import pytest
from helpers import email_with, qr_png
from PIL import Image

from scamcheck.images import MAX_SIDE, NotAPicture, clean_copy
from scamcheck.intake import CannotCheck, load


def test_text_pretending_to_be_a_picture_is_refused(tmp_path):
    fake = tmp_path / "photo.png"
    fake.write_text("I am text with a picture's name")
    with pytest.raises(CannotCheck):
        load(fake)


def test_clean_copy_drops_hidden_location_data():
    exif = Image.Exif()
    exif[0x8825] = {2: (18.0, 28.0, 0.0)}  # GPS location
    buffer = BytesIO()
    Image.new("RGB", (60, 60), "red").save(buffer, format="JPEG", exif=exif)
    assert 0x8825 in Image.open(BytesIO(buffer.getvalue())).getexif()
    copy = Image.open(BytesIO(clean_copy(buffer.getvalue())))
    assert copy.format == "PNG"
    assert 0x8825 not in copy.getexif()


@pytest.mark.filterwarnings("ignore::PIL.Image.DecompressionBombWarning")  # the warning is expected
def test_huge_pictures_are_refused():
    buffer = BytesIO()
    Image.new("1", (8000, 6000)).save(buffer, format="PNG")  # 48 million pixels, tiny file
    with pytest.raises(NotAPicture):
        clean_copy(buffer.getvalue())


def test_clean_copy_is_shrunk_to_the_size_limit():
    buffer = BytesIO()
    Image.new("RGB", (3000, 1000), "white").save(buffer, format="PNG")
    assert max(Image.open(BytesIO(clean_copy(buffer.getvalue()))).size) == MAX_SIDE


def test_email_pictures_are_cleaned_and_fakes_skipped(tmp_path):
    path = tmp_path / "with-pictures.eml"
    path.write_bytes(email_with(pictures=[qr_png("https://pay.example.com/x")], fake_picture=True))
    evidence = load(path)
    assert len(evidence.pictures) == 1
    assert Image.open(BytesIO(evidence.pictures[0])).format == "PNG"
    assert any("decode_qr" in note for note in evidence.notes)


# --- the sealed picture box -----------------------------------------------------------

import ast
import base64
import struct
from pathlib import Path

from scamcheck import images


def test_this_computer_never_decodes_pictures():
    """Only the picture box may load a picture library (rule 4)."""
    source = Path(images.__file__).parent
    for module in source.glob("*.py"):
        for node in ast.walk(ast.parse(module.read_text())):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            for name in names:
                assert not name.split(".")[0] in ("PIL", "zxingcpp", "cv2"), f"{module.name} imports {name}"


def test_box_restrictions():
    args = images.box_args("scamcheck-pictures-x")
    joined = " ".join(args)
    for needed in ("--rm", "--runtime runsc-hostnet", "--network none", "--cap-drop ALL", "no-new-privileges", "--read-only",
                   "--memory 768m", "--pids-limit", "--user 65534:65534", "--ulimit core=0"):
        assert needed in joined, needed
    assert "-v" not in args and "--volume" not in joined and "--privileged" not in joined
    assert args[-1] == images.BOX_IMAGE


def png_header(width, height):
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", width, height) + b"\x08\x02\x00\x00\x00"


def test_box_answers_are_checked_without_decoding(monkeypatch):
    answers = [
        {"ok": True, "png": base64.b64encode(png_header(100, 80)).decode(), "codes": [{"type": "QRCode", "text": "hi"}, "junk"]},
        {"ok": True, "png": base64.b64encode(b"GIF89a not a png").decode()},
        {"ok": True, "png": base64.b64encode(png_header(5000, 10)).decode()},  # bigger than the box ever makes
        {"ok": False, "error": "not a readable picture (OSError)"},
        "junk",
    ]
    monkeypatch.setattr(images, "_run_box", lambda request: {"results": answers})
    results = images.clean_many([b"a", b"b", b"c", b"d", b"e", b"f"], read_codes=True)
    assert isinstance(results[0], images.CleanPicture) and results[0].codes == [{"type": "QRCode", "text": "hi"}]
    assert all(isinstance(r, images.NotAPicture) for r in results[1:])
    assert "no answer" in str(results[5])


def test_too_large_files_never_reach_the_box(monkeypatch):
    sent = []
    monkeypatch.setattr(images, "_run_box", lambda request: sent.append(request) or {"results": []})
    result = images.clean_many([b"x" * (images.MAX_FILE_BYTES + 1)])
    assert sent == [] and isinstance(result[0], images.NotAPicture)
