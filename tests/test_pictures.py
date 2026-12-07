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
