"""The real sealed picture box (Docker, no network used). Run with: uv run pytest -m sandbox"""

import subprocess
from io import BytesIO

import pytest
from helpers import qr_png
from PIL import Image
from test_iphone import heic, sideways_jpeg

from scamcheck import images

pytestmark = pytest.mark.sandbox


def png(size=(300, 200), color="red", **save):
    out = BytesIO()
    Image.new("RGB", size, color).save(out, "PNG", **save)
    return out.getvalue()


def test_real_box_cleans_reads_codes_and_refuses():
    exif = Image.Exif()
    exif[0x8825] = {2: (40.0, 26.0, 46.0)}  # GPS: where the photo was taken
    out = BytesIO()
    Image.new("RGB", (400, 300), "blue").save(out, "JPEG", exif=exif.tobytes())
    bomb = png((10_000, 5_000), "white")  # 50 million pixels in a small file
    results = images.clean_many([out.getvalue(), b"%PDF-1.7 pretending to be a picture", bomb,
                                 qr_png("https://pay.example.net/x")], read_codes=True)
    clean = Image.open(BytesIO(results[0].png))
    assert clean.format == "PNG" and clean.size == (400, 300) and not clean.getexif()
    assert isinstance(results[1], images.NotAPicture)
    assert isinstance(results[2], images.NotAPicture) and "too large" in str(results[2])
    assert results[3].codes == [{"type": "QRCode", "text": "https://pay.example.net/x"}]
    leftover = subprocess.run(["docker", "ps", "-a", "--filter", "name=scamcheck-pictures-", "--format", "{{.Names}}"],
                              capture_output=True, text=True).stdout.strip()
    assert leftover == ""


def test_box_has_no_network():
    args = images.box_args("scamcheck-pictures-nettest")
    image = args.pop()
    probe = "import socket\ntry:\n socket.create_connection(('1.1.1.1', 443), timeout=3)\n print('connected')\nexcept OSError as e:\n print('blocked', e.errno)"
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", probe], capture_output=True, text=True,
                         timeout=60).stdout
    assert out.startswith("blocked")


def test_box_runs_on_gvisor_not_this_computers_kernel():
    args = images.box_args("scamcheck-pictures-kerneltest")
    image = args.pop()
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", "import os; print(os.uname().release)"],
                         capture_output=True, text=True, timeout=60).stdout
    assert "gvisor" in out


def test_real_box_reads_iphone_photos_and_turns_them_upright():
    heic_result, sideways = images.clean_many([heic((320, 240), "red"), sideways_jpeg()])
    clean = Image.open(BytesIO(heic_result.png))
    assert clean.format == "PNG" and clean.size == (320, 240) and clean.getpixel((10, 10))[0] > 200
    assert Image.open(BytesIO(sideways.png)).size == (300, 400)
