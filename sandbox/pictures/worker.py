"""Runs INSIDE the sealed picture box, never on the host (rule 4).

The box has no network, no access to any files, runs as the powerless `nobody` user, and is
deleted after each job. Every picture from outside (family screenshots, pictures inside
emails, the browser's page screenshots) is decoded only here.

Reads one JSON request on stdin:  {"pictures": [<base64>, ...], "read_codes": true|false}
Writes one JSON answer on stdout: {"results": [{"ok": true, "png": <base64>, "codes": [...]}
                                               | {"ok": false, "error": "..."}, ...]}

For each picture: confirm it's a real picture by its contents, redraw only its pixels onto a
brand-new blank picture (anything hidden in the file is left behind), shrink it, and
optionally read QR-style codes from the clean copy. The host checks what comes back
without decoding it.
"""

from __future__ import annotations

import base64
import json
import sys
from io import BytesIO

import zxingcpp
from PIL import Image, ImageOps
from pillow_heif import register_heif_opener

# iPhone camera photos are HEIC. The decoder is registered only here, inside the box.
register_heif_opener(thumbnails=False)
ALLOWED_FORMATS = ["PNG", "JPEG", "WEBP", "GIF", "HEIF"]
MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_PIXELS = 40_000_000  # refuses "decompression bombs": tiny files that unpack into huge images
MAX_SIDE = 1568  # longest side sent to the model; bigger costs more without reading better
MAX_PICTURES = 20
MAX_CODES = 20
MAX_TEXT_CHARS = 2000
MAX_REQUEST_BYTES = MAX_PICTURES * MAX_FILE_BYTES * 4 // 3 + 10_000

Image.MAX_IMAGE_PIXELS = MAX_PIXELS


class NotAPicture(ValueError):
    pass


def clean_copy(raw: bytes) -> bytes:
    """A fresh PNG holding only the picture's pixels, or NotAPicture."""
    if len(raw) > MAX_FILE_BYTES:
        raise NotAPicture("the file is too large")
    try:
        # 1. Confirm it's a real picture by its contents. `formats` limits which decoders
        #    Pillow may even try.
        with Image.open(BytesIO(raw), formats=ALLOWED_FORMATS) as probe:
            if probe.width * probe.height > MAX_PIXELS:
                raise NotAPicture("the picture is too large")
            probe.verify()  # checks the file's structure without keeping anything
        # 2. Decode the pixels (first frame only, for animated GIFs).
        with Image.open(BytesIO(raw), formats=ALLOWED_FORMATS) as img:
            img.seek(0)
            # Phones save which way up a photo was taken as a separate note in the file;
            # turn the pixels upright before that note is left behind with everything else.
            pixels = ImageOps.exif_transpose(img).convert("RGB")
    except NotAPicture:
        raise
    except Exception as error:  # Pillow raises many different errors for bad files
        raise NotAPicture(f"not a readable picture ({type(error).__name__})") from None

    # 3. Redraw: paste only the pixels onto a brand-new blank picture.
    clean = Image.new("RGB", pixels.size, "white")
    clean.paste(pixels)
    # 4. Shrink if needed, keeping the proportions.
    clean.thumbnail((MAX_SIDE, MAX_SIDE))
    out = BytesIO()
    clean.save(out, format="PNG")
    return out.getvalue()


def read_codes(png: bytes) -> list[dict]:
    """Every QR-style code in one clean copy: its kind and text, nothing followed."""
    with Image.open(BytesIO(png), formats=["PNG"]) as image:
        codes = zxingcpp.read_barcodes(image.convert("RGB"), formats=zxingcpp.AllMatrix)
    return [{"type": str(code.format), "text": code.text[:MAX_TEXT_CHARS]} for code in codes[:MAX_CODES]]


def handle(request: dict) -> dict:
    results = []
    for item in (request.get("pictures") or [])[:MAX_PICTURES]:
        try:
            raw = base64.b64decode(item if isinstance(item, str) else "", validate=True)
            png = clean_copy(raw)
            entry = {"ok": True, "png": base64.b64encode(png).decode("ascii")}
            if request.get("read_codes"):
                entry["codes"] = read_codes(png)
            results.append(entry)
        except NotAPicture as error:
            results.append({"ok": False, "error": str(error)})
        except Exception as error:
            results.append({"ok": False, "error": f"not a readable picture ({type(error).__name__})"})
    return {"results": results}


def main() -> None:
    request = json.loads(sys.stdin.buffer.read(MAX_REQUEST_BYTES))
    sys.stdout.write(json.dumps(handle(request if isinstance(request, dict) else {})))


if __name__ == "__main__":
    main()
