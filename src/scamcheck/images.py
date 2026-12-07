"""Rule 4's exception for pictures: confirm it's a real picture, then redraw a clean copy.

Only the clean copy is ever shown to the agent. Anything else in the original file
(location data, camera details, hidden extras) is left behind.
"""

from __future__ import annotations

from io import BytesIO

from PIL import Image

ALLOWED_FORMATS = ["PNG", "JPEG", "WEBP", "GIF"]
MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_PIXELS = 40_000_000  # refuses "decompression bombs": tiny files that unpack into huge images
MAX_SIDE = 1568  # longest side sent to the model; bigger costs more without reading better

Image.MAX_IMAGE_PIXELS = MAX_PIXELS


class NotAPicture(ValueError):
    pass


def clean_copy(raw: bytes) -> bytes:
    """Return a fresh PNG holding only the picture's pixels, or raise NotAPicture."""
    if len(raw) > MAX_FILE_BYTES:
        raise NotAPicture("the file is too large")
    try:
        # 1. Confirm it's a real picture by its contents. `formats` limits which
        #    decoders Pillow may even try.
        with Image.open(BytesIO(raw), formats=ALLOWED_FORMATS) as probe:
            if probe.width * probe.height > MAX_PIXELS:
                raise NotAPicture("the picture is too large")
            probe.verify()  # checks the file's structure without keeping anything
        # 2. Decode the pixels (first frame only, for animated GIFs).
        with Image.open(BytesIO(raw), formats=ALLOWED_FORMATS) as img:
            img.seek(0)
            pixels = img.convert("RGB")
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
