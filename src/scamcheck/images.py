"""Rule 4's exception for pictures: confirm it's a real picture, then redraw a clean copy.

The work happens only in the sealed picture box (sandbox/pictures/): a throwaway container
with no network, no access to any files, and the powerless `nobody` user, running on
gVisor's stand-in kernel instead of this computer's. This computer
never decodes a picture from outside: it passes the raw bytes in and checks what comes back
with plain byte checks (PNG signature and size), not a picture library. QR-style codes are
read in the same box, from the clean copy.

Only the clean copy is ever shown to the agent. Anything else in the original file
(location data, camera details, hidden extras) is left behind.
"""

from __future__ import annotations

import base64
import json
import secrets
import struct
import subprocess
from dataclasses import dataclass, field

BOX_IMAGE = "scamcheck-pictures:1"
# gVisor: a stand-in Linux kernel between the box and the real one, so a picture-decoder
# exploit can't reach this computer's kernel. Registered with Docker by the owner (see
# docs/install.md, step 4). If it's missing, the box refuses to run (no quiet fallback). Its standard mode:
# gVisor handles networking itself too (here only its own loopback: `--network none`).
GVISOR_RUNTIME = "runsc"
MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MB, same limit as inside the box
MAX_SIDE = 1568  # longest side of a clean copy (set inside the box)
MAX_PICTURES_PER_JOB = 20
MAX_CLEAN_BYTES = 12 * 1024 * 1024
MAX_CODES = 20
MAX_CODE_TEXT = 2000
TIMEOUT_S = 60
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class NotAPicture(ValueError):
    pass


class PictureBoxUnavailable(RuntimeError):
    """The picture box couldn't run (Docker or its image missing, or it timed out)."""


@dataclass
class CleanPicture:
    png: bytes
    codes: list[dict] = field(default_factory=list)  # QR-style codes: {"type", "text"}


def box_args(name: str) -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "--name", name,
        "--runtime", GVISOR_RUNTIME,
        "--network", "none",  # no network at all
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
        "--memory", "768m", "--memory-swap", "768m", "--pids-limit", "64", "--cpus", "1",
        "--ulimit", "core=0",
        "--user", "65534:65534",
        BOX_IMAGE,
    ]


def _run_box(request: dict) -> dict:
    """One job in a fresh box. Tests replace this with the same worker code run in-process."""
    name = f"scamcheck-pictures-{secrets.token_hex(6)}"
    try:
        done = subprocess.run(box_args(name), input=json.dumps(request).encode(), capture_output=True,
                              timeout=TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PictureBoxUnavailable(type(error).__name__) from None
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    if done.returncode != 0:
        raise PictureBoxUnavailable(f"exit {done.returncode}")
    limit = MAX_PICTURES_PER_JOB * (MAX_CLEAN_BYTES * 4 // 3 + 50_000)
    if len(done.stdout) > limit:
        raise PictureBoxUnavailable("answer too large")
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        raise PictureBoxUnavailable("unreadable answer") from None
    if not isinstance(answer, dict):
        raise PictureBoxUnavailable("unreadable answer")
    return answer


def _checked_png(data: object) -> bytes | None:
    """The box's clean copy, checked without decoding: PNG signature, header, size limits."""
    try:
        png = base64.b64decode(data if isinstance(data, str) else "", validate=True)
    except ValueError:
        return None
    if len(png) > MAX_CLEAN_BYTES or not png.startswith(_PNG_SIGNATURE) or png[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", png[16:24])
    if not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE):
        return None
    return png


def _checked_codes(codes: object) -> list[dict]:
    found = []
    for code in codes if isinstance(codes, list) else []:
        if isinstance(code, dict) and isinstance(code.get("text"), str):
            kind = code.get("type") if isinstance(code.get("type"), str) else "unknown"
            found.append({"type": kind.replace(" ", "")[:40], "text": code["text"][:MAX_CODE_TEXT]})  # "QR Code" -> "QRCode"
    return found[:MAX_CODES]


def clean_many(raws: list[bytes], *, read_codes: bool = False) -> list[CleanPicture | NotAPicture]:
    """Clean copies of several pictures in one box run (one entry per input, in order)."""
    results: list[CleanPicture | NotAPicture] = []
    for start in range(0, len(raws), MAX_PICTURES_PER_JOB):
        batch = raws[start:start + MAX_PICTURES_PER_JOB]
        sendable = [raw for raw in batch if len(raw) <= MAX_FILE_BYTES]
        answers = iter([])
        if sendable:
            request = {"pictures": [base64.b64encode(raw).decode("ascii") for raw in sendable],
                       "read_codes": read_codes}
            reply = _run_box(request).get("results")
            answers = iter(reply if isinstance(reply, list) else [])
        for raw in batch:
            if len(raw) > MAX_FILE_BYTES:
                results.append(NotAPicture("the file is too large"))
                continue
            answer = next(answers, None)
            if not isinstance(answer, dict):
                results.append(NotAPicture("the picture box gave no answer for it"))
            elif not answer.get("ok"):
                error = answer.get("error") if isinstance(answer.get("error"), str) else ""
                results.append(NotAPicture(error[:120] or "not a readable picture"))
            elif (png := _checked_png(answer.get("png"))) is None:
                results.append(NotAPicture("the picture box returned something that isn't a clean picture"))
            else:
                results.append(CleanPicture(png=png, codes=_checked_codes(answer.get("codes"))))
    return results


def clean_one(raw: bytes, *, read_codes: bool = False) -> CleanPicture:
    """One picture, or NotAPicture. PictureBoxUnavailable if the box can't run."""
    result = clean_many([raw], read_codes=read_codes)[0]
    if isinstance(result, NotAPicture):
        raise result
    return result


def clean_copy(raw: bytes) -> bytes:
    """Return a fresh PNG holding only the picture's pixels, or raise NotAPicture."""
    return clean_one(raw).png
