"""Rule 4's exception for voice recordings: confirm it's a real recording, make a clean
copy of its sound, and turn that into text.

All of it happens only in the sealed voice box (sandbox/voice/): a throwaway container
with no network, no access to any files, and the powerless `nobody` user, on gVisor's
stand-in kernel. This computer never opens a recording from outside. It passes the raw
bytes in and gets back only text and a few numbers, which it checks before use.

The transcript is message content: it goes to the agent as evidence and is never written
to a log or a file (rule 6).
"""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import unicodedata
from dataclasses import dataclass

BOX_IMAGE = "scamcheck-voice:1"
GVISOR_RUNTIME = "runsc"  # refuses to run without gVisor, like the picture box
MAX_FILE_BYTES = 25 * 1024 * 1024  # same limit as inside the box
MAX_TEXT = 20_000
THREADS = 4
TIMEOUT_S = 240  # a five-minute recording takes well under this on a desktop CPU
LANGUAGES = ("en", "es")
# What the box may say when it refuses a file (anything else is replaced by a plain reason).
_REFUSALS = {
    "the file is empty", "the file is too large", "not a recording (by its contents)",
    "not a readable recording", "it's a video, not a voice recording", "there's no sound in it",
    "unreadable request",
}


class NotARecording(ValueError):
    pass


class VoiceBoxUnavailable(RuntimeError):
    """The voice box couldn't run (Docker or its image missing, or it timed out)."""


@dataclass(frozen=True)
class Transcript:
    text: str
    language: str  # en or es
    seconds: float  # length of the recording
    cut_off: bool  # longer than the box transcribes: only the start was used
    clear: bool  # False: speech-to-text wasn't confident (noise, mumbling, music)


def box_args(name: str) -> list[str]:
    return [
        "docker", "run", "--rm", "-i", "--name", name,
        "--runtime", GVISOR_RUNTIME,
        "--network", "none",  # no network at all
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
        "--memory", "4g", "--memory-swap", "4g", "--pids-limit", "128", "--cpus", str(THREADS),
        "--ulimit", "core=0",
        "--user", "65534:65534",
        BOX_IMAGE,
    ]


def _run_box(request: dict) -> dict:
    """One job in a fresh box. Tests replace this."""
    name = f"scamcheck-voice-{secrets.token_hex(6)}"
    try:
        done = subprocess.run(box_args(name), input=json.dumps(request).encode(), capture_output=True,
                              timeout=TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise VoiceBoxUnavailable(type(error).__name__) from None
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    if done.returncode != 0:
        raise VoiceBoxUnavailable(f"exit {done.returncode}")
    if len(done.stdout) > MAX_TEXT * 4 + 10_000:
        raise VoiceBoxUnavailable("answer too large")
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        raise VoiceBoxUnavailable("unreadable answer") from None
    if not isinstance(answer, dict):
        raise VoiceBoxUnavailable("unreadable answer")
    return answer


def _clean_text(text: str) -> str:
    """Printable text only: no control characters (except line breaks) and no invisible
    formatting characters someone could use to hide instructions."""
    kept = [ch for ch in text if ch == "\n" or unicodedata.category(ch)[0] not in {"C"}]
    return "".join(kept).strip()[:MAX_TEXT]


def _number(value: object, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if low <= value <= high else None


def transcribe(raw: bytes, language_hint: str = "es") -> Transcript:
    """Text of one recording, or NotARecording. VoiceBoxUnavailable if the box can't run."""
    if not raw:
        raise NotARecording("the file is empty")
    if len(raw) > MAX_FILE_BYTES:
        raise NotARecording("the file is too large")
    answer = _run_box({"audio": base64.b64encode(raw).decode("ascii"),
                       "language_hint": language_hint if language_hint in LANGUAGES else "es",
                       "threads": THREADS})
    if answer.get("ok") is not True:
        error = answer.get("error")
        raise NotARecording(error if error in _REFUSALS else "not a readable recording")
    text = answer.get("text")
    language = answer.get("language")
    seconds = _number(answer.get("seconds"), 0, 24 * 3600)
    if not isinstance(text, str) or language not in LANGUAGES or seconds is None:
        raise VoiceBoxUnavailable("the voice box gave an answer that doesn't look right")
    text = _clean_text(text)
    return Transcript(text=text, language=language, seconds=seconds, cut_off=answer.get("cut_off") is True,
                      clear=answer.get("quality") == "clear" and bool(text))
