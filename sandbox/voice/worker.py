"""The sealed voice box (rule 4): the only place an outside recording is ever opened.

Runs in a throwaway container with no network, no files, the powerless `nobody` user, on
gVisor's stand-in kernel. Reads one JSON request on stdin, writes one JSON answer on stdout:

    in:  {"audio": "<base64>", "language_hint": "es" | "en", "threads": 4}
    out: {"ok": true, "text": "...", "language": "es", "language_probability": 0.98,
          "seconds": 23.4, "cut_off": false, "quality": "clear" | "unclear", ...}
         or {"ok": false, "error": "..."}

Steps:
1. Confirm it's really a recording from its first bytes (not its name or claimed type).
2. Decode only its sound, into a clean copy: 16 kHz mono samples, at most MAX_SECONDS.
   Anything else in the file (pictures, video, tags, hidden extras) is left behind.
3. Transcribe the clean copy with Whisper (the model was built into this box).
Nothing comes back but text and a few numbers. The host checks those too.
"""

from __future__ import annotations

import base64
import json
import sys

MODEL_DIR = "/app/model"
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_SECONDS = 5 * 60  # longer recordings: the first five minutes are transcribed
SAMPLE_RATE = 16_000
MAX_TEXT = 20_000
LANGUAGES = ("en", "es")


def audio_kind(head: bytes) -> str | None:
    """What kind of recording the first bytes show, or None. WhatsApp voice notes are Ogg
    Opus; iPhones may also send M4A or CAF."""
    if head.startswith(b"OggS"):
        return "ogg"
    if head[4:8] == b"ftyp" and head[8:12] in {b"M4A ", b"M4B ", b"mp42", b"isom", b"3gp4", b"3gp5", b"3gp6",
                                                   b"3g2a", b"qt  ", b"mp41", b"dash"}:
        return "mp4"
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return "wav"
    if head.startswith(b"ID3") or (len(head) > 1 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0):
        return "mp3-or-aac"
    if head.startswith(b"#!AMR"):
        return "amr"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm"
    if head.startswith(b"fLaC"):
        return "flac"
    if head.startswith(b"caff"):
        return "caf"
    return None


def clean_samples(raw: bytes):
    """The sound only, decoded and resampled to 16 kHz mono: (numpy float32 array, seconds,
    cut_off). Raises ValueError if it isn't a recording."""
    import io

    import av
    import numpy as np

    try:
        container = av.open(io.BytesIO(raw), mode="r")
    except av.error.FFmpegError:
        raise ValueError("not a readable recording") from None
    with container:
        if any(stream.type == "video" and stream.frames > 1 for stream in container.streams):
            raise ValueError("it's a video, not a voice recording")
        if not container.streams.audio:
            raise ValueError("there's no sound in it")
        stream = container.streams.audio[0]
        resampler = av.AudioResampler(format="s16", layout="mono", rate=SAMPLE_RATE)
        chunks, total, limit, cut_off = [], 0, MAX_SECONDS * SAMPLE_RATE, False
        try:
            for frame in container.decode(stream):
                for out in resampler.resample(frame):
                    samples = out.to_ndarray().reshape(-1)
                    chunks.append(samples)
                    total += samples.size
                if total >= limit:
                    cut_off = True
                    break
        except av.error.FFmpegError:
            if not chunks:
                raise ValueError("not a readable recording") from None  # keep what decoded before a damaged end
    if total == 0:
        raise ValueError("there's no sound in it")
    pcm = np.concatenate(chunks)[:limit].astype(np.float32) / 32768.0
    return pcm, pcm.size / SAMPLE_RATE, cut_off


def transcribe(pcm, language_hint: str, threads: int) -> dict:
    from faster_whisper import WhisperModel

    model = WhisperModel(MODEL_DIR, device="cpu", compute_type="int8", cpu_threads=threads, local_files_only=True)
    options = {"beam_size": 5, "vad_filter": True, "condition_on_previous_text": False}
    segments, info = model.transcribe(pcm, **options)
    segments = list(segments)
    language, probability = info.language, info.language_probability
    if language not in LANGUAGES:  # detected something else: try the person's own language
        segments, info = model.transcribe(pcm, language=language_hint, **options)
        segments = list(segments)
        language, probability = language_hint, info.language_probability
    text = " ".join(segment.text.strip() for segment in segments).strip()
    spoken = sum(max(segment.end - segment.start, 0.0) for segment in segments)
    logprob = (sum(segment.avg_logprob * max(segment.end - segment.start, 0.0) for segment in segments) / spoken
               if spoken else -10.0)
    repetitive = any(segment.compression_ratio > 2.4 for segment in segments)
    clear = bool(text) and logprob > -1.0 and not repetitive and len(text.split()) >= 3
    return {"text": text[:MAX_TEXT], "language": language, "language_probability": round(float(probability), 3),
            "avg_logprob": round(float(logprob), 3), "spoken_seconds": round(spoken, 1),
            "quality": "clear" if clear else "unclear"}


def handle(request: dict) -> dict:
    try:
        raw = base64.b64decode(request.get("audio") or "", validate=True)
    except ValueError:
        return {"ok": False, "error": "unreadable request"}
    hint = request.get("language_hint") if request.get("language_hint") in LANGUAGES else "es"
    threads = request.get("threads") if isinstance(request.get("threads"), int) else 2
    if not raw:
        return {"ok": False, "error": "the file is empty"}
    if len(raw) > MAX_FILE_BYTES:
        return {"ok": False, "error": "the file is too large"}
    if audio_kind(raw[:16]) is None:
        return {"ok": False, "error": "not a recording (by its contents)"}
    try:
        pcm, seconds, cut_off = clean_samples(raw)
    except ValueError as error:
        return {"ok": False, "error": str(error)}
    del raw  # from here on, only the clean copy
    result = transcribe(pcm, hint, max(1, min(threads, 8)))
    return {"ok": True, "seconds": round(seconds, 1), "cut_off": cut_off, **result}


def main() -> None:
    data = sys.stdin.buffer.read(MAX_FILE_BYTES * 4 // 3 + 10_000)
    try:
        request = json.loads(data)
    except ValueError:
        request = None
    answer = handle(request) if isinstance(request, dict) else {"ok": False, "error": "unreadable request"}
    sys.stdout.write(json.dumps(answer, ensure_ascii=False))


if __name__ == "__main__":
    main()
