"""The real sealed voice box (Docker, no network used). Run with: uv run pytest -m sandbox

The recordings are made up, made with a speech synthesizer (espeak-ng) and saved the way
WhatsApp saves voice notes (Ogg Opus, mono, 16 kHz).
"""

import subprocess
from pathlib import Path

import pytest
from helpers import qr_png

from scamcheck import voice

pytestmark = pytest.mark.sandbox
FIXTURES = Path(__file__).parent / "sandbox_fixtures" / "voice"


@pytest.mark.parametrize("name, language, words", [
    ("en-bank-fraud-call.opus", "en", ["fraud department", "six-digit code"]),
    ("es-nieto-en-problemas.opus", "es", ["nieto", "accidente", "Western Union"]),
    ("es-me-llamaron-del-banco.opus", "es", ["Banco Popular", "código"]),
])
def test_real_box_transcribes_voice_notes(name, language, words):
    transcript = voice.transcribe((FIXTURES / name).read_bytes(), language)
    assert transcript.language == language and transcript.clear and not transcript.cut_off
    for word in words:
        assert word.lower() in transcript.text.lower(), word
    leftover = subprocess.run(["docker", "ps", "-a", "--filter", "name=scamcheck-voice-", "--format", "{{.Names}}"],
                              capture_output=True, text=True).stdout.strip()
    assert leftover == ""


@pytest.mark.parametrize("raw", [qr_png("https://pay.example.net/x"), b"%PDF-1.7 pretending to be a voice note",
                                 b"OggS" + b"\x00" * 200])
def test_real_box_refuses_what_isnt_a_recording(raw):
    with pytest.raises(voice.NotARecording):
        voice.transcribe(raw)


def test_box_has_no_network():
    args = voice.box_args("scamcheck-voice-nettest")
    image = args.pop()
    probe = "import socket\ntry:\n socket.create_connection(('1.1.1.1', 443), timeout=3)\n print('connected')\nexcept OSError as e:\n print('blocked', e.errno)"
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", probe], capture_output=True, text=True,
                         timeout=60).stdout
    assert out.startswith("blocked")


def test_box_runs_on_gvisor_not_this_computers_kernel():
    args = voice.box_args("scamcheck-voice-kerneltest")
    image = args.pop()
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", "import os; print(os.uname().release)"],
                         capture_output=True, text=True, timeout=60).stdout
    assert "gvisor" in out


def test_box_cant_write_its_files_or_the_model():
    args = voice.box_args("scamcheck-voice-writetest")
    image = args.pop()
    probe = ("import os\nfor p in ('/app/worker.py', '/app/model/model.bin', '/app/new'):\n"
             " try:\n  open(p, 'ab').close(); print('wrote', p)\n except OSError:\n  print('refused', p)")
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", probe], capture_output=True, text=True,
                         timeout=60).stdout
    assert "wrote" not in out and out.count("refused") == 3
