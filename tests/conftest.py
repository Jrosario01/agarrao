"""Shared test setup. These tests are free: no AI, no network, no API key."""

import base64
import importlib.util
import json
import socket
from pathlib import Path

import pytest

from scamcheck import images, voice

_WORKER = Path(__file__).resolve().parents[1] / "sandbox" / "pictures" / "worker.py"
_spec = importlib.util.spec_from_file_location("picture_box_worker", _WORKER)
picture_box_worker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(picture_box_worker)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that tries to reach the network, so the tests stay offline and free."""

    def blocked(*args, **kwargs):
        raise RuntimeError("Tests must not use the network")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture(autouse=True)
def no_lookup_keys(monkeypatch):
    """Start every test with no lookup keys; tests that need one set a fake key."""
    for name in ("ABUSE_CH_AUTH_KEY", "GOOGLE_SAFE_BROWSING_KEY", "EXA_API_KEY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def picture_box_in_process(monkeypatch, request):
    """Free tests run the picture box's own code (sandbox/pictures/worker.py) in-process
    instead of starting Docker. The real box is tested with -m sandbox."""
    if request.node.get_closest_marker("sandbox"):
        return
    monkeypatch.setattr(images, "_run_box",
                        lambda req: picture_box_worker.handle(json.loads(json.dumps(req))))


_VOICE_WORKER = Path(__file__).resolve().parents[1] / "sandbox" / "voice" / "worker.py"
_voice_spec = importlib.util.spec_from_file_location("voice_box_worker", _VOICE_WORKER)
voice_box_worker = importlib.util.module_from_spec(_voice_spec)
_voice_spec.loader.exec_module(voice_box_worker)  # its audio libraries load only when used


class FakeVoiceBox:
    """Stands in for the voice box in free tests: the box's own first-bytes check (no audio
    libraries needed), then a transcript the test sets. The real box: -m sandbox."""

    def __init__(self):
        self.transcript = {"text": "Hola, me llamaron del banco y me pidieron el código que me llegó.",
                           "language": "es", "quality": "clear"}
        self.requests: list[dict] = []

    def __call__(self, request: dict) -> dict:
        self.requests.append(request)
        raw = base64.b64decode(request["audio"])
        if voice_box_worker.audio_kind(raw[:16]) is None:
            return {"ok": False, "error": "not a recording (by its contents)"}
        if b"broken" in raw:
            return {"ok": False, "error": "not a readable recording"}
        return {"ok": True, "seconds": 12.0, "cut_off": False, "language_probability": 0.99,
                "avg_logprob": -0.2, **self.transcript}


@pytest.fixture(autouse=True)
def voice_box(monkeypatch, request):
    """Free tests never start the voice box (Docker); they use FakeVoiceBox."""
    fake = FakeVoiceBox()
    if not request.node.get_closest_marker("sandbox"):
        monkeypatch.setattr(voice, "_run_box", fake)
    return fake


@pytest.fixture(autouse=True)
def no_docker_health_checks(request, monkeypatch):
    """The weekly summary's health lines run Docker; free tests never do."""
    if request.node.get_closest_marker("sandbox") is None:
        from scamcheck import service
        monkeypatch.setattr(service, "checker_health", lambda: ["(health checks skipped in tests)"])


@pytest.fixture(autouse=True)
def corrections_file(tmp_path, monkeypatch):
    """Never touch the owner's real corrections in ~/.config."""
    path = tmp_path / "config" / "corrections.json"
    monkeypatch.setenv("SCAMCHECK_CORRECTIONS_FILE", str(path))
    return path
