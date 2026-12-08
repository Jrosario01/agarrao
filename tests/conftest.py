"""Shared test setup. These tests are free: no AI, no network, no API key."""

import importlib.util
import json
import socket
from pathlib import Path

import pytest

from scamcheck import images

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
