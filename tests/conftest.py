"""Shared test setup. These tests are free: no AI, no network, no API key."""

import socket

import pytest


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
