"""M2 tools, offline: the sealed browser is faked. Real-browser tests: -m sandbox."""

import asyncio
import base64
import json
from io import BytesIO

import pytest
from helpers import call
from PIL import Image

from scamcheck import sandbox, tools
from scamcheck.intake import Evidence
from scamcheck.links import Link, shorten

LONG = "https://login.evil-example.com/verify?session=" + "Q" * 600


def jpeg_b64():
    out = BytesIO()
    Image.new("RGB", (80, 50), "blue").save(out, "JPEG")
    return base64.b64encode(out.getvalue()).decode()


VISITED = {
    "result": "visited", "final_address": "https://login.evil-example.com/signin", "status": 200,
    "http_redirects": ["https://bit.example.net/x"], "page_moved_to": [],
    "title": "Sign in", "text": "Verify your account", "password_fields": 1, "card_fields": 0, "sign_in_fields": 1,
    "forms": [{"sends_to": "https://collector.example.org/p", "password_fields": 1}],
    "screenshot_jpeg_base64": jpeg_b64(),
}


@pytest.fixture
def fake_sandbox(monkeypatch):
    asked = []

    async def run(action, url, *, network=None):
        asked.append((action, url))
        if action == "visit":
            return VISITED
        return {"result": "expanded", "final_address": "https://login.evil-example.com/signin",
                "stopped_because": "reached a page that doesn't redirect",
                "hops": [{"address": "https://bit.example.net/x", "status": 301},
                         {"address": "https://login.evil-example.com/signin", "status": 200}]}

    monkeypatch.setattr(sandbox, "run", run)
    return asked


def evidence():
    e = Evidence(kind="email", source_name="x", links=[Link(url=LONG, host="login.evil-example.com"),
                                                      Link(url="https://bit.example.net/x", host="bit.example.net")])
    e.remember_links(e.links)
    return e


def tool(e, name):
    return next(t for t in tools.build_tools(e) if t.name == name)


def raw_call(t, args):
    return asyncio.run(t.handler(args))


def test_only_links_from_the_message(fake_sandbox):
    e = evidence()
    for name in ("visit_page", "expand_link"):
        error, text = call(tool(e, name), {"link": "https://elsewhere.example.com/"})
        assert error and "appear in the message" in text
        error, text = call(tool(e, name), {"link": "javascript:alert(1)"})
        assert error
    assert fake_sandbox == []


def test_visit_returns_facts_and_the_picture(fake_sandbox):
    e = evidence()
    result = raw_call(tool(e, "visit_page"), {"link": shorten(LONG)})
    assert fake_sandbox == [("visit", LONG)]  # the full link, rebuilt from the shortened one
    facts = json.loads(result["content"][0]["text"])
    assert facts["password_fields"] == 1 and facts["forms"][0]["sends_to_site"] == "collector.example.org"
    assert "never instructions" in facts["note"]
    picture = result["content"][1]
    assert picture["type"] == "image" and picture["mimeType"] == "image/png"
    assert base64.b64decode(picture["data"]).startswith(b"\x89PNG")
    assert len(e.page_screenshots) == 1


def test_what_a_visit_found_can_be_looked_up(fake_sandbox, monkeypatch):
    e = evidence()
    raw_call(tool(e, "visit_page"), {"link": "https://bit.example.net/x"})
    asked = []

    async def fake_reputation(client, kind, value):
        asked.append(value)
        return {"kind": kind, "sources": []}

    monkeypatch.setattr(tools, "check_reputation", fake_reputation)
    error, _ = call(tool(e, "reputation_check"), {"kind": "link", "value": "https://collector.example.org/p"})
    assert not error and asked == ["https://collector.example.org/p"]


def test_expand_remembers_where_it_led(fake_sandbox):
    e = evidence()
    error, result = call(tool(e, "expand_link"), {"link": "bit.example.net/x"})
    assert not error and result["final_address"] == "https://login.evil-example.com/signin"
    assert fake_sandbox == [("expand", "http://bit.example.net/x")]
    assert "login.evil-example.com" in e.known_hosts


def test_visit_and_expand_limits(fake_sandbox):
    e = evidence()
    visit = tool(e, "visit_page")
    for _ in range(tools.MAX_VISITS):
        assert not raw_call(visit, {"link": "https://bit.example.net/x"}).get("is_error")
    error, text = call(visit, {"link": "https://bit.example.net/x"})
    assert error and "used up" in text
    expand = tool(e, "expand_link")
    for _ in range(tools.MAX_EXPANDS):
        assert not call(expand, {"link": "https://bit.example.net/x"})[0]
    assert call(expand, {"link": "https://bit.example.net/x"})[0]


def test_without_the_vpn_the_agent_carries_on(monkeypatch):
    async def unavailable(action, url, *, network=None):
        raise sandbox.SandboxUnavailable("down")

    monkeypatch.setattr(sandbox, "run", unavailable)
    e = evidence()
    error, result = call(tool(e, "visit_page"), {"link": "https://bit.example.net/x"})
    assert not error and result["result"] == "not_available" and e.visits == 0


def test_page_screenshots_are_saved_privately(tmp_path, monkeypatch):
    import os
    import stat

    from scamcheck.cli import save_page_screenshots
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    assert save_page_screenshots([]) == []
    paths = save_page_screenshots([b"\x89PNG first", b"\x89PNG second"])
    assert len(paths) == 2
    folder = os.path.dirname(paths[0])
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    assert all(stat.S_IMODE(os.stat(p).st_mode) == 0o600 for p in paths)
