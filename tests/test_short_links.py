"""Very long tracking links are shortened for the agent (cost), never for the lookups."""

from helpers import call

from scamcheck import tools
from scamcheck.intake import Evidence
from scamcheck.links import Link, shorten
from scamcheck.prompts import user_content

TRACKING = "https://url1.news.example.com/ls/click?upn=" + "a1B2c3D4" * 150  # 1,243 characters


def test_short_links_untouched_long_ones_shortened():
    assert shorten("https://www.example.com/a") == "https://www.example.com/a"
    shortened = shorten(TRACKING)
    assert shortened.startswith("https://url1.news.example.com/ls/click?upn=a1B2")
    assert shortened.endswith(f"…[{len(TRACKING) - 160:,} more characters]")
    assert len(shortened) < 200


def evidence():
    e = Evidence(kind="email", source_name="x", text=f"Read the report\n\n\n\n\n{TRACKING}\nThanks",
                 links=[Link(url=TRACKING, host="url1.news.example.com", display_text="View report")])
    e.remember_links(e.links)
    return e


def test_the_agent_reads_less():
    text = user_content(evidence(), "en")[0]["text"]
    assert TRACKING not in text and "more characters]" in text
    assert "Read the report\n\nhttps://" in text  # empty lines collapsed
    error, listed = call(tools.build_tools(evidence())[1])
    assert not error and listed["links"][0]["url"] == shorten(TRACKING)


def test_lookups_use_the_full_link(monkeypatch):
    asked = []

    async def fake_reputation(client, kind, value):
        asked.append(value)
        return {"kind": kind, "sources": []}

    monkeypatch.setattr(tools, "check_reputation", fake_reputation)
    error, _ = call(tools.build_tools(evidence())[6], {"kind": "link", "value": shorten(TRACKING)})
    assert not error and asked == [TRACKING]
