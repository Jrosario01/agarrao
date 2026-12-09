"""Cheaper checks of long emails (2026-12-09): many links grouped by site, a redirect inside a
link flagged, lookups made together can't pass their limits, and the log shows where the
cost went without any message content. Free and offline.
"""

import asyncio
import json

from helpers import call

from scamcheck import sandbox, tools
from scamcheck.intake import Evidence
from scamcheck.links import find_links, passes_on_to, read_html
from scamcheck.lookalike import GROUP_LINKS_OVER, group_links
from scamcheck.prompts import SYSTEM_PROMPT, user_content
from scamcheck.verdict import run_summary

# A made-up promo: 36 tracking links to the company's real site, plus two odd ones out.
PROMO_LINKS = [f'<a href="https://www.wellsfargo.com/offers/checking?campaign=winter&amp;slot={n}&amp;'
               f'utm_source=email&amp;utm_medium=promo&amp;id={"x" * 40}">Learn more {n}</a>' for n in range(36)]
ODD = ('<a href="https://wellsfargo-rewards.example.net/claim">www.wellsfargo.com/rewards</a>'
       '<a href="https://www.google.com/url?q=https%3A%2F%2Fprize.example.org%2Fwin">See details</a>')
PROMO_HTML = "<html><body><p>New account offer</p>" + "".join(PROMO_LINKS) + ODD + "</body></html>"


def promo_evidence():
    text, links = read_html(PROMO_HTML)
    e = Evidence(kind="email", source_name="promo", text=text, links=links)
    e.remember_links(e.links)
    return e


def extract(e):
    error, answer = call(next(t for t in tools.build_tools(e) if t.name == "extract_links"))
    assert not error
    return answer


def test_many_links_are_grouped_and_the_agent_reads_far_less():
    e = promo_evidence()
    answer = extract(e)
    assert answer["count"] == 38 and "links" not in answer
    rows = answer["grouped_by_site"]
    assert sum(row["links"] for row in rows) == 38
    real = next(row for row in rows if row["site"] == "wellsfargo.com")
    assert real["links"] == 36 and real["official_site_of"] == ["Wells Fargo"] and len(real["examples"]) == 2
    # What it would have read before: every link listed in full.
    before = json.dumps([{"url": link.url, "host": link.host, "display_text": link.display_text, "flags": link.flags}
                         for link in e.links])
    assert len(json.dumps(answer)) < len(before) / 3


def test_the_email_text_names_each_links_site_instead_of_the_whole_address():
    e = promo_evidence()
    text = user_content(e, "en")[0]["text"]
    assert "Learn more 0 [link to www.wellsfargo.com]" in text
    assert "[link to wellsfargo-rewards.example.net]" in text and "[link to www.google.com]" in text
    assert "campaign=winter" not in text
    few = Evidence(kind="email", source_name="x", text=e.text, links=e.links[:3])
    assert "campaign=winter" in user_content(few, "en")[0]["text"]  # a few links: shown in full


def test_odd_links_out_still_stand_out_first():
    rows = extract(promo_evidence())["grouped_by_site"]
    flagged = [row for row in rows if row["flags"]]
    assert rows[: len(flagged)] == flagged  # warnings first
    assert any("shows_www.wellsfargo.com_but_goes_to_wellsfargo-rewards.example.net" in row["flags"] for row in flagged)
    assert any("passes_you_on_to_prize.example.org" in row["flags"] for row in flagged)


def test_a_few_links_are_still_listed_one_by_one():
    links = find_links(" ".join(f"https://site{n}.example.com/a" for n in range(GROUP_LINKS_OVER)))
    e = Evidence(kind="email", source_name="x", text="", links=links)
    assert len(extract(e)["links"]) == GROUP_LINKS_OVER


def test_a_link_that_passes_you_on_to_another_site_is_flagged():
    assert passes_on_to("https://www.google.com/url?q=https%3A%2F%2Fprize.example.org%2Fwin", "www.google.com") \
        == "prize.example.org"
    assert passes_on_to("https://r.example.com/c?u=https%253A%252F%252Fevil.example.net", "r.example.com") \
        == "evil.example.net"  # encoded twice
    # Trackers that carry the company's own address are normal, not flagged.
    assert passes_on_to("https://click.wellsfargo.com/?u=https%3A%2F%2Fwww.wellsfargo.com%2Fx",
                        "click.wellsfargo.com") == ""
    assert passes_on_to("https://www.example.com/plain?page=2", "www.example.com") == ""


def test_group_rows_keep_examples_short():
    rows = group_links(promo_evidence().links)
    assert all(len(row["examples"]) <= 2 for row in rows)


def test_visits_made_together_cant_pass_the_limit(monkeypatch):
    reached = []

    async def slow_run(action, url, *, network=None):
        reached.append(url)
        await asyncio.sleep(0.01)
        return {"result": "error", "details": "page didn't load"}

    monkeypatch.setattr(sandbox, "run", slow_run)
    e = promo_evidence()
    visit = next(t for t in tools.build_tools(e) if t.name == "visit_page")
    url = e.links[0].url

    async def three_at_once():
        return await asyncio.gather(*[visit.handler({"link": url}) for _ in range(3)])

    asyncio.run(three_at_once())
    assert len(reached) == tools.MAX_VISITS == e.visits


def test_a_visit_that_couldnt_run_doesnt_use_up_the_limit(monkeypatch):
    async def down(action, url, *, network=None):
        raise sandbox.SandboxUnavailable("down")

    monkeypatch.setattr(sandbox, "run", down)
    e = promo_evidence()
    visit = next(t for t in tools.build_tools(e) if t.name == "visit_page")
    asyncio.run(visit.handler({"link": e.links[0].url}))
    assert e.visits == 0


def test_the_cost_breakdown_never_shows_what_was_looked_at():
    run = {"turns": 5, "steps": ["parse_email()", "lookalike_check(address='https://wellsfargo-rewards.example.net/x')",
                                 "lookalike_check(address='mami@example.org')", "visit_page(link='https://x.example.net')"],
           "usage": {"input_tokens": 1200, "cache_creation_input_tokens": 9000, "cache_read_input_tokens": 30000,
                     "output_tokens": 900}}
    summary = run_summary(run)
    assert summary == ("5 rounds, tools: lookalike_check x2, parse_email, visit_page; "
                       "read 40k tokens (75% at the cache discount), wrote 0.9k")
    assert "example" not in summary and "@" not in summary


def test_the_agent_is_told_to_batch_calls_and_skip_company_sites():
    assert "in the same turn" in SYSTEM_PROMPT
    assert "Never visit or expand" in SYSTEM_PROMPT and "official_site_of" in SYSTEM_PROMPT
