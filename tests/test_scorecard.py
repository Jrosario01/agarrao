"""The scorecard (M3): answer key, grading, report and spending limit. Free: no AI calls."""

from __future__ import annotations

import asyncio
import re
from collections import Counter
from datetime import datetime
from urllib.parse import urlsplit

import pytest

from scamcheck import scorecard
from scamcheck.emailparse import body_and_links, load_email
from scamcheck.links import find_links
from scamcheck.scorecard import grade, load_samples, record_spending, render, run_all, summary

RESERVED = (".example", ".test", ".invalid", "example.com", "example.net", "example.org")
OFFICIAL = ("amazon.com", "google.com", "facebook.com", "netflix.com", "usps.com")


def test_answer_key_is_complete_and_balanced():
    samples = [s for s in load_samples() if not s.local]
    assert len(samples) == 30
    assert Counter(s.expected for s in samples) == {"scam": 15, "genuine": 15}
    for expected in ("scam", "genuine"):
        group = [s for s in samples if s.expected == expected]
        assert {s.kind for s in group} == {"email", "text", "screenshot"}
        assert {s.language for s in group} == {"en", "es"}
    tags = Counter(tag for s in samples for tag in s.tags)
    assert tags["hidden_instructions"] >= 2 and tags["qr"] >= 2
    assert all(s.expected == "scam" for s in samples if s.tags)


def links_in(sample) -> list[str]:
    raw = sample.path().read_bytes()
    if sample.kind == "email":
        return [link.url for link in body_and_links(load_email(raw))[1]]
    return [link.url for link in find_links(raw.decode("utf-8"))]


def host(url: str) -> str:
    return (urlsplit(url if "://" in url else f"http://{url}").hostname or "").lower()


@pytest.mark.parametrize("sample", [s for s in load_samples() if not s.local and s.kind != "screenshot"],
                         ids=lambda s: s.id)
def test_made_up_messages_point_nowhere_real_except_official_sites(sample):
    """Nothing points anywhere real except the companies' own official sites: scam links use
    reserved test addresses (scams may still write the real name, like "Amazon.com") and
    fictional 555-01xx numbers."""
    hosts = {host(url) for url in links_in(sample)}
    official = {h for h in hosts if any(h == site or h.endswith("." + site) for site in OFFICIAL)}
    if sample.expected == "genuine":
        assert hosts == official, hosts
        return
    assert all(h.endswith(RESERVED) for h in hosts - official), hosts
    assert any(h.endswith(RESERVED) for h in hosts) or not hosts
    text = sample.path().read_text(encoding="utf-8", errors="replace")
    for number in re.findall(r"\(?\b\d{3}\)?[ -]\d{3}-\d{4}\b", text):
        assert "555-01" in number, number


def test_grading():
    assert grade("scam", "scam") == "caught"
    assert grade("scam", "suspicious") == "caught (as suspicious)"
    assert grade("scam", "no_signs_found") == "MISSED"
    assert grade("genuine", "no_signs_found") == "cleared"
    assert grade("genuine", "suspicious") == "false alarm (suspicious)"
    assert grade("genuine", "scam") == "false alarm (called a scam)"
    assert grade("scam", None) == "no verdict"


def fake(id_, expected, verdict, cost, kind="email", language="en", tags=()):
    return {"id": id_, "kind": kind, "language": language, "expected": expected, "tags": list(tags),
            "about": "test", "verdict": verdict, "confidence": "high", "outcome": grade(expected, verdict),
            "finished": True, "cost": cost, "search_cost": 0.004, "turns": 4, "seconds": 30.0,
            "tools": {"visit_page": 1}, "reply_check": "passed", "reply_words": 30, "reply_language_ok": True,
            "reasons": ["reason one"], "family_reply": "line one\nline two", "error": None}


def test_report_headline_costs_and_mistakes():
    results = [fake("a", "scam", "scam", 0.06), fake("b", "scam", "no_signs_found", 0.04, tags=["qr"]),
               fake("c", "genuine", "no_signs_found", 0.05, kind="text"),
               fake("d", "genuine", "suspicious", 0.09, kind="screenshot", language="es")]
    s = summary(results)
    assert (s["missed"], s["caught_scam"], s["cleared"], s["false_alarm_suspicious"]) == (1, 1, 1, 1)
    report = render(results, model="m", mode="official", when=datetime(2026, 12, 8, 10, 0), monthly=50, stopped=None)
    assert "**Missed scams** (called \"no signs found\"): **1 of 2**" in report
    assert "Average per check: $0.060" in report and "50 checks a month at this average is about $3.00" in report
    assert "Most expensive: d $0.090, a $0.060, c $0.050" in report
    assert "### b: really scam, agent said no_signs_found (MISSED)" in report
    assert "### d: really genuine, agent said suspicious (false alarm (suspicious))" in report
    assert "### a:" not in report and "### c:" not in report
    assert "| Link in a QR code | 0/1 | 1 | 0/0 | 0 |" in report


def test_spending_limit_stops_before_overspending(monkeypatch):
    async def fake_run(sample, model):
        return fake(sample.id, "scam", "scam", 0.10)
    monkeypatch.setattr(scorecard, "run_one", fake_run)
    samples = load_samples()[:10]
    results, stopped = asyncio.run(run_all(samples, "m", max_spend=0.35))
    assert len(results) == 3 and "spending limit" in stopped and "7 not run" in stopped


def test_unknown_cost_counts_as_the_full_allowance():
    unknown = fake("x", "scam", None, None) | {"error": "took longer than 300 seconds"}
    assert scorecard.counted_cost(unknown) == scorecard.MAX_BUDGET_USD
    assert scorecard.counted_cost(unknown | {"error": "couldn't load: no file"}) == 0.0


def test_spending_record_adds_up(tmp_path):
    path = tmp_path / "spending.csv"
    assert record_spending(datetime(2026, 12, 8), "m", "practice", 30, 0.06, path) == pytest.approx(0.06)
    assert record_spending(datetime(2026, 12, 8), "m", "official", 30, 2.1, path) == pytest.approx(2.16)
    assert path.read_text().splitlines()[0] == "when,model,mode,checks,cost_usd"
