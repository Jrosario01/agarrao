"""Step 3 lookups, with fake answers instead of real services (free and offline)."""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from helpers import call

from scamcheck import net, reputation, tools
from scamcheck.intake import Evidence, load
from scamcheck.net import shareable_link
from scamcheck.rdap import domain_facts, summarize
from scamcheck.reputation import check_reputation, match_openphish, parse_malwarebytes

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
TODAY = datetime(2026, 12, 7, tzinfo=UTC)
BOOTSTRAP = {"services": [[["com", "net", "org"], ["https://rdap.registry.example/"]]]}


def rdap_record(registered="2026-12-01T10:00:00Z", status=("client transfer prohibited",)):
    return {
        "events": [{"eventAction": "registration", "eventDate": registered},
                   {"eventAction": "expiration", "eventDate": "2027-12-01T10:00:00Z"}],
        "status": list(status),
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Cheap Names LLC"]]]}],
    }


@pytest.fixture
def cache_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(net, "CACHE_DIR", tmp_path)
    return tmp_path


def fake_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# --- privacy -----------------------------------------------------------------------

def test_links_lose_their_private_parts_before_leaving():
    assert shareable_link("https://User:pw@Pay.Example.com/a/b?id=jason@example.com#x") == "https://pay.example.com/a/b"
    assert shareable_link("banreservas-verificacion.example.com/acceso") == "http://banreservas-verificacion.example.com/acceso"


# --- domain_info -------------------------------------------------------------------

def test_registration_summary():
    facts = summarize(rdap_record(), "scam.example.com", today=TODAY)
    assert facts["registered_on"] == "2026-12-01" and facts["age_days"] == 5
    assert facts["registrar"] == "Cheap Names LLC"
    assert "very_new_registered_within_30_days" in facts["flags"]


def test_switched_off_domains_are_flagged():
    facts = summarize(rdap_record("2010-01-01T00:00:00Z", ["client hold"]), "x.example.com", today=TODAY)
    assert facts["flags"] == ["switched_off_or_being_deleted_by_the_registry"]


def test_domain_lookup_sends_only_the_domain(cache_dir):
    asked = []

    def handler(request):
        asked.append(str(request.url))
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json=BOOTSTRAP)
        return httpx.Response(200, json=rdap_record())

    async def run():
        async with fake_client(handler) as client:
            return await domain_facts(client, "https://paypal.com.account-verify.example.net/login?id=8812")

    facts = asyncio.run(run())
    assert facts["domain"] == "example.net"
    assert asked[-1] == "https://rdap.registry.example/domain/example.net"


def test_unknown_domains_and_free_hosting(cache_dir):
    def handler(request):
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json=BOOTSTRAP)
        return httpx.Response(404)

    async def run(address):
        async with fake_client(handler) as client:
            return await domain_facts(client, address)

    assert asyncio.run(run("gone.example.com"))["flags"] == ["not_registered_now"]
    assert "anyone can make one" in asyncio.run(run("paypal-login.web.app"))["note"]
    assert "doesn't offer public lookups" in asyncio.run(run("bhd.com.do"))["error"]


def test_registry_directory_is_reused_without_downloading(cache_dir):
    (cache_dir / "rdap-dns.json").write_text(json.dumps(BOOTSTRAP))

    def handler(request):
        assert request.url.host != "data.iana.org", "should have used the cached directory"
        return httpx.Response(200, json=rdap_record())

    async def run():
        async with fake_client(handler) as client:
            return await domain_facts(client, "example.com")

    assert asyncio.run(run())["domain"] == "example.com"


# --- reputation_check ------------------------------------------------------------------

FEED = "https://bad.example.com/login\nhttps://evil.example.org/a?x=1\nhttps://docs.google.com/forms/d/abc/viewform\n"


def test_openphish_matching():
    assert match_openphish(FEED, "https://bad.example.com/login?id=me")["result"] == "this_link_is_listed_as_phishing"
    assert match_openphish(FEED, "https://evil.example.org/other")["result"] == "other_links_on_this_site_are_listed_as_phishing"
    # On a shared service, only the exact link counts (other people's forms aren't this one).
    assert match_openphish(FEED, "https://docs.google.com/forms/d/zzz/viewform")["result"] == "not_listed"
    assert match_openphish(FEED, "https://fine.example.net/")["result"] == "not_listed"


def test_malwarebytes_facts_kept_advice_dropped():
    text = ('{"type": "url", "verdict": "safe", "description": "Ranked #5.", "domain_rank": 5, '
            '"scanned_url": "https://x.example.com/"}\n\nUser Guidance:\n\nDO NOT click...')
    parsed = parse_malwarebytes(text)
    assert parsed == {"result": "no_threat_found", "details": {"description": "Ranked #5.", "domain_rank": 5}}
    assert "safe" not in json.dumps(parsed)


def test_all_sources_answer_separately(cache_dir):
    (cache_dir / "openphish-feed.txt").write_text(FEED)
    sent = []

    async def fake_mb(tool, arguments):
        sent.append((tool, arguments))
        return False, '{"type": "url", "verdict": "malicious", "description": "Phishing."}\n\nUser Guidance: ...'

    async def run():
        async with fake_client(lambda request: httpx.Response(500)) as client:
            return await check_reputation(client, "link", "https://bad.example.com/login?id=me#top", mb_call=fake_mb)

    answer = asyncio.run(run())
    assert sent == [("reputation-check_link", {"url": "https://bad.example.com/login"})]  # no ?id=me
    assert answer["sent_to_outside_services"] == "https://bad.example.com/login"
    assert [s["result"] for s in answer["sources"]] == ["this_link_is_listed_as_phishing", "listed_as_malicious"]
    assert answer["not_set_up_yet"] == ["Google Safe Browsing", "URLhaus", "ThreatFox"]  # no keys in tests
    assert answer["sources"][1]["details"]["rank_and_age_describe"].startswith("the whole domain example.com")


def test_a_failing_source_is_reported_not_fatal():
    async def broken(tool, arguments):
        raise TimeoutError

    result = asyncio.run(reputation.malwarebytes("phone", "+18095550147", call=broken))
    assert result["result"] == "error"


# --- the allow-list: only things in the message go out ------------------------------------

@pytest.fixture
def fake_lookups(monkeypatch):
    asked = []

    async def fake_reputation(client, kind, value):
        asked.append((kind, value))
        return {"kind": kind, "sources": []}

    async def fake_domain(client, host):
        asked.append(("domain", host))
        return {"domain": host}

    monkeypatch.setattr(tools, "check_reputation", fake_reputation)
    monkeypatch.setattr(tools, "domain_facts", fake_domain)
    return asked


def lookup_tools(evidence):
    built = {t.name: t for t in tools.build_tools(evidence)}
    return built["reputation_check"], built["domain_info"], built["extract_links"]


def test_items_from_the_message_can_be_looked_up(fake_lookups):
    reputation_check, domain_info, _ = lookup_tools(load(SAMPLES / "banreservas-text.txt"))
    assert not call(reputation_check, {"kind": "phone", "value": "(809) 555-0147"})[0]
    assert not call(reputation_check, {"kind": "link", "value": "banreservas-verificacion.example.com/acceso"})[0]
    assert not call(domain_info, {"address": "https://banreservas-verificacion.example.com"})[0]
    assert ("phone", "+18095550147") in fake_lookups


def test_items_not_in_the_message_are_refused(fake_lookups):
    reputation_check, domain_info, _ = lookup_tools(load(SAMPLES / "banreservas-text.txt"))
    for args in ({"kind": "phone", "value": "+1 212 555 0100"},
                 {"kind": "link", "value": "https://other.example.org"},
                 {"kind": "email", "value": "grandma@example.com"},
                 {"kind": "attachment", "value": "0" * 64}):
        error, text = call(reputation_check, args)
        assert error and "appear in the message" in text
    assert call(domain_info, {"address": "other.example.org"})[0]
    assert fake_lookups == []  # nothing was sent anywhere


def test_the_recipients_own_address_is_never_sent(fake_lookups):
    reputation_check, _, _ = lookup_tools(load(SAMPLES / "fake-paypal.eml"))
    error, text = call(reputation_check, {"kind": "email", "value": "You@Example.com"})
    assert error and "recipient's own address" in text
    assert not call(reputation_check, {"kind": "email", "value": "service@paypa1-support.example.org"})[0]
    fingerprint = next(iter(load(SAMPLES / "fake-paypal.eml").known_fingerprints))
    assert not call(reputation_check, {"kind": "attachment", "value": fingerprint})[0]
    assert fake_lookups == [("email", "service@paypa1-support.example.org"), ("attachment", fingerprint)]


def test_addresses_read_from_a_screenshot_are_accepted(fake_lookups):
    evidence = Evidence(kind="screenshot", source_name="x", pictures=[b"png"])
    reputation_check, _, extract_links = lookup_tools(evidence)
    assert not call(reputation_check, {"kind": "link", "value": "https://usps.com-tracking.example.com/update"})[0]


def test_links_found_by_tools_become_lookup_able(fake_lookups):
    evidence = Evidence(kind="text", source_name="x", text="hello")
    reputation_check, _, extract_links = lookup_tools(evidence)
    assert call(reputation_check, {"kind": "link", "value": "https://new.example.com"})[0]
    call(extract_links, {"text": "see https://new.example.com/x"})
    assert not call(reputation_check, {"kind": "link", "value": "https://new.example.com"})[0]
