"""Finding links and reading emails (plain code, no AI)."""

import hashlib
from pathlib import Path

from scamcheck.domains import split_host
from scamcheck.emailparse import email_facts
from scamcheck.intake import load
from scamcheck.links import find_links, read_html

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def hosts(text):
    return [link.host for link in find_links(text)]


def test_finds_full_and_bare_links():
    assert hosts("Go to https://secure.example.com/login now") == ["secure.example.com"]
    assert hosts("ingrese en banreservas-verificacion.example.com/acceso antes") == [
        "banreservas-verificacion.example.com"
    ]


def test_any_real_ending_counts_but_file_names_do_not():
    assert hosts("verify at account-help.top/x or pay.example.cyou") == ["account-help.top", "pay.example.cyou"]
    assert hosts("see notes.txt and invoice.pdf") == []


def test_trailing_punctuation_is_not_part_of_the_link():
    assert [link.url for link in find_links("Visit https://a.example.com/x.")] == ["https://a.example.com/x"]


def test_flags_common_tricks():
    def flags(text):
        return find_links(text)[0].flags

    assert "text_before_@_hides_the_real_site" in flags("https://paypal.com@evil.example.net/x")
    assert "link_shortener_hides_destination" in flags("https://bit.ly/abc")
    assert "numeric_ip_address_instead_of_a_name" in flags("http://192.0.2.7/login")
    assert "not_encrypted_http" in flags("http://pay.example.com")
    assert "letters_from_another_alphabet_in_address" in flags("go to pаypal.com now")  # Cyrillic а


def test_hidden_link_destination_is_flagged():
    _, links = read_html('<a href="http://paypal.com.account-verify.example.net/x">https://www.paypal.com</a>')
    assert len(links) == 1  # the shown address isn't listed as a link of its own
    assert "shows_www.paypal.com_but_goes_to_paypal.com.account-verify.example.net" in links[0].flags


def test_same_owner_is_not_a_mismatch():
    _, links = read_html('<a href="https://www.paypal.com/signin">paypal.com</a>')
    assert not any(flag.startswith("shows_") for flag in links[0].flags)


def test_owner_of_an_address():
    address = split_host("usps.com-tracking.example.com")
    assert (address.owner, address.front) == ("example.com", "usps.com-tracking")
    assert split_host("bhd.com.do").owner == "bhd.com.do"
    assert split_host("paypal-login.web.app").free_hosting
    assert split_host("192.0.2.7").owner == ""


def test_fake_paypal_email_facts():
    evidence = load(SAMPLES / "fake-paypal.eml")
    facts = email_facts(evidence.email, evidence.text)
    assert facts["from_address"] == "service@paypa1-support.example.org"
    assert "replies_go_to_a_different_domain_than_the_sender" in facts["warning_flags"]
    assert "attachment_Invoice_8812.pdf_is_really_a_program" in facts["warning_flags"]
    attachment = facts["attachments"][0]
    assert attachment["real_type_from_first_bytes"] == "Windows program"
    raw = evidence.email.get_payload()[-1].get_payload(decode=True)
    assert attachment["sha256_fingerprint"] == hashlib.sha256(raw).hexdigest()
