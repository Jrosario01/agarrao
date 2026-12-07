"""The offline tools: lookalike_check, phone_info, decode_qr (plain code, no AI)."""

import pytest
from helpers import qr_png

from scamcheck.brands import BRANDS
from scamcheck.domains import split_host
from scamcheck.lookalike import check_address, skeleton
from scamcheck.phones import phone_facts
from scamcheck.qr import read_codes


def imitated(address):
    return [item["company"] for item in check_address(address).get("imitates", [])]


# --- lookalike_check -------------------------------------------------------------

def test_official_address_is_recognised():
    result = check_address("https://secure.paypal.com/signin")
    assert result["official_address_of"] == ["PayPal"]
    assert "imitates" not in result


@pytest.mark.parametrize("address, company", [
    ("http://paypal.com.account-verify.example.net/login", "PayPal"),  # real name in front
    ("service@paypa1-support.example.org", "PayPal"),  # digit 1 for letter l
    ("https://pаypal.com/login", "PayPal"),  # Cyrillic а
    ("https://paypal-login.web.app", "PayPal"),  # free site with the name in it
    ("https://usps.com-tracking.example.com/update", "USPS"),
    ("https://uspsdelivery.example.com", "USPS"),  # short name glued to a scam word
    ("banreservas-verificacion.example.com/acceso", "Banreservas"),
    ("https://amazom.com/account", "Amazon"),  # one letter swapped
    ("https://paypall.com", "PayPal"),  # letter doubled
    ("https://payapl.com", "PayPal"),  # neighbours switched
    ("https://m365-admin-notice.example.com", "Microsoft"),
    ("https://ezpassny-tolls.example.com", "E-ZPass New York"),
])
def test_imitations_are_caught(address, company):
    assert company in imitated(address)


def strength(address, company):
    item = next(i for i in check_address(address)["imitates"] if i["company"] == company)
    return "strong" if item["how_strong"].startswith("strong") else "possible"


def test_how_strong_each_match_is():
    assert strength("https://banreservas-verificacion.example.com", "Banreservas") == "strong"
    assert strength("https://paypal-login.web.app", "PayPal") == "strong"  # free site
    assert strength("https://walmart.ca", "Walmart") == "possible"  # name alone, unlisted address


def test_another_companys_own_name_is_not_a_typo():
    assert "New Jersey E-ZPass" not in imitated("https://ezpassny-tolls.example.com")


def test_punycode_name_is_decoded_and_caught():
    encoded = "pаypal.com".encode("idna").decode()  # Cyrillic а, as it travels: xn--...
    result = check_address(f"https://{encoded}/x")
    assert result["reads_as"] == "pаypal.com"
    assert "PayPal" in imitated(encoded)


@pytest.mark.parametrize("address", [
    "https://purchase-orders.example.com",  # contains "chase" inside a normal word
    "https://www.applebees.com",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.weather.gov",
    "https://startups.com",  # contains "ups.com" but isn't UPS
    "https://www.gazelle.com",  # contains "zelle.com"
    "https://purchase.com",  # contains "chase.com"
    "https://www.discovery.com",  # "discover" plus a letter is just another word
    "https://www.citizensbank.com",  # starts with "citi"
])
def test_ordinary_names_are_not_flagged(address):
    assert imitated(address) == []


def test_part_of_an_official_name_is_not_official():
    # "fargo.com" appears inside "wellsfargo.com" but is a different address.
    assert "official_address_of" not in check_address("https://fargo.com")


def test_government_endings():
    result = check_address("https://www.socialsecurity.gov")
    assert "us_government_only_ending" in result["flags"] and "imitates" not in result
    assert "IRS" in imitated("https://irs.gov-refund.example.com/claim")  # .gov only in front


def test_free_email_says_nothing_about_the_sender():
    result = check_address("chase.alerts.team@gmail.com")
    assert "free_email_service_anyone_can_use" in result["flags"] and "imitates" not in result


@pytest.mark.parametrize("address, company", [
    ("https://www.tdbank.com", "TD Bank"),
    ("https://login.microsoftonline.com/common", "Microsoft"),
    ("notices@bpd.com.do", "Banco Popular Dominicano"),
    ("https://www.alticeusa.com", "Altice USA (Optimum)"),
])
def test_second_check_addresses_are_official(address, company):
    assert company in check_address(address)["official_address_of"]


def test_free_sites_and_open_services_are_flagged():
    assert "free_site_anyone_can_create" in check_address("https://evil.github.io/login")["flags"]
    assert "service_where_anyone_can_post_pages_forms_or_files" in check_address(
        "https://docs.google.com/forms/d/abc/viewform")["flags"]


def test_numeric_address_has_no_owner():
    assert check_address("http://192.0.2.7/login")["flags"] == ["no_name_only_a_number_or_local_address"]


def test_skeleton_sees_through_lookalike_letters():
    assert skeleton("pаypa1") == skeleton("paypal")
    assert skeleton("arnazon") == skeleton("amazon")


def test_brand_list_is_well_formed():
    names = [brand.name for brand in BRANDS]
    assert len(names) == len(set(names)) and len(names) >= 40
    for brand in BRANDS:
        assert brand.country in ("US", "DO")
        assert brand.official_domains, brand.name  # keywords may be empty: "viva" is an everyday word
        for domain in brand.official_domains:
            # Each official address is exactly the owner part, nothing in front.
            assert split_host(domain).owner == domain, (brand.name, domain)
        for keyword in brand.keywords:
            assert keyword == keyword.lower() and keyword.isalnum() and len(keyword) >= 3, (brand.name, keyword)


def test_every_official_address_is_recognised_and_not_called_an_imitation():
    for brand in BRANDS:
        for domain in brand.official_domains:
            result = check_address(f"https://{domain}/")
            assert brand.name in result.get("official_address_of", []), (brand.name, domain)
            assert "imitates" not in result


# --- phone_info ------------------------------------------------------------------

def test_dominican_number_written_without_country_code():
    facts = phone_facts("809-555-0147")
    assert facts["country"] == "Dominican Republic"
    assert facts["international_format"] == "+1 809-555-0147"
    assert "plus_1_number_outside_the_us_and_canada" in facts["flags"]


def test_us_number():
    facts = phone_facts("+1 (202) 555-0199")
    assert (facts["country"], facts["area"]) == ("United States", "Washington D.C.")
    assert facts["flags"] == []


def test_line_types_and_flags():
    assert phone_facts("1-800-555-0100")["line_type"] == "toll-free"
    assert "premium_rate_calling_or_texting_costs_extra" in phone_facts("+1 900 555 0123")["flags"]
    assert "not_a_valid_number" in phone_facts("+44 7700 900123")["flags"]


def test_short_codes_and_non_numbers():
    assert phone_facts("72975")["kind"] == "short code"
    assert "error" in phone_facts("call me")


def test_every_answer_states_the_limits():
    assert "can't tell" not in phone_facts("72975")  # short codes carry their own note
    assert "faked" in phone_facts("+1 (202) 555-0199")["limits"]


# --- decode_qr -------------------------------------------------------------------

@pytest.mark.parametrize("text, action", [
    ("https://pay-parking.example.com/ticket?id=4471", "opens a web page"),
    ("tel:+18095550147", "calls a phone number"),
    ("bitcoin:bc1qexampleexampleexample?amount=0.05", "asks for a cryptocurrency payment"),
    ("WIFI:S:FreeAirportWiFi;T:nopass;;", "joins a Wi-Fi network"),
])
def test_qr_codes_are_read_never_followed(text, action):
    codes = read_codes(qr_png(text))
    assert len(codes) == 1
    assert (codes[0]["text"], codes[0]["what_scanning_it_does"]) == (text, action)


def test_qr_link_is_checked_like_any_link():
    codes = read_codes(qr_png("http://192.0.2.7/pay"))
    assert "numeric_ip_address_instead_of_a_name" in codes[0]["links"][0]["flags"]
