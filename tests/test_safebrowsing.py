"""Google Safe Browsing: link tidying must match Google's published examples exactly,
or fingerprints won't match. Examples from developers.google.com/safe-browsing
(URLs and Hashing). Offline: nothing is sent."""

import asyncio
import base64
import hashlib

import httpx
import pytest

from scamcheck import safebrowsing
from scamcheck.safebrowsing import canonicalize, expressions


def canonical(url):
    host, path, query = canonicalize(url)
    return host + path + ("" if query is None else "?" + query)


@pytest.mark.parametrize("url, expected", [
    ("http://host/%25%32%35", "host/%25"),
    ("http://host/%25%32%35%25%32%35", "host/%25%25"),
    ("http://host/%2525252525252525", "host/%25"),
    ("http://host/asdf%25%32%35asd", "host/asdf%25asd"),
    ("http://host/%%%25%32%35asd%%", "host/%25%25%25asd%25%25"),
    ("http://www.google.com/", "www.google.com/"),
    ("http://%31%36%38%2e%31%38%38%2e%39%39%2e%32%36/%2E%73%65%63%75%72%65/%77%77%77%2E%65%62%61%79%2E%63%6F%6D/",
     "168.188.99.26/.secure/www.ebay.com/"),
    ("http://host%23.com/%257Ea%2521b%2540c%2523d%2524e%25f%255E00%252611%252A22%252833%252944_55%252B",
     "host%23.com/~a!b@c%23d$e%25f^00&11*22(33)44_55+"),
    ("http://3279880203/blah", "195.127.0.11/blah"),
    ("http://www.google.com/blah/..", "www.google.com/"),
    ("www.google.com/", "www.google.com/"),
    ("www.google.com", "www.google.com/"),
    ("http://www.evil.com/blah#frag", "www.evil.com/blah"),
    ("http://www.GOOgle.com/", "www.google.com/"),
    ("http://www.google.com.../", "www.google.com/"),
    ("http://www.google.com/foo\tbar\rbaz\n2", "www.google.com/foobarbaz2"),
    ("http://www.google.com/q?", "www.google.com/q?"),
    ("http://www.google.com/q?r?", "www.google.com/q?r?"),
    ("http://www.google.com/q?r?s", "www.google.com/q?r?s"),
    ("http://evil.com/foo#bar#baz", "evil.com/foo"),
    ("http://evil.com/foo;", "evil.com/foo;"),
    ("http://evil.com/foo?bar;", "evil.com/foo?bar;"),
    ("http://notrailingslash.com", "notrailingslash.com/"),
    ("http://www.gotaport.com:1234/", "www.gotaport.com/"),
    ("  http://www.google.com/  ", "www.google.com/"),
    ("http:// leadingspace.com/", "%20leadingspace.com/"),
    ("http://%20leadingspace.com/", "%20leadingspace.com/"),
    ("%20leadingspace.com/", "%20leadingspace.com/"),
    ("https://www.securesite.com/", "www.securesite.com/"),
    ("http://host.com/ab%23cd", "host.com/ab%23cd"),
    ("http://host.com//twoslashes?more//slashes", "host.com/twoslashes?more//slashes"),
])
def test_tidying_matches_googles_examples(url, expected):
    assert canonical(url) == expected


def test_expressions_match_googles_example():
    assert expressions("http://a.b.c/1/2.html?param=1") == [
        "a.b.c/1/2.html?param=1", "a.b.c/1/2.html", "a.b.c/", "a.b.c/1/",
        "b.c/1/2.html?param=1", "b.c/1/2.html", "b.c/", "b.c/1/",
    ]
    assert expressions("http://a.b.c.d.e.f.g/1.html") == [
        "a.b.c.d.e.f.g/1.html", "a.b.c.d.e.f.g/", "c.d.e.f.g/1.html", "c.d.e.f.g/",
        "d.e.f.g/1.html", "d.e.f.g/", "e.f.g/1.html", "e.f.g/", "f.g/1.html", "f.g/",
    ]
    assert expressions("http://1.2.3.4/1/") == ["1.2.3.4/1/", "1.2.3.4/"]


def run_check(monkeypatch, link, answer):
    monkeypatch.setenv(safebrowsing.KEY_NAME, "test-key")
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["key_header"] = request.headers.get("X-Goog-Api-Key")
        return httpx.Response(200, json=answer(request))

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await safebrowsing.check(client, link)

    return asyncio.run(go()), seen


def test_only_4_byte_prefixes_leave_and_the_key_stays_out_of_the_url(monkeypatch):
    result, seen = run_check(monkeypatch, "https://bad.example.com/login?id=me", lambda r: {})
    assert result["result"] == "not_listed"
    assert "bad.example" not in seen["url"] and "test-key" not in seen["url"]
    assert seen["key_header"] == "test-key"
    prefixes = httpx.URL(seen["url"]).params.get_list("hashPrefixes")
    assert prefixes and all(len(base64.b64decode(p)) == 4 for p in prefixes)


def test_a_listed_site_is_found(monkeypatch):
    full = hashlib.sha256(b"bad.example.com/").digest()
    answer = {"fullHashes": [
        {"fullHash": base64.b64encode(full).decode(), "fullHashDetails": [{"threatType": "SOCIAL_ENGINEERING"}]},
        {"fullHash": base64.b64encode(b"x" * 32).decode(), "fullHashDetails": [{"threatType": "MALWARE"}]},
    ]}
    result, _ = run_check(monkeypatch, "https://bad.example.com/login", lambda r: answer)
    assert result["result"] == "listed"
    assert result["details"] == ["suspected phishing or deceptive site"]  # not the other site's MALWARE
    assert "http" not in str(result)  # no web address the agent could copy into the reply


def test_without_a_key_it_says_so(monkeypatch):
    monkeypatch.delenv(safebrowsing.KEY_NAME, raising=False)
    result = asyncio.run(safebrowsing.check(None, "https://x.example.com"))
    assert result["result"] == "not_set_up"


def _pb_bytes(number, payload):
    return bytes([number << 3 | 2, len(payload)]) + payload


def _pb_varint(number, value):
    return bytes([number << 3 | 0, value])


def test_googles_binary_answer_is_read(monkeypatch):
    full = hashlib.sha256(b"bad.example.com/").digest()
    phishing = _pb_bytes(2, _pb_varint(1, 2))  # threat type 2 = SOCIAL_ENGINEERING
    canary = _pb_bytes(2, _pb_varint(1, 1) + _pb_bytes(2, bytes([1])))  # MALWARE, but CANARY
    unknown = _pb_bytes(2, _pb_varint(1, 99))  # unknown threat number: dropped
    body = _pb_bytes(1, _pb_bytes(1, full) + phishing + canary + unknown) + _pb_bytes(2, _pb_varint(1, 30))
    entries = safebrowsing._decode_protobuf(body)
    assert entries == [(full, [("SOCIAL_ENGINEERING", []), ("MALWARE", ["CANARY"])])]

    monkeypatch.setenv(safebrowsing.KEY_NAME, "test-key")

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(
            200, content=body, headers={"content-type": "application/x-protobuf"}))
        async with httpx.AsyncClient(transport=transport) as client:
            return await safebrowsing.check(client, "https://bad.example.com/login")

    result = asyncio.run(go())
    assert result["result"] == "listed" and result["details"] == ["suspected phishing or deceptive site"]


def test_garbled_answer_is_an_error_not_a_clean_result(monkeypatch):
    monkeypatch.setenv(safebrowsing.KEY_NAME, "test-key")

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(
            200, content=b"\x0a\xff\xff", headers={"content-type": "application/x-protobuf"}))
        async with httpx.AsyncClient(transport=transport) as client:
            return await safebrowsing.check(client, "https://x.example.com")

    assert asyncio.run(go())["result"] == "error"
