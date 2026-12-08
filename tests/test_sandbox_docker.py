"""The real throwaway browser against practice scam pages, on a private Docker network
with no internet. Slow (starts containers): run with  uv run pytest -m sandbox"""

import asyncio
import subprocess
from pathlib import Path

import pytest

from scamcheck import sandbox

pytestmark = pytest.mark.sandbox
NETWORK = "scamcheck-test"
SUBNET, SERVER_IP = "10.250.99.0/24", "10.250.99.10"
HOSTS = {"phish.test": SERVER_IP, "collect.test": SERVER_IP}
SERVER = "scamcheck-test-pages"
FIXTURES = Path(__file__).parent / "sandbox_fixtures"
BASE = "http://phish.test:8080"


def docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


@pytest.fixture(scope="module", autouse=True)
def practice_pages():
    docker("rm", "-f", SERVER, check=False)
    docker("network", "rm", NETWORK, check=False)
    docker("network", "create", "--internal", "--subnet", SUBNET, NETWORK)  # --internal: no way out to the internet
    docker("run", "-d", "--name", SERVER, "--network", NETWORK, "--ip", SERVER_IP,
           "--network-alias", "phish.test", "--network-alias", "collect.test",
           "-v", f"{FIXTURES}:/srv:ro", "--user", "pwuser",
           "mcr.microsoft.com/playwright/python:v1.65.3-noble", "python3", "/srv/server.py")
    for _ in range(50):
        ready = docker("exec", SERVER, "python3", "-c",
                       "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/login')", check=False)
        if ready.returncode == 0:
            break
        subprocess.run(["sleep", "0.2"])
    yield
    docker("rm", "-f", SERVER, check=False)
    docker("network", "rm", NETWORK, check=False)


def visit(path_or_url):
    url = path_or_url if "://" in path_or_url else BASE + path_or_url
    return sandbox.clean_visit(asyncio.run(sandbox.run("visit", url, network=NETWORK, hosts=HOSTS)))


def expand(path_or_url):
    url = path_or_url if "://" in path_or_url else BASE + path_or_url
    return sandbox.clean_expand(asyncio.run(sandbox.run("expand", url, network=NETWORK, hosts=HOSTS)))


def test_chromes_own_sandbox_is_on():
    report = asyncio.run(sandbox.run("sandbox_report", "", network=NETWORK, hosts=HOSTS))
    assert report["processes_with_no_sandbox_flag"] == 0
    assert report["renderers"], "no page process found"
    assert all(r["own_namespaces"] and r["extra_syscall_filters"] is not False for r in report["renderers"])


def test_fake_login_page():
    facts, picture = visit("/login")
    assert facts["result"] == "visited" and facts["title"] == "Example Bank - Sign in"
    assert facts["password_fields"] == 1 and facts["sign_in_fields"] >= 1
    assert facts["forms"][0]["sends_to_site"] == "collect.test"
    assert facts["forms"][0]["same_site_as_page"] is False
    assert "account is locked" in facts["text_excerpt"]
    assert picture.startswith(b"\x89PNG")


def test_card_form():
    facts, _ = visit("/card")
    assert facts["card_fields"] >= 3


def test_redirects_are_traced():
    facts, _ = visit("/r1")
    assert facts["http_redirects"] == [f"{BASE}/r1", f"{BASE}/r2"]
    assert facts["final_address"] == f"{BASE}/login"
    facts, _ = visit("/js")
    assert facts["final_address"] == f"{BASE}/login" and f"{BASE}/js" in facts["page_moved_to"]


def test_page_cannot_reach_local_addresses():
    facts, _ = visit("/local")
    assert facts["result"] == "visited"
    assert facts["blocked_local_requests"] >= 4  # router, cloud metadata, 127.0.0.1, localhost


def test_local_links_refused_outright():
    for url in ("http://127.0.0.1:8000/", "http://localhost/", "http://192.168.1.1/", "http://[::1]/",
                "http://2130706433/", "http://169.254.169.254/"):
        facts, picture = visit(url)
        assert facts["result"] == "error" and "local or private" in facts["details"], url
        assert picture is None


def test_downloads_popups_and_dialogs():
    assert "downloads a file" in visit("/download")[0]["details"]
    facts, _ = visit("/popup")
    assert facts.get("dialogs_dismissed", 0) >= 1 and facts.get("popups_closed", 0) >= 1


def test_missing_site():
    facts, _ = visit("http://no-such-site.test/")
    assert facts["result"] == "error" and facts["details"]


def test_expand_follows_hops_without_rendering():
    result = expand("/r1")
    assert [h.get("status") for h in result["hops"]] == [302, 301, 200]
    assert result["final_address"] == f"{BASE}/login"
    result = expand("/meta")
    assert "meta refresh" in result["hops"][0]["moves_on_by"] and result["final_address"] == f"{BASE}/login"
    result = expand("/to-local")
    assert "local or private" in result["hops"][-1]["blocked"]


def test_containers_are_thrown_away(monkeypatch):
    monkeypatch.setattr(sandbox, "VISIT_TIMEOUT_S", 8)
    facts, _ = visit("/slow")
    assert facts == {"result": "error", "details": "the page took too long to load"}
    left = docker("ps", "-a", "--filter", "name=scamcheck-visit-", "--format", "{{.Names}}").stdout.strip()
    assert left == ""


def test_without_vpn_nothing_runs(monkeypatch):
    async def not_ready():
        return False
    monkeypatch.setattr(sandbox, "vpn_ready", not_ready)
    with pytest.raises(sandbox.SandboxUnavailable):
        asyncio.run(sandbox.run("visit", f"{BASE}/login"))
