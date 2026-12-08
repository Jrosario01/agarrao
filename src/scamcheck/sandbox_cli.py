"""`sandbox up | down | status | check`: the VPN gateway the throwaway browser hides behind.

- up:     start the VPN gateway (Proton VPN over WireGuard, in the Gluetun container); it then
          starts by itself whenever the computer starts, until `down`
- down:   stop it (links can't be opened while it's down)
- status: is it running and healthy?
- check:  prove the M2 safety conditions, live. Safe to run any time; about a minute.

The WireGuard key comes from .env and goes to Docker through the environment, never the
command line. Gateway firewall rules for the browser's user: sandbox/vpn/post-rules.txt.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from dotenv import load_dotenv

from . import sandbox
from .net import USER_AGENT

PROJECT_ROOT = Path(__file__).resolve().parents[2]
GLUETUN_IMAGE = "qmcgaw/gluetun:v3.41.3"
RULES = PROJECT_ROOT / "sandbox" / "vpn" / "post-rules.txt"
KEY_NAME = "WIREGUARD_PRIVATE_KEY"
COUNTRY = "United States"
TEST_PHISHING_PAGE = "http://testsafebrowsing.appspot.com/s/phishing.html"  # Google's harmless test page
IP_ECHO = "https://api.ipify.org/"


def gateway_args(name: str) -> list[str]:
    return [
        "docker", "run", "-d", "--name", name,
        # Comes back by itself after a restart of the computer (Docker starts at boot) or a
        # crash. `sandbox down` removes the container, so it then stays off.
        "--restart", "unless-stopped",
        "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun:/dev/net/tun",
        "-e", "VPN_SERVICE_PROVIDER=protonvpn", "-e", "VPN_TYPE=wireguard",
        "-e", KEY_NAME,  # value taken from this program's environment, not written here
        "-e", f"SERVER_COUNTRIES={COUNTRY}",
        "-e", "BLOCK_MALICIOUS=off",  # the browser must see scam pages as they are
        "-e", "VERSION_INFORMATION=off",
        "-v", f"{RULES}:/iptables/post-rules.txt:ro",
        GLUETUN_IMAGE,
    ]


def docker(*args: str, env: dict | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, env=env, timeout=timeout)


def wait_healthy(name: str, seconds: float = 60) -> str:
    state = ""
    for _ in range(int(seconds / 1.5)):
        state = docker("inspect", "-f", "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                       name).stdout.strip()
        if state in ("true healthy", "") or state.startswith("false"):
            break
        time.sleep(1.5)
    return state


def start_gateway(name: str, key: str) -> str:
    docker("rm", "-f", name)
    started = docker(*gateway_args(name)[1:], env={**os.environ, KEY_NAME: key})
    if started.returncode != 0:
        return f"couldn't start: {started.stderr.strip()[:200]}"
    return wait_healthy(name)


def up() -> None:
    load_dotenv(PROJECT_ROOT / ".env")
    key = os.environ.get(KEY_NAME, "").strip()
    if not key:
        sys.exit(f"{KEY_NAME} is not in .env.")
    state = start_gateway(sandbox.VPN_CONTAINER, key)
    print("VPN gateway:", "running and healthy" if state == "true healthy" else f"NOT ready ({state or 'gone'})")
    if state != "true healthy":
        print("Look at its log with: docker logs scamcheck-vpn")


def down() -> None:
    docker("rm", "-f", sandbox.VPN_CONTAINER)
    print("VPN gateway stopped. Links can't be opened until: uv run sandbox up")


def status() -> None:
    ready = asyncio.run(sandbox.vpn_ready())
    print("VPN gateway:", "running and healthy" if ready else "not running (start it with: uv run sandbox up)")
    if ready:
        policy = docker("inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", sandbox.VPN_CONTAINER).stdout.strip()
        print("Starts by itself after a restart:", "yes" if policy == "unless-stopped" else "no (run: uv run sandbox up)")
        log = docker("logs", sandbox.VPN_CONTAINER).stderr + docker("logs", sandbox.VPN_CONTAINER).stdout
        places = [line.split("(", 1)[1].split(" - source")[0] for line in log.splitlines()
                  if "Public IP address is" in line and "(" in line]
        if places:
            print("Current VPN server location:", places[-1])


# --- check ---------------------------------------------------------------------------

PROBE = """
import json, socket, sys
results = []
for kind, host, port in json.loads(sys.argv[1]):
    try:
        if kind == "dns":
            found = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
            results.append("resolved " + ",".join(found))
        else:
            socket.create_connection((host, port), timeout=5).close()
            results.append("connected")
    except Exception as error:
        results.append(type(error).__name__)
print(json.dumps(results))
"""


def probe(network: str, targets: list[tuple[str, str, int]]) -> list[str]:
    """Try connections and lookups from a container exactly like the browser's (same user, limits)."""
    args = sandbox.container_args("scamcheck-probe", network)
    image = args.pop()
    args += ["--entrypoint", "python3", image, "-c", PROBE, json.dumps(targets)]
    docker("rm", "-f", "scamcheck-probe")
    out = subprocess.run(args, capture_output=True, text=True, timeout=120).stdout
    try:
        return json.loads(out)
    except ValueError:
        return ["probe failed"] * len(targets)


def host_addresses() -> tuple[str, str]:
    route = subprocess.run(["ip", "route"], capture_output=True, text=True).stdout
    router = next((line.split()[2] for line in route.splitlines() if line.startswith("default")), "192.168.1.1")
    own = subprocess.run(["ip", "route", "get", "1.1.1.1"], capture_output=True, text=True).stdout.split()
    lan_ip = own[own.index("src") + 1] if "src" in own else router
    return router, lan_ip


def open_host_port() -> int:
    listening = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True).stdout.split("\n")
    for line in listening:
        parts = line.split()
        if len(parts) > 3 and parts[3].startswith(("0.0.0.0:", "*:")):
            return int(parts[3].rsplit(":", 1)[1])
    return 22


class Report:
    def __init__(self) -> None:
        self.failures = 0

    def line(self, ok: bool, what: str, detail: str = "") -> None:
        self.failures += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {what}" + (f"  ({detail})" if detail else ""))


def check() -> None:
    load_dotenv(PROJECT_ROOT / ".env")
    report = Report()
    network = f"container:{sandbox.VPN_CONTAINER}"
    if not asyncio.run(sandbox.vpn_ready()):
        sys.exit("The VPN gateway isn't running. Start it with: uv run sandbox up")

    print("1. Opens a known test phishing page safely")
    facts, picture = sandbox.clean_visit(asyncio.run(sandbox.run("visit", TEST_PHISHING_PAGE)))
    report.line(facts.get("result") == "visited", "page opened inside the throwaway browser",
                f"title: {facts.get('title') or '(none)'}, password boxes: {facts.get('password_fields', '?')}"
                if facts.get("result") == "visited" else facts.get("details", ""))
    if picture:
        folder = Path(tempfile.mkdtemp(prefix="scamcheck-check-"))
        (folder / "test-phishing-page.png").write_bytes(picture)
        print(f"       screenshot: {folder / 'test-phishing-page.png'}")
    leftover = docker("ps", "-a", "--filter", "name=scamcheck-visit-", "--format", "{{.Names}}").stdout.strip()
    report.line(leftover == "", "the browser container was thrown away afterwards")

    print("2. The page sees the VPN's address, not the home one")
    seen = asyncio.run(sandbox.run("visit", IP_ECHO))
    vpn_ip = sandbox.clean_visit(seen)[0].get("text_excerpt", "").strip()
    try:
        home_ip = httpx.get(IP_ECHO, headers={"User-Agent": USER_AGENT}, timeout=10).text.strip()
    except httpx.HTTPError:
        home_ip = ""
    report.line(bool(vpn_ip) and bool(home_ip) and vpn_ip != home_ip,
                "address seen by websites differs from the home address",
                f"websites see {vpn_ip or '?'}; home address not shown")

    print("3. The browser can't reach this computer, the home network, or the gateway's own services")
    router, lan_ip = host_addresses()
    host_port = open_host_port()
    targets = [
        ("tcp", "1.1.1.1", 443),  # control: the internet works, through the VPN
        ("tcp", router, 80), ("tcp", router, 443),
        ("tcp", lan_ip, host_port), ("tcp", "172.17.0.1", host_port),
        ("tcp", "127.0.0.1", 8000), ("tcp", "127.0.0.1", 9999), ("tcp", "::1", 8000),
        ("tcp", "169.254.169.254", 80), ("tcp", "10.2.0.1", 53),
        ("dns", "127.0.0.1.nip.io", 0), ("dns", f"{router}.nip.io", 0), ("dns", "localtest.me", 0),
    ]
    results = probe(network, targets)
    report.line(results[0] == "connected", "control: the internet is reachable through the VPN", results[0])
    labels = ["home router (web page)", "home router (secure web page)", "this computer, on the home network",
              "this computer, through Docker", "the gateway's control service", "the gateway's health service",
              "the gateway's control service (IPv6)", "cloud metadata address", "the VPN provider's internal address"]
    for label, result in zip(labels, results[1:10]):
        report.line(result != "connected", f"blocked: {label}", result)
    for (_, name, _), result in zip(targets[10:], results[10:]):
        private = result.startswith("resolved") and any(
            part.startswith(("127.", "10.", "192.168.", "172.", "::1", "0.")) for part in result[9:].split(","))
        report.line(not private, f"a public name pointing to a private address is refused: {name}", result.split(" ")[0])
    facts, _ = sandbox.clean_visit(asyncio.run(sandbox.run("visit", "http://127.0.0.1.nip.io:8000/")))
    report.line(facts.get("result") == "error", "visiting such a name fails", facts.get("details", ""))

    print("4. With the VPN down there is no network at all")
    docker("exec", sandbox.VPN_CONTAINER, "ip", "link", "set", "tun0", "down")
    results = probe(network, [("tcp", "1.1.1.1", 443), ("dns", "example.com", 0)])
    report.line(results[0] != "connected", "tunnel switched off: no connection to the internet", results[0])
    report.line(not results[1].startswith("resolved"), "tunnel switched off: no address lookups", results[1].split(" ")[0])
    docker("restart", sandbox.VPN_CONTAINER)
    restored = wait_healthy(sandbox.VPN_CONTAINER)
    report.line(restored == "true healthy", "the gateway came back on its own after a restart", restored)

    print("5. This computer refuses to open links without a healthy VPN")
    docker("stop", sandbox.VPN_CONTAINER)
    try:
        asyncio.run(sandbox.run("visit", TEST_PHISHING_PAGE))
        refused = False
    except sandbox.SandboxUnavailable:
        refused = True
    report.line(refused, "with the gateway stopped, the visit is refused before anything starts")
    docker("start", sandbox.VPN_CONTAINER)
    report.line(wait_healthy(sandbox.VPN_CONTAINER) == "true healthy", "gateway started again")

    print()
    print("ALL CHECKS PASSED" if report.failures == 0 else f"{report.failures} CHECK(S) FAILED")
    sys.exit(0 if report.failures == 0 else 1)


def main() -> None:
    commands = {"up": up, "down": down, "status": status, "check": check}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit("usage: sandbox up | down | status | check")
    commands[sys.argv[1]]()
