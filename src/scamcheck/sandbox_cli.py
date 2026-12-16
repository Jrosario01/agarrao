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
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from dotenv import load_dotenv

from . import images, sandbox, voice
from .net import USER_AGENT

PROJECT_ROOT = Path(__file__).resolve().parents[2]
GLUETUN_IMAGE = sandbox.GLUETUN_IMAGE
DOCKERFILE = PROJECT_ROOT / "sandbox" / "browser" / "Dockerfile"
BROWSER_MAX_AGE_DAYS = 45  # browsers get security fixes every few weeks
RULES = PROJECT_ROOT / "sandbox" / "vpn" / "post-rules.txt"
KEY_NAME = "WIREGUARD_PRIVATE_KEY"
COUNTRY = "United States"
TEST_PHISHING_PAGE = "http://testsafebrowsing.appspot.com/s/phishing.html"  # Google's harmless test page
IP_ECHO = "https://api.ipify.org/"


def gateway_args(name: str) -> list[str]:
    return [
        "docker", "create", "--name", name,
        # Comes back by itself after a restart of the computer (Docker starts at boot) or a
        # crash. `sandbox down` removes the container, so it then stays off.
        "--restart", "unless-stopped",
        "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun:/dev/net/tun",
        "-e", "VPN_SERVICE_PROVIDER=protonvpn", "-e", "VPN_TYPE=wireguard",
        "-e", KEY_NAME,  # value taken from this program's environment, not written here
        "-e", f"SERVER_COUNTRIES={COUNTRY}",
        # In Gluetun's Proton list this picks exactly the ordinary paid servers (110 in the US,
        # 19 cities, Dec 2026). Without it, about 4 in 10 picks were Secure Core (double hop
        # through Iceland/Switzerland/Sweden, placed in Czechia by location databases) or Tor
        # servers, which many sites block or treat differently.
        "-e", "STREAM_ONLY=on",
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


def ensure_browser_network() -> str:
    """The browser's private room network: internal (no way out) and isolated (no address on
    this computer). Created once; Docker keeps it across restarts."""
    if docker("network", "inspect", sandbox.BROWSER_NET).returncode == 0:
        return ""
    made = docker("network", "create", "--internal",
                  "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                  "-o", "com.docker.network.bridge.name=br-scamcheck",
                  "--subnet", sandbox.BROWSER_SUBNET, "--ip-range", sandbox.BROWSER_RANGE,
                  sandbox.BROWSER_NET)
    return "" if made.returncode == 0 else f"couldn't create the browser network: {made.stderr.strip()[:200]}"


def start_gateway(name: str, key: str) -> str:
    docker("rm", "-f", name)
    problem = ensure_browser_network()
    if problem:
        return problem
    created = docker(*gateway_args(name)[1:], env={**os.environ, KEY_NAME: key})
    if created.returncode != 0:
        return f"couldn't create: {created.stderr.strip()[:200]}"
    # Second network: the door into the browser's private room, at a fixed address.
    joined = docker("network", "connect", "--ip", sandbox.GATEWAY_IP, sandbox.BROWSER_NET, name)
    if joined.returncode != 0:
        docker("rm", "-f", name)
        return f"couldn't join the browser network: {joined.stderr.strip()[:200]}"
    started = docker("start", name)
    if started.returncode != 0:
        return f"couldn't start: {started.stderr.strip()[:200]}"
    return wait_healthy(name)


def browser_age_days() -> int | None:
    """How old the browser's base (Playwright + Chromium release) is. Old browsers are the usual way in."""
    from datetime import datetime, timezone
    base = next(line.split()[1] for line in DOCKERFILE.read_text().splitlines() if line.startswith("FROM "))
    created = docker("inspect", "-f", "{{.Created}}", base).stdout.strip()
    try:
        made = datetime.fromisoformat(created[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - made).days


def browser_age_line() -> tuple[bool, str]:
    age = browser_age_days()
    if age is None:
        return False, "browser age unknown (rebuild: docker build -t scamcheck-browser:1 sandbox/browser)"
    if age > BROWSER_MAX_AGE_DAYS:
        return False, f"the browser release is {age} days old: update it (docs/install.md, Keeping it up to date)"
    return True, f"browser release is {age} days old (update after {BROWSER_MAX_AGE_DAYS})"


GVISOR = Path("/opt/gvisor/runsc")
GVISOR_MAX_AGE_DAYS = 90


def gvisor_line() -> tuple[bool, str]:
    """Is gVisor registered with Docker, and how old is its release?"""
    from datetime import datetime
    runtimes = docker("info", "--format", "{{range $k, $v := .Runtimes}}{{$k}} {{end}}").stdout.split()
    if images.GVISOR_RUNTIME not in runtimes:
        return False, "gVisor isn't registered with Docker: pictures and voice notes can't be checked (docs/install.md, step 4)"
    try:
        version = subprocess.run([str(GVISOR), "--version"], capture_output=True, text=True, timeout=10).stdout
        released = datetime.strptime(version.split("release-")[1][:8], "%Y%m%d")
    except (OSError, IndexError, ValueError, subprocess.TimeoutExpired):
        return False, "gVisor's version couldn't be read"
    age = (datetime.now() - released).days
    if age > GVISOR_MAX_AGE_DAYS:
        return False, f"gVisor release is {age} days old: update it (docs/install.md, Keeping it up to date)"
    return True, f"gVisor release is {age} days old (update after {GVISOR_MAX_AGE_DAYS})"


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
    for fresh, line in (browser_age_line(), gvisor_line()):
        print(("OK: " if fresh else "WARNING: ") + line)


# --- check ---------------------------------------------------------------------------

PROBE = """
import json, os, socket, sys
from concurrent.futures import ThreadPoolExecutor
def attempt(target):
    kind, host, port = target
    try:
        if kind == "kernel":
            return os.uname().release
        if kind == "routes":  # destination/gateway pairs, as numbers
            rows = [line.split() for line in open("/proc/net/route").read().splitlines()[1:]]
            return " ".join(f"{socket.inet_ntoa(bytes.fromhex(r[1])[::-1])}via{socket.inet_ntoa(bytes.fromhex(r[2])[::-1])}"
                            for r in rows)
        if kind == "dns":
            return "resolved " + ",".join(sorted({i[4][0] for i in socket.getaddrinfo(host, None)}))
        socket.create_connection((host, port), timeout=4).close()
        return "connected"
    except socket.gaierror as error:
        return f"gaierror {error.errno}"  # -2: no such name, -3: lookup failed for now
    except Exception as error:
        return type(error).__name__
with ThreadPoolExecutor(20) as pool:  # all at once: blocked attempts wait out their time limit
    print(json.dumps(list(pool.map(attempt, json.loads(sys.argv[1])))))
"""


def browser_drops() -> int:
    """Packets from the browser network stopped at the gateway's door (sandbox/vpn/post-rules.txt)."""
    total = 0
    for chain in ("INPUT", "FORWARD"):
        listing = docker("exec", sandbox.VPN_CONTAINER, "iptables", "-t", "mangle", "-L", chain, "-v", "-x", "-n").stdout
        total += sum(int(line.split()[0]) for line in listing.splitlines()
                     if " DROP " in f" {line} " and sandbox.BROWSER_SUBNET in line)
    return total


async def _probe(targets: list[tuple[str, str, int]]) -> list[str]:
    async with sandbox.private_room() as room:
        args = sandbox.container_args(f"scamcheck-probe-{secrets.token_hex(4)}", room, gateway_dns=True)
        image = args.pop()
        args += ["--entrypoint", "python3", image, "-c", PROBE, json.dumps(targets)]
        out = await asyncio.to_thread(subprocess.run, args, capture_output=True, text=True, timeout=120)
    try:
        return json.loads(out.stdout)
    except ValueError:
        return ["probe failed"] * len(targets)


def probe(targets: list[tuple[str, str, int]]) -> list[str]:
    """Try things from inside a private room, in a container exactly like the browser's
    (same runtime, user, limits, address lookups), wired the same way."""
    return asyncio.run(_probe(targets))


def fresh_names() -> list[tuple[str, str, int]]:
    """Two never-seen names (so no remembered answer) at two independent services, both
    answering 1.1.1.1. One answering proves lookups work; neither may answer with the tunnel cut."""
    return [("dns", f"x{secrets.token_hex(4)}.1.1.1.1.nip.io", 0),
            ("dns", f"x{secrets.token_hex(4)}.1-1-1-1.sslip.io", 0)]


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


def leftovers() -> str:
    names = docker("ps", "-a", "--format", "{{.Names}}").stdout.split()
    return " ".join(n for n in names if n.startswith(("scamcheck-visit-", "scamcheck-room-", "scamcheck-probe-",
                                                      "scamcheck-pictures-")))


def check() -> None:
    load_dotenv(PROJECT_ROOT / ".env")
    report = Report()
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
    report.line(leftovers() == "", "the browser and its private room were thrown away afterwards", leftovers())

    print("   The browser's walls")
    inner = asyncio.run(sandbox.run("sandbox_report", ""))
    renderers = inner.get("renderers") or []
    report.line(bool(renderers) and inner.get("processes_with_no_sandbox_flag") == 0
                and all(r.get("own_namespaces") and r.get("extra_syscall_filters") is not False for r in renderers),
                "each website runs locked in its own cell (Chrome's sandbox is on)")
    kernel, routes = probe([("kernel", "", 0), ("routes", "", 0)])
    report.line("gvisor" in kernel, "the browser runs on gVisor's stand-in kernel", kernel)
    default_routes = [r for r in routes.split() if r.startswith("0.0.0.0via")]
    report.line(default_routes == [f"0.0.0.0via{sandbox.GATEWAY_IP}"],
                "the private room's only way out is the VPN gateway", ", ".join(default_routes) or "no route out")
    bridge = subprocess.run(["ip", "-4", "-o", "addr", "show", "br-scamcheck"], capture_output=True, text=True)
    report.line(bridge.returncode == 0 and "inet " not in bridge.stdout,
                "this computer has no address on the browser network", "none" if "inet " not in bridge.stdout else "has one")
    fresh, line = browser_age_line()
    report.line(fresh, "the browser is up to date", line)

    print("   The sealed picture box")
    args = images.box_args("scamcheck-pictures-check")
    image = args.pop()
    probe_box = ("import os, socket\nprint(os.uname().release)\ntry:\n socket.create_connection(('1.1.1.1', 443), timeout=3)\n"
                 " print('connected')\nexcept OSError:\n print('no network')")
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", probe_box], capture_output=True, text=True,
                         timeout=60).stdout.split()
    report.line(bool(out) and "gvisor" in out[0], "pictures are decoded on gVisor's stand-in kernel", out[0] if out else "box didn't run")
    report.line(out[-1:] == ["network"], "the picture box has no network", " ".join(out[1:]) or "box didn't run")

    print("   The sealed voice box")
    args = voice.box_args("scamcheck-voice-check")
    image = args.pop()
    out = subprocess.run([*args, "--entrypoint", "python3", image, "-c", probe_box], capture_output=True, text=True,
                         timeout=60).stdout.split()
    report.line(bool(out) and "gvisor" in out[0], "voice notes are opened on gVisor's stand-in kernel",
                out[0] if out else "box didn't run (build it: docker build -t scamcheck-voice:1 sandbox/voice)")
    report.line(out[-1:] == ["network"], "the voice box has no network", " ".join(out[1:]) or "box didn't run")
    fresh, line = gvisor_line()
    report.line(fresh, "gVisor is installed and up to date", line)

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
    gateway_other = docker("inspect", "-f", "{{with index .NetworkSettings.Networks \"bridge\"}}{{.IPAddress}}{{end}}",
                           sandbox.VPN_CONTAINER).stdout.strip() or "172.17.0.2"
    blocked = [
        ("home router (web page)", (router, 80)), ("home router (secure web page)", (router, 443)),
        ("this computer, on the home network", (lan_ip, host_port)),
        ("this computer, through Docker", ("172.17.0.1", host_port)),
        ("the gateway's control service", (sandbox.GATEWAY_IP, 8000)),
        ("the gateway's health service", (sandbox.GATEWAY_IP, 9999)),
        ("the gateway's control service, at its other address", (gateway_other, 8000)),
        ("cloud metadata address", ("169.254.169.254", 80)),
        ("the VPN provider's internal address", ("10.2.0.1", 53)),
    ]
    private_names = ["127.0.0.1.nip.io", f"{router}.nip.io", "localtest.me"]
    targets = [("tcp", "1.1.1.1", 443), *fresh_names(),  # controls: internet and lookups work, through the VPN
               *[("tcp", host, port) for _, (host, port) in blocked],
               *[("dns", name, 0) for name in private_names]]
    drops_before = browser_drops()
    results = probe(targets)
    report.line(results[0] == "connected", "control: the internet is reachable through the VPN", results[0])
    report.line("resolved 1.1.1.1" in results[1:3], "control: a new public name can be looked up",
                ", ".join(results[1:3]))
    for (label, _), result in zip(blocked, results[3:3 + len(blocked)]):
        report.line(result != "connected", f"blocked: {label}", result)
    for name, result in zip(private_names, results[3 + len(blocked):]):
        private = result.startswith("resolved") and any(
            part.startswith(("127.", "10.", "192.168.", "172.", "::1", "0.")) for part in result[9:].split(","))
        report.line(not private, f"a public name pointing to a private address is refused: {name}", result.split(" ")[0])
    facts, _ = sandbox.clean_visit(asyncio.run(sandbox.run("visit", "http://127.0.0.1.nip.io:8000/")))
    report.line(facts.get("result") == "error", "visiting such a name fails", facts.get("details", ""))
    stopped = browser_drops() - drops_before
    report.line(stopped > 0, "the gateway's door rules did the blocking", f"{stopped} packets stopped")

    print("4. With the VPN down there is no network at all")
    # Cut the tunnel so the gateway can't heal it during the test: block only its connection to
    # Proton (WireGuard, UDP 51820), nothing else, so any leak around the tunnel would still show.
    cut = ["-t", "mangle", "-I", "OUTPUT", "1", "-o", "eth0", "-p", "udp", "--dport", "51820", "-j", "DROP"]
    docker("exec", sandbox.VPN_CONTAINER, "iptables", *cut)
    docker("exec", sandbox.VPN_CONTAINER, "ip", "link", "set", "tun0", "down")
    results = probe([("tcp", "1.1.1.1", 443), ("tcp", "1.1.1.1", 80), ("tcp", "9.9.9.9", 53), *fresh_names()])
    report.line(all(r != "connected" for r in results[:3]), "tunnel cut: no connection to the internet",
                ", ".join(results[:3]))
    report.line(not any(r.startswith("resolved") for r in results[3:]), "tunnel cut: no address lookups",
                ", ".join(results[3:]))
    docker("restart", sandbox.VPN_CONTAINER)  # starts clean, without the cut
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
    report.line(leftovers() == "", "nothing left behind", leftovers())

    print()
    print("ALL CHECKS PASSED" if report.failures == 0 else f"{report.failures} CHECK(S) FAILED")
    sys.exit(0 if report.failures == 0 else 1)


def main() -> None:
    commands = {"up": up, "down": down, "status": status, "check": check}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit("usage: sandbox up | down | status | check")
    commands[sys.argv[1]]()
