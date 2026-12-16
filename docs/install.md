# Install guide

This guide sets up your own Agarrao, running on your own computer or a cloud server and
answering your family's emails. The first time takes about 1 to 2 hours. Each step ends with
what you should see, so you know it worked before moving on.

Family members never do any of this. They only email the checker.

## What you need

| | Cost | Required? |
|---|---|---|
| **A Linux computer or cloud server**: 64-bit Intel or AMD, 8 GB of memory, 15 GB of free disk | Free on your own computer | Yes |
| **A Claude API key** | About 4 cents a check | Yes |
| **A new Gmail account**, used only by the checker | Free | Yes |
| **Docker and gVisor** (the sealed boxes) | Free | Yes |
| **Proton VPN**, so links can be opened safely | Paid plan | No: without it, links are never opened, and every other check still runs |
| **Google Safe Browsing, abuse.ch and Exa keys** (scam and malware lists, web search) | Free | No: any source without a key is skipped and shown as "not set up" |

Tested on a Fedora-based Linux (Nobara 44) with Docker Engine 29. For Windows or Mac, see
[Other computers](#other-computers).

## Why these choices, and how to swap them

**Linux**, because the sealed boxes run on [gVisor](https://gvisor.dev), which only exists on
Linux. The checker refuses to open pictures, voice notes or links without it, on purpose:
there's no less-safe fallback.

**Gmail**, because it's free, works with app passwords, adds a sender check the checker can
trust (Gmail's DMARC result), and runs the small script that sends the instant "got it" even
while the checker is offline. Other email services would need code changes, not just new
settings: the connection and deleting (`src/scamcheck/gmail.py`), the sender check
(`src/scamcheck/incoming.py`, which trusts only Gmail's stamp), and the script
(`deploy/google-apps-script/`).

**Proton VPN**, because it has a no-logs policy and one key works on every server. The VPN
gateway is [Gluetun](https://github.com/qdm12/gluetun), which supports most large VPN services
(Mullvad, NordVPN, Surfshark and others). To use another one, change the provider settings in
`gateway_args` in `src/scamcheck/sandbox_cli.py` (and drop `STREAM_ONLY`, which only Proton
uses), then run `uv run sandbox check` to prove the walls still hold. Only Proton has been
tested.

## 1. Get the code

Install `git` (from your Linux version's software manager, if it isn't there yet) and
[uv](https://docs.astral.sh/uv/), the Python tool this project uses:

```
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Open a new terminal so it finds `uv`, then download the code and its libraries. uv fetches the
right Python version (3.13) by itself:

```
git clone https://github.com/Jrosario01/agarrao.git
cd agarrao
uv sync
```

Then run the free tests. They use no AI, no internet and no keys:

```
uv run pytest
```

**You should see:** `... passed` at the end, with no failures.

## 2. Add your keys

```
cp .env.example .env
chmod 600 .env
nano .env
```

`.env` holds every key and password. It's never committed (git ignores it), and `chmod 600`
makes it readable only by you. Never paste a key into a chat or an issue.

| Setting | Where to get it | Required? |
|---|---|---|
| `ANTHROPIC_API_KEY` | [platform.claude.com](https://platform.claude.com) > API keys. Set a monthly spending limit there too | Yes |
| `MAILBOX_ADDRESS`, `MAILBOX_APP_PASSWORD`, `OWNER_ALERT_ADDRESS`, `OWNER_NAME` | Step 8 | Yes |
| `WIREGUARD_PRIVATE_KEY` | Step 6 | No |
| `GOOGLE_SAFE_BROWSING_KEY` | [Google Cloud console](https://console.cloud.google.com): create a project, enable the **Safe Browsing API** (APIs & Services > Library), then APIs & Services > Credentials > Create credentials > API key. Restrict the key to the Safe Browsing API. Google offers it for non-commercial use | No |
| `ABUSE_CH_AUTH_KEY` | [auth.abuse.ch](https://auth.abuse.ch): sign in, then your profile > Optional > Auth-Key. One key covers URLhaus, ThreatFox, MalwareBazaar and YARAify | No |
| `EXA_API_KEY` | [dashboard.exa.ai](https://dashboard.exa.ai) > API Keys. The free plan needs no card and gives $10 of searches a month; a search costs about 0.4 cents | No |

Leave a line empty to skip that source. What each source is sent is listed in the
[README](../README.md#outside-sources-lookups-only-nothing-is-ever-uploaded).

## 3. Install Docker

Install **Docker Engine** for your Linux version from
[docs.docker.com/engine/install](https://docs.docker.com/engine/install/). Use Docker Engine,
not Docker Desktop: Docker Desktop runs inside its own virtual machine, where gVisor can't be
added.

Then start Docker at boot, and let your user run it:

```
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

Log out and back in, then:

```
docker run --rm hello-world
```

**You should see:** `Hello from Docker!`

Being in the `docker` group gives your user full control of the computer through Docker.
That's Docker's normal setup, but only do it on a computer you control.

## 4. Install gVisor

gVisor puts each sealed box inside its own small kernel, so even a successful attack inside a
box never touches your computer's real kernel.

Download the latest release and check its fingerprint:

```
cd "$(mktemp -d)"
curl -fsSLO https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.bz2
curl -fsSLO https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.bz2.sha512
sha512sum -c gvisor.tar.bz2.sha512
```

**You should see:** `gvisor.tar.bz2: OK`. If not, stop and download again.

Install it in `/opt/gvisor`, where the checker looks for it:

```
sudo mkdir -p /opt/gvisor
sudo tar --no-same-owner -xjf gvisor.tar.bz2 -C /opt/gvisor
/opt/gvisor/runsc --version
```

**You should see:** `runsc version release-...`

Register it with Docker under the name `runsc`. If `/etc/docker/daemon.json` doesn't exist
yet:

```
echo '{ "runtimes": { "runsc": { "path": "/opt/gvisor/runsc" } } }' | sudo tee /etc/docker/daemon.json
sudo systemctl reload docker
```

If the file already exists, add the `runsc` entry inside its `"runtimes"` section by hand
instead, so your other settings stay. Then test it:

```
docker run --rm --runtime=runsc hello-world
```

**You should see:** `Hello from Docker!` again, this time from inside gVisor.

To undo: `sudo rm /etc/docker/daemon.json && sudo systemctl reload docker && sudo rm -rf /opt/gvisor`
(if the file held only this entry).

## 5. Build the sealed boxes

Back in the project folder:

```
docker build -t scamcheck-pictures:1 sandbox/pictures
docker build -t scamcheck-voice:1 sandbox/voice
docker build -t scamcheck-browser:1 sandbox/browser
```

- **Pictures:** decodes and redraws every picture, and reads QR codes. Small and quick.
- **Voice notes:** turns recordings into text with Whisper. The build downloads the 1.6 GB
  speech model once and checks it against recorded fingerprints.
- **Browser:** the throwaway browser for opening links (about 4 GB).

Base images are pinned by fingerprint and libraries by exact version (the picture and voice
boxes also check each library's fingerprint), so every build matches what was tested. Then
test the boxes, using no internet:

```
uv run pytest -m sandbox
```

**You should see:** `... passed` after about a minute and a half.

## 6. The VPN gateway (optional)

**Skipping the VPN:** leave `WIREGUARD_PRIVATE_KEY` empty and go to step 7. The checker then
never opens links, still runs every other check, and sends no alerts about the missing VPN.

**With Proton VPN** (any paid plan):

1. At [account.protonvpn.com](https://account.protonvpn.com) > Downloads > WireGuard
   configuration, create a configuration for any US server.
2. Copy only the value after `PrivateKey =` into `.env` as `WIREGUARD_PRIVATE_KEY`. One key
   works on every server: the gateway picks a US server by itself each time it connects.

Start the gateway:

```
uv run sandbox up
```

**You should see:** `VPN gateway: running and healthy`. It comes back by itself after a
restart, until you run `uv run sandbox down`.

Then prove the browser's walls, live (about a minute):

```
uv run sandbox check
```

**You should see:** `ALL CHECKS PASSED`. It checks that:

- a known test phishing page opens safely;
- the page sees the VPN's address, not yours;
- the browser can't reach your computer or your home network;
- with the VPN down, the browser has no network at all;
- the checker refuses to open links without a healthy VPN.

## 7. Try a check

A practice run uses a cheaper model (about 0.2 cents). It's for testing the setup only: real
checks always use the stronger model.

```
uv run investigate samples/fake-paypal.eml --practice
```

Then a real check (a few cents):

```
uv run investigate samples/fake-paypal.eml
```

**You should see:** `=== Reply for the family (English) ===`, then an answer saying it's a
scam and why, then a technical report with each step the agent took and the cost. Add
`--lang es` for Spanish. `samples/usps-screenshot.png` tries the picture box, and
`samples/banreservas-text.txt` a text message in Spanish.

## 8. Connect the email

Follow [docs/email-setup.md](email-setup.md), which covers:

- the checker's Gmail account and its app password;
- the Google script (the instant "got it", commands from your phone, the "messages waiting"
  alert);
- adding family members;
- keeping the checker running in the background, even after a restart.

It takes about 30 to 45 minutes. At the end, add yourself to the list and send the checker a
made-up scam (one from `samples/` works) to see the whole loop work.

## Keeping it up to date

`uv run sandbox status` warns when the browser is more than 45 days old or gVisor more than
90 days old. The weekly summary email warns too.

- **Updates to this project** (including newer browsers):

  ```
  git pull
  uv sync
  docker build -t scamcheck-pictures:1 sandbox/pictures
  docker build -t scamcheck-voice:1 sandbox/voice
  docker build -t scamcheck-browser:1 sandbox/browser
  systemctl --user restart scamcheck-mailbox
  ```

- **gVisor:** repeat the download, check and install commands in step 4. The new version
  replaces the old one in `/opt/gvisor`, and Docker uses it for the next box it starts.

## Other computers

None of these have been tested. If you get one working, a note or a pull request is welcome.

- **Windows:** WSL2 (Windows 10 and 11) runs a real Linux system inside Windows. Install
  Ubuntu in WSL2, install Docker Engine *inside* it (not Docker Desktop), then follow this
  guide from step 1. gVisor and the browser's private network should work there. The checker
  only runs while WSL2 is running.
- **Mac:** run a Linux virtual machine (for example with UTM or Lima) and follow this guide
  inside it. Macs with Apple chips (M1 and later) use a different kind of processor (ARM),
  and the sealed boxes are currently built for Intel and AMD, so they'd need changes first.
- **A cloud server:** any Linux server works the same way, following this guide as is. Pick
  one with about 8 GB of memory (the voice box alone uses up to 4 GB).

## If something goes wrong

| Symptom | Where to look |
|---|---|
| `permission denied` on `docker.sock` | Step 3: log out and back in after joining the `docker` group |
| "gVisor isn't registered with Docker" | Step 4, the `daemon.json` part |
| `VPN gateway: NOT ready` | `docker logs scamcheck-vpn`, and check `WIREGUARD_PRIVATE_KEY` |
| Emails aren't answered | `uv run mailbox check` (tests the setup, no AI), then `journalctl --user -u scamcheck-mailbox` |
| Anything about the boxes or the VPN | `uv run sandbox status` |

The checker's log never contains message content, so it's safe to share when asking for help.
Your `.env` is not.
