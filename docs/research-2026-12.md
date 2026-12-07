# Research notes, December 2026

Checked 2026-12-07 from public docs and terms pages. Nothing was signed up for or submitted. Items marked *unverified* need checking before we build on them.

## 1. Link reputation sources (for `reputation_check`)

Privacy rule for every lookup: strip the query string and fragment (where personal tracking codes usually sit) before asking anyone, and send only the domain where the service allows it.

| Service | Use it? | Why |
|---|---|---|
| Google Safe Browsing (v4/v5) | Yes | Largest phishing/malware list. Free for non-commercial use. Hash-prefix mode sends only a 4-byte hash, not the link. Terms require Google attribution and a note that reliability "cannot be guaranteed". Needs an API key. |
| Spamhaus DBL via free DQS account | Yes | Domain-only DNS lookup. Free for non-commercial use up to 100k queries/day with a DQS key (public resolvers are refused). |
| abuse.ch URLhaus | Yes | Free not-for-profit use; free Auth-Key required since 2025-06-30. Mostly malware-distribution sites. |
| OpenPhish community feed | Yes | A downloadable list, checked locally, so nothing leaves the machine. Personal non-commercial use only; updated every 12 h. |
| urlscan.io (search only) | Yes | Search past scans by domain (screenshots, verdicts). Never submit public scans. Free personal use; quotas *unverified*. |
| VirusTotal public API | Optional, domain only | Many-engine verdicts. 4 requests/min, 500/day, non-commercial. Anything queried joins its shared dataset, so never send full links. |
| Cloudflare URL Scanner | No | Free-plan scans are public. |
| PhishTank | No | New sign-ups disabled. |
| SURBL | Fallback | Free for individuals, needs our own DNS resolver. |
| Malwarebytes ScamGuard | Yes (owner accepts gray area) | See below. Also checks phone numbers and email addresses. |
| abuse.ch MalwareBazaar | Yes, for attachments | Look up an attachment's SHA-256 fingerprint in a database of known malware; the file is never opened or uploaded. Same free abuse.ch Auth-Key as URLhaus. Terms and API *to confirm before building*. |

### Malwarebytes

- No public URL-reputation API found.
- The Scam Link Check website (launched 2026-10-05): website terms (2024-12-06) forbid "spiders, robots, crawlers, data mining tools" and use "for the benefit of any third party".
- Browser Guard and the desktop app: no local API, and the licence (2026-10-29) forbids automated or unattended use.
- An official MCP connector for Claude exists (`https://scamguard.malwarebytes.com/claude/mcp`, listed at claude.com/connectors/malwarebytes since April 2026). It's free, with no sign-in. No terms specific to it were found (its help page refuses automated readers). Nothing restricts it to Claude's apps. The general website terms (2024-12-06) might cover it, and they restrict automated access, non-personal use, and use "for the benefit of any third party", so this is a **gray area**. Owner decision, 2026-12-07: use it without asking Malwarebytes, and accept that.
- Tested 2026-12-07 with the `mcp` Python client. Server "Malwarebytes ScamGuard" 3.4.4. Tools: `reputation-check_link` (`url`), `reputation-check_phone` (`phone`, E.164), `reputation-check_email` (`email`), `reputation-whois` (`domain`), `reputation-scan_all`, `reputation-report` (only on explicit user request).
- Sample answer for `https://example.com`: JSON with `verdict` (`malicious` / `suspicious` / `safe` / `unknown`; example.com was `unknown`), a `description` (Tranco popularity rank, domain age), `domain_rank`, `scanned_url`. After the JSON comes a "User Guidance" block of advice ("DO NOT click…").
- How we use it: call it from inside our own Python tools, never as a server the agent connects to (rule 2). Parse only the JSON and drop the "User Guidance" text, so third-party wording never steers the agent. Never call `reputation-report` or `reputation-scan_all`. Turn `safe` into "no threat found by Malwarebytes" (rule 5). Strip the part of the link after `?` and `#` first. Don't pass the server's own instructions to the agent.

Sources: developers.google.com/safe-browsing (terms 2025-11-20), spamhaus.com free DQS terms, urlhaus.abuse.ch/api, abuse.ch/terms-of-use (2026-10-21), openphish.com/terms.html, urlscan.io/terms, docs.virustotal.com/reference/public-vs-premium-api (2025-12-23), developers.cloudflare.com/security-center/investigate/scan-limits (2026-04-16), phishtank.org/register.php, surbl.org/usage-policy (2024-05-10), malwarebytes.com/tos, malwarebytes.com/eula, malwarebytes.com/press (2026-04-29, 2026-10-05).

## 2. Texting channel without registration paperwork (milestone 5)

**Decision 2026-12-07: dropped.** Every option needed paperwork, a paid SIM, or unofficial tools. The channel is email only; family members email screenshots of texts and WhatsApp messages, and share WhatsApp voice notes to email (milestone 5). Notes below are kept in case this is revisited.

Owner requirement: no carrier (10DLC), RCS Business, or Meta business registration. MMS is ruled out because picture quality is too poor for screenshots.

| Option | RCS | Pictures | Effort | Cost | Risk |
|---|---|---|---|---|---|
| libgm (the open-source Google Messages library behind mautrix-gmessages) in a small Go program that passes each message to the Python checker | Yes | Full received file | Medium | $0 software | Unofficial, reverse-engineered protocol; Google could break it. Very active project (v26.11 on 2026-11-16). Phone must stay online. Pairs using Google account cookies. |
| OpenMessage / gmcli (built on libgm) | Yes | Probably full | Low-medium | $0 | Same, plus both store messages in SQLite (conflicts with rule 6). |
| Android notification listener plus reply actions | Yes | Text reliable; images *unverified*, likely preview only | Fiddly | Small | Breaks when notification formats change. |
| Telegram bot | No | Compressed but readable; "send as file" keeps the original | Low | $0 | Official API, lowest risk. Family must install Telegram. |

Update 2026-12-07: the family mostly uses SMS/RCS and WhatsApp, not Signal or Telegram. A spare Android phone needs a prepaid SIM to get a number; RCS then runs over Wi-Fi. Signal can't receive regular texts: it dropped SMS support on Android in 2023. Cheapest RCS-capable prepaid plan: to research at M5.

Earlier options for when no spare phone is available:
- **Signal bot:** signal-cli runs on the computer, with no phone involved. It needs a number that can receive one verification text; a free Google Voice number may work (*unverified*). Family members install Signal. Picture quality is good. It's an unofficial client, but long-standing and actively maintained (v0.14.11).
- **Telegram bot:** official and free, with no number needed. Family members install Telegram.
- **Email (M4):** attachments keep full quality, with no app to install.

Leading option if a working spare phone is available: libgm on a **spare Android phone with its own prepaid SIM and its own Google account**, never the owner's phone. Pairing sees every conversation on the phone, and login hands over Google session cookies. Cheapest prepaid plans are about $8-10/month (carrier blogs, Oct-Nov 2026); RCS support on specific small carriers *unverified*. Fallback: Telegram bot. Note: the sender's Google Messages "HD+" setting sends original-quality photos; "HD" compresses.

Sources: github.com/mautrix/gmessages (releases, ROADMAP.md, pkg/libgm/media.go), docs.mau.fi/bridges/go/gmessages/authentication.html, github.com/MaxGhenis/openmessage, github.com/fdsouvenir/gmcli, support.google.com/messages/answer/6159880, core.telegram.org/api/files, usmobile.com/blog/cheap-phone-plans-november-2026.
