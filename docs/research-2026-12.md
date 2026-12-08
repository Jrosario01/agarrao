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

### Second check (2026-12-07, before building step 3b)

- **Google Safe Browsing:** use v5 `hashes.search` in "No-Storage Real-Time Mode" (v4 is deprecated; v4 Lookup and v5 `urls.search` send whole links, and Google may share `urls.search` links with third parties). `GET https://safebrowsing.googleapis.com/v5/hashes:search?key=KEY&hashPrefixes=<base64>`: only 4-byte SHA-256 prefixes of the canonicalized link expressions (at most 30) are sent; our code compares the full hashes returned. Discard `CANARY` details. Response format (protobuf vs JSON) *to test*. Treat errors as "no result", never as clean. Terms (2025-11-20): non-commercial; warnings must be hedged ("suspected", "may be") and carry "Advisory provided by Google" with a link, never on other sources' warnings. Card or billing account *unconfirmed* (likely not needed). Canonicalization: developers.google.com/safe-browsing/reference/URLs.and.Hashing.
- **Spamhaus free DQS** ("Blocklists via DNS Query"): still free for non-commercial use, 100k queries/day. **The sign-up form requires confirming you run your own email server**, which the owner doesn't, so it's not usable without asking Spamhaus. **Decision 2026-12-07: skipped.** Query `<domain>.<key>.dbl.dq.spamhaus.net`; codes 127.0.1.x (2 low reputation, 4 phishing, 5 malware, 6 botnet, 102-106 abused legitimate domains), 127.255.255.x are errors, anything outside 127/8 is tampering.
- **abuse.ch (URLhaus, MalwareBazaar):** free Auth-Key at auth.abuse.ch (sign in, connect a second sign-in provider, save profile, create the key). Terms (updated 2026-10-21): not-for-profit use, no high-volume harvesting, no AI training on the data (an agent reading lookup results isn't training). URLhaus: `POST https://urlhaus-api.abuse.ch/v1/host/` (`host=`) or `/v1/url/` (`url=`), header `Auth-Key`; `query_status` `ok` = listed, `no_results` = not found. It tracks malware-delivery links, not phishing pages. MalwareBazaar: `POST https://mb-api.abuse.ch/api/v1/` with `query=get_info&hash=<sha256>`; `hash_not_found` = unknown.
- **OpenPhish:** `openphish.com/feed.txt` now redirects to `raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt` (followed automatically). Personal non-commercial use only, no redistribution: replies say "listed in a phishing feed", never quote the feed.

### All abuse.ch platforms (owner: "use it to the fullest", 2026-12-07)

One free Auth-Key covers every platform, header `Auth-Key`, free under fair use for non-commercial use.

| Platform | Use it for | How | Never |
|---|---|---|---|
| ThreatFox | Domains, links, and IPs tied to malware or scam infrastructure; also file hashes | `POST https://threatfox-api.abuse.ch/api/v1/` JSON: `{"query": "search_ioc", "search_term": ..., "exact_match": true}` or `{"query": "search_hash", "hash": ...}`. Fields: threat_type, malware_printable, confidence_level (0-100), first_seen, last_seen, tags. Items older than 6 months aren't returned. Not found: `no_result`. Tested 2026-12-07: exact search finds whole links, site names, `address:port` servers and file fingerprints, but brand-new entries take a while to become searchable; `search_hash` finds servers *related to* a sample, not the file itself, so we use `search_ioc` for fingerprints too. | `submit_ioc` (writes to ThreatFox) |
| URLhaus | Links and hosts that spread malware | see above | submissions |
| MalwareBazaar | Attachment fingerprints | `get_info`; results include YARA rule matches, ClamAV and vendor verdicts (ANY.RUN, CAPE, Triage, ReversingLabs) | `get_file` (downloads malware) |
| YARAify | Attachment fingerprints, second opinion | `POST https://yaraify-api.abuse.ch/api/v1/` JSON `{"query": "lookup_hash", "search_term": <sha256>}`: matching YARA rules, ClamAV results. Not found: `no_results`. Rules range from harmless file descriptions to malware family names, so a match alone isn't a verdict. | **Uploading files**: uploads are shared with third parties by default, so family attachments would become public |
| Hunting | One search across all platforms | Search works on the website (after login), but the API documents no search query (only false-positive list and collections) | - |
| SSLBL, Feodo Tracker | Not used | Botnet control servers, not phishing; Feodo's lists are currently empty | - |

### Web search for scam reports (`search_reports`), checked 2026-12-07

| Option | Card? | Free amount | Concern |
|---|---|---|---|
| Brave Search API | **Yes** (anti-fraud check) | $5 credit/month, about 1,000 searches; a monthly cap keeps it at $0 | One provider with its own index; query logs kept up to 90 days |
| Exa (**chosen 2026-12-07**) | No | $10 credit/month, resets on the 1st | Queries may be used to improve its service (zero data retention only on paid plans): send only a domain or phone number, never message text. `POST https://api.exa.ai/search`, header `x-api-key`, `type: "lite"` ($4 per 1,000, up to 10 results, highlights included at no extra cost), `contents.highlights.maxCharacters`. 402 = credit used up. Lite drops results with no cached copy, so fewer than asked can come back. |
| Tavily | No | 1,000 searches/month | May forward queries to Google |
| Google Custom Search | - | - | Closed to new customers, shuts down 2027-01-01 |
| Bing Search API | - | - | Retired 2025-08-11 |
| Mojeek, Kagi | Yes / prepaid | none | Paid |
| SearXNG (self-hosted) | No | free | Sends each query to many engines, which block it with CAPTCHAs |
| FTC Do Not Call API | No | free | Can't search by phone number |
| BBB, 800notes | - | - | Terms forbid automated use / blocks it |

Sources: developers.google.com/safe-browsing (reference, v5 hashes.search, No.Storage.Real.Time.Mode, terms), spamhaus.com free DQS page, terms and FAQ, docs.spamhaus.com DQS docs, abuse.ch/terms-of-use, auth.abuse.ch, urlhaus.abuse.ch/api, bazaar.abuse.ch/api, openphish.com terms and github.com/openphish/public_feed, brave.com/search/api (terms 2026-09-01), exa.ai and tavily.com pricing and privacy pages, developers.google.com/custom-search, api.ftc.gov.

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
