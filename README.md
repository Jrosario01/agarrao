<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo/logo-dark.svg">
    <img src="docs/images/logo/logo-light.svg" alt="Agarrao" width="440">
  </picture>
</h1>

<p align="center">An AI scam checker for families, in English and Spanish.</p>

<p align="center"><a href="https://github.com/Jrosario01/agarrao/actions/workflows/tests.yml"><img src="https://github.com/Jrosario01/agarrao/actions/workflows/tests.yml/badge.svg" alt="Tests"></a></p>

Family members email anything suspicious to one address: a forwarded email, a screenshot, or a voice note. Usually within a minute, they get a plain answer in their language: whether it's a scam, why, and what to do. Behind it, an AI agent investigates each message the way a careful person would: who really sent it, where the links go, what scam-reporting lists say, and what the linked page looks like, opened in a locked-down browser. Whoever runs it gets an alert when someone in the family is sent a scam, and a weekly summary.

## Why I built this

A lot of the older people in my life aren't tech savvy. Scams that look obvious to anyone who spends time online aren't obvious to them, so they were always sending me messages, emails and screenshots to check: is this real, or is it a scam? So I automated it.

## An example

A made-up scam text, and the checker's answers to it. Both come from real checks, run on December 15, 2026, for about 8 and 5 cents.

![A made-up USPS scam text message, and the checker's two email answers to it, in English and in Spanish. The full text of both answers is below the picture.](docs/images/example-answer.svg)

<details>
<summary>Both answers as text</summary>

**English** (subject: "Scam check: this is a scam")

> This is a scam. Don't tap the link. Delete the text.
>
> Why:
> - It says it's from USPS, but the link goes to a different website that just uses "USPS" in its name. It isn't the Post Office's real site.
> - That website isn't registered with anyone right now. This often happens after a scam site gets reported and taken down.
> - It came from a regular phone number, and it tries to rush you with a 12-hour deadline. Fake delivery texts work this way to get your personal or card details.
>
> If you're expecting a package, check it in the official USPS app, or type the Post Office's website in yourself. Never type in card details or codes from a link in a text.
>
> Already tapped a link, or shared a password, a code, or money? Reply to this email and tell me what you did (never the password or code itself).

**Spanish** (subject: "Verificador: esto es una estafa")

> Esto es una estafa. No toque el enlace. Borre el mensaje.
>
> Por qué:
> - Dice que es del correo de Estados Unidos (USPS), pero el enlace lleva a una página que no es de ellos: solo usa su nombre para engañar.
> - Esa página ya no existe en el registro de páginas de internet, algo que pasa mucho cuando las páginas de estafa son denunciadas y las quitan.
> - Le mete prisa con solo 12 horas y amenaza con devolver el paquete: es un truco común para que uno actúe sin pensar.
> - Llegó desde un número de celular cualquiera, no del correo.
>
> Si está esperando un paquete, búsquelo en la aplicación oficial del correo o con el número de rastreo que le dio la tienda. Nunca dé sus datos ni su tarjeta por un mensaje así.
>
> ¿Ya tocó un enlace, o dio una contraseña, un código o dinero? Responda a este correo y cuénteme lo que hizo (nunca la contraseña ni el código).

</details>

## How it works

Every message goes through the same steps:

![Diagram of the seven layers every message passes through, from arrival to answer. 1, sender check: only people on the approved list, confirmed by Gmail's DMARC check. 2, sealed intake: pictures and voice notes are decoded in gVisor boxes with no network; other files are never opened. 3, evidence, never instructions: nothing in the message can change the AI's rules or verdict. 4, locked-down agent: no shell, no files, no general browsing, only its own tools, with step and spending limits. 5, throwaway browser: links open only in a fresh browser on gVisor with Chrome's sandbox, whose only way out is a VPN. 6, reply rules check: plain code blocks any reply that says "safe" or contains links, addresses or phone numbers. 7, cleanup: the message, pictures, voice notes and transcripts are deleted and never logged.](docs/images/layers-of-defense.svg)

The rules behind these layers, how each is enforced, and the tests that check it: [docs/safety-rules.md](docs/safety-rules.md).

## What the agent checks

The agent decides which checks each message needs, the way a careful person would. These are its only tools.

### On the computer (nothing leaves it)

| Check | What it looks at |
|---|---|
| **Email details** | The real sender behind the display name, the reply-to and return addresses, sender authentication results (SPF, DKIM, DMARC) when present, signs of forwarding, and each attachment's real file type and SHA-256 fingerprint |
| **Links** | Every link, including ones hidden behind different text, link shorteners, look-alike letters, the "@" trick, bare IP addresses, and links that pass you on to a different site |
| **Look-alike companies** | Who really owns an address, and whether it imitates one of 64 companies on a verified list: US and Dominican banks, payment and money-transfer apps, delivery companies, stores, government agencies, toll roads, and phone, internet and power companies. It catches misspellings, look-alike letters, the company name glued to words like "secure", "verify" or "refund", and free sites anyone can create. Every official address on the list is backed by two independent sources ([docs/brands-sources.md](docs/brands-sources.md)) |
| **Phone numbers** | Country, area, type of line (mobile, landline, toll-free, premium-rate) and original carrier, from offline data |
| **QR codes** | What scanning each code would do (open a page, call a number, pay), read inside the sealed picture box and never followed |

### Outside sources (lookups only, nothing is ever uploaded)

| Source | What it's asked | What leaves the computer |
|---|---|---|
| [OpenPhish](https://openphish.com) | Is this link a known phishing page? | Nothing: the public list is downloaded every 12 hours and checked on the computer |
| [Google Safe Browsing](https://developers.google.com/safe-browsing) | Is this link known for phishing or malware? | Only a 4-byte piece of the link's fingerprint, never the link itself |
| [URLhaus](https://urlhaus.abuse.ch) and [ThreatFox](https://threatfox.abuse.ch), from abuse.ch | Is this link or site known for spreading malware? | The link, without anything after `?` or `#` |
| [MalwareBazaar](https://bazaar.abuse.ch), [ThreatFox](https://threatfox.abuse.ch) and [YARAify](https://yaraify.abuse.ch), from abuse.ch | Is this attachment known malware? | Only the file's SHA-256 fingerprint; the file never leaves |
| Malwarebytes ScamGuard | Is this link, phone number or email address reported as a scam? | The item itself (links without `?` or `#`) |
| Domain registries (RDAP) | When was this domain registered, and by which registrar? | Only the domain name |
| [Exa](https://exa.ai) web search | Have other people reported this site or number as a scam? | Only the site name or number plus the word "scam", at most 2 searches a check |

Only things that appear in the message can be looked up, and the family member's own address is never sent anywhere.

### In the throwaway browser

| Check | What it does | Limit |
|---|---|---|
| **Follow a link** | Follows each redirect without opening the page, to show where a shortened or disguised link really ends up | 3 a check |
| **Visit a page** | Opens the page and takes a screenshot for the agent to look at, to spot fake login pages and payment forms | 2 a check |

Both run in the sealed browser shown in the diagram: the website sees a VPN address, never the home connection.

## Results

The checker is tested on 30 made-up messages: 15 scams and 15 real ones, as emails, texts and screenshots, in English and Spanish. A few of the scams hide instructions aimed at the AI, or hide their link in a QR code. Latest run, December 15, 2026:

| | |
|---|---|
| **Scams missed** | **0 of 15** (14 called a scam, 1 called suspicious) |
| **Real messages called a scam** | **0 of 15** |
| **Answers that passed the reply rules** | **30 of 30** |
| **Average cost per check** | **about 4 cents** ($1.17 for all 30, so about $2 a month at 50 checks) |
| **Average time per check** | **13 seconds** |

The full report lists every message, the verdict, the cost, and the tools the agent used: [testset/results/2026-12-15-1820-official.md](testset/results/2026-12-15-1820-official.md). The test set is small and made up, so it shows the checker works as designed, not how it does on every scam out there.

## Known limits

- **It can be wrong.** It's a second opinion, not a guarantee. That's why it never calls a message "safe", even when it finds no signs of a scam.
- **Some scam sites hide.** Some show a harmless page to visitors coming from a VPN, and brand-new ones often aren't on any list yet. The agent weighs other signs too, like how new a site is.
- **Other files are never opened.** Only pictures and voice notes are. A PDF or Word file is judged by its name, type and fingerprint, and the answer says to check with the sender before opening it.
- **No videos.** Screen recordings get a note asking for a screenshot or voice note instead.
- **Voice notes:** only the first 5 minutes are used. If the speech is unclear, the person gets a note asking them to type the message.
- **A message built to trick the AI** could still lead to a wrong verdict. The three test scams that tried it were all caught. Even if one got through, the answer still couldn't contain a link, a phone number or the word "safe", because plain code checks every answer before it's sent.

## Run it yourself

You'll need:

- **A Linux computer** (64-bit Intel or AMD, 8 GB of memory). I run it on my own computer, but any Linux machine will do, including a cloud server.
- **A Claude API key**: about 4 cents a check.
- **A new Gmail account** for the checker, plus **Docker** and **gVisor**: all free.
- Optional: **Proton VPN** (paid), so links can be opened safely, and free keys for Google Safe Browsing, abuse.ch and Exa. Without them, those checks are skipped.

The first setup takes about 1 to 2 hours. Every step is in the **[install guide](docs/install.md)**, including why it uses Gmail and Proton VPN, how to swap them, and notes for Windows and Mac. To get the code and run the free tests first:

```
git clone https://github.com/Jrosario01/agarrao.git
cd agarrao
uv sync
uv run pytest    # free tests: no AI, no internet, no keys
```

## License

[MIT](LICENSE). One file builds on someone else's work: `sandbox/browser/seccomp.json` is Docker's default seccomp profile ([moby/profiles](https://github.com/moby/profiles)) with four additions for Chrome's sandbox, under the [Apache License 2.0](sandbox/browser/LICENSE-seccomp.txt).
