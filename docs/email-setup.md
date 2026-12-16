# Email setup

How the pieces fit together:

- **The checker's own Gmail account.** It's used for nothing else. Family and friends email it.
- **The checker on your computer** (`uv run mailbox run`, kept running by systemd):
  - Reads the inbox (and Spam), checks each message, and replies.
  - Deletes each message for good once it's answered, along with the sent copies.
  - Leaves messages that arrive while the computer is asleep waiting in the inbox, and
    answers them oldest first when it wakes.
- **A small Google script** in the same account runs every minute on Google's servers, so
  it works while your computer sleeps. It does three things:
  - Carries out your commands, emailed from your phone: add someone, remove someone, show
    the list.
  - Sends the instant "Got it" to someone on the list, but only after the same sender check
    the checker uses, and only to the address on the list.
  - Emails you if a message from someone on the list has waited 10 minutes without an answer.

  It can see only labels and headers (never what a message says), and sends at most 15
  "Got it"s a day per address.

Nothing here costs money. Do the browser steps in a **private window**, so the new account
isn't tied to your personal Google sign-in in your browser.

Personal details never go in this project folder:

- The app password and your own address go in `.env`.
- The list of people goes in `~/.config/scamcheck/family.csv` (the checker writes it) and in
  the script's own memory on Google's side.

## 1. Create the account

1. Go to accounts.google.com/signup in a private window.
2. Use a name that isn't personal, e.g. "Family Scam Check".
3. Pick an address people will recognise.
4. Google asks for a birthday (any adult date works) and may ask for a phone number to confirm
   you're a person.
5. At myaccount.google.com > Security, add your own email as the **recovery email**, so
   Google's security warnings about this account reach you (the checker deletes them from
   its own inbox).

## 2. Turn on 2-Step Verification

At myaccount.google.com > Security > How you sign in to Google > **2-Step Verification**,
follow the steps. Google's phone prompt or an authenticator app both work.

## 3. Make the app password and put it in `.env`

1. Go to myaccount.google.com/apppasswords (or search "App passwords" at the top of
   myaccount.google.com).
2. Name it `scam checker` and press Create. Google shows 16 letters once.
3. In the project folder, run `nano .env` and add these lines (spaces in the password are fine):

```
MAILBOX_ADDRESS=the new address
MAILBOX_APP_PASSWORD=the 16 letters
OWNER_ALERT_ADDRESS=your own email (alerts go to it, and commands must come from it)
OWNER_NAME=the name people know you by
```

4. Run `chmod 600 .env` so only your user can read the file.

Never paste the app password into a chat. To cancel it later, delete it on the same page.
The program then can't sign in, and nothing else changes.

## 4. One Gmail setting

In Gmail, open Settings (gear) > See all settings > General > **Smart features**. Turn it off,
then save. Gmail reloads.

## 5. Test the connection

```
uv run mailbox check
```

It checks these, and uses no AI:

- `.env` has the settings.
- The list of people reads correctly (it starts empty).
- Gmail accepts the app password.
- A test alert reaches your own address.
- The VPN gateway is up.

## 6. The Google script

1. In the private window, signed in to the checker account, open script.google.com and
   create a New project. Rename it `Scam checker`.
2. Open Project Settings (gear) and tick **Show "appsscript.json" manifest file in editor**.
3. In Project Settings > Script properties, add two properties:

   | Property | Value |
   |---|---|
   | `OWNER_ADDRESS` | your own email, the same as `OWNER_ALERT_ADDRESS` in `.env` |
   | `OWNER_NAME` | the name people know you by |

4. In the Editor, replace the two files' contents with this project's (open each in a text
   editor, then select all and copy):
   - `deploy/google-apps-script/appsscript.json`
   - `deploy/google-apps-script/Code.gs`

   Then save.
5. Pick `sendTestAlert` and press Run. Google asks for permission:
   - It warns "Google hasn't verified this app". That's normal for a script you added
     yourself: choose Advanced > Go to Scam checker.
   - It asks for two permissions: to see email **metadata** (labels and headers, never the
     message text) and to send email.
   - You should receive a test alert.
6. Open Triggers (alarm clock) > Add Trigger and set:
   - **Function:** `checkInbox`
   - **Event source:** Time-driven
   - **Type:** Minutes timer
   - **Interval:** Every minute

   Then save.

## 7. Add people from your phone

Email the checker's address **from your own email** (the one in `OWNER_ALERT_ADDRESS`), with
the instruction in the **subject line**. The body can be empty.

| Subject | What it does |
|---|---|
| `add maria@example.com es Maria` | Adds Maria, answered in Spanish (`en` for English). The name is optional |
| `remove maria@example.com` | Takes that address off the list |
| `list` | Emails you who's on the list |
| `help` | Emails you these instructions |

- The Google script replies within about a minute, even while your computer sleeps. From
  then on that person gets the instant "Got it". Their answers come whenever your computer
  is awake.
- The checker on your computer reads the same email when it's awake and updates its copy of
  the list.
- Only emails from your own address that pass Gmail's sender check count. Anyone else's
  "add" email is ignored.
- Someone with two addresses: add both with the same name. They share one daily limit.
- A message from someone not on the list waits 30 minutes before it's deleted, so if you add
  them right after they write, their message still gets answered.

Start by adding yourself: `add <your own address> en <your name>`.

`uv run mailbox family` shows the checker's copy of the list. It prints addresses, so run it
in your own terminal, not in a chat.

### Correcting an answer

Silence means an answer was right. When one was wrong:

| What you send | What it does |
|---|---|
| A reply to its alert (e.g. "Mami was sent a scam"), saying why | Saves your correction for that check |
| Subject `wrong 27 it was a real Wells Fargo promo` (the why can also go in the body) | The same, for any check: numbers are in the alerts and the weekly summary |
| Subject `forget 27` | Removes that correction |
| Subject `corrections` | Emails you the list |

- The checker on your computer replies when it's on ("correction saved for check 27"); the
  Google script stays quiet about these.
- Every later check sees your corrections: what the answer said (from the records' fixed
  lists), the websites that message had, and your words. They teach it about similar
  messages; they never change the rules for the family reply (it still can't say "safe").
- At most 30 are kept (the oldest is dropped), in `~/.config/scamcheck/corrections.json`.
- No message is kept for this: messages are still deleted after the answer.

## 8. Keep the checker running

Run these from the project folder. They need no `sudo`. The second command copies the service
file, filling in where your project folder and `uv` are:

```
mkdir -p ~/.config/systemd/user
sed -e "s#%h/phishing-scam-investigator#$PWD#" -e "s#/usr/bin/uv#$(command -v uv)#" \
  deploy/scamcheck-mailbox.service > ~/.config/systemd/user/scamcheck-mailbox.service
systemctl --user daemon-reload
systemctl --user enable --now scamcheck-mailbox
```

So it also starts at boot before you log in, run this once in your own terminal:

```
sudo loginctl enable-linger $USER
```

- Undo: `sudo loginctl disable-linger $USER`.
- Stop the checker: `systemctl --user stop scamcheck-mailbox` (the "messages waiting"
  alert then comes within about 11 minutes).
- Start it again: `systemctl --user start scamcheck-mailbox`.
- Its log, with no message content: `journalctl --user -u scamcheck-mailbox`.
- Latest checks and costs: `uv run mailbox status`.

## What the checker does with each email

| From | What happens |
|---|---|
| You, with a command in the subject, passing Gmail's sender check | Carried out; the script replies to you |
| An address on the list that passes Gmail's sender check | "Got it" within a minute (from the script), then the answer in their language. Then it's deleted for good |
| Same, with a voice note | Turned into text in the sealed voice box, then checked like any message |
| Same, with nothing to check, a video, or a voice note that can't be made out | A short note saying what to send instead |
| Same, a reply to an answer or to a "Got it" | Read for what they say they did (see below) |
| An address on the list that fails the sender check (likely a fake sender) | No reply. Deleted, and you get one alert a day about it |
| Anyone else, or an automatic message (bounce, out-of-office) | No reply. Deleted (after 30 minutes, in case you're adding them) |

Answers and notes:

- The subject always starts with the verdict (e.g. "Scam check: this is a scam"). It never
  repeats the message's own subject.
- Scam and suspicious answers end with one line of ours: "Already tapped a link, or shared a
  password, a code, or money? Reply to this email and tell me what you did."

What you get. Alerts never include anything from the message or the reply itself:

- **Guardian alert**, for every scam: who, when, how sure, and the kind of scam from a fixed
  list (e.g. "fake bank or card company, asking for a code (pretends to be Banco Popular
  Dominicano)"). Not for your own checks.
- **"May have clicked" alert**: when someone replies to an answer, a small AI read (about
  1 cent, no tools) picks what they say they did from a fixed menu: tapped a link, typed a
  password, gave a code, sent money, gave card or personal details, installed an app or gave
  remote access, talked to the scammer, or something unclear. They get pre-written steps for
  each, and you get an alert saying what and the steps they were sent. A plain "thanks" gets
  the usual note and no alert. At most 5 replies a person a day are read; later ones get a
  "contact <your name>" note (the name in `OWNER_NAME`), and you get one alert.
- **Weekly summary**, Sundays after 6 pm (or as soon as the computer wakes up after that):
  checks per person, the kinds of scam, replies saying they did something, notes, failures,
  cost, every check by number, and the gVisor and browser ages. To see it any time:
  `uv run mailbox summary`.

Limits:

- Each person gets 10 checks a day and 5 notes a day. Everyone together gets 40 checks a
  day. When someone reaches their check limit, they get one "limit reached" note and you get
  an alert.
- A check that can't start or finish (for example the connection dropped, or it ran over 5
  minutes) is tried once more two minutes later. After two tries, the person is told it
  couldn't be checked and you get an alert.
- If Gmail won't send (for example its daily sending limit), the finished answer waits and
  goes out later, without paying for the check again. Nothing new is started meanwhile.
  If Gmail turns down an address for good (a typo when adding someone), you get an alert and
  everyone else is answered as usual.
- A reply that comes more than 10 minutes after the message arrived adds a short "sorry for
  the slow answer" line.
