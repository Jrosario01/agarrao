"""The Google script (deploy/google-apps-script/Code.gs), run in Node with a pretend Gmail.

It sends the instant "Got it" while the home computer sleeps, so it must apply the same
sender check as the checker itself. Free and offline; skipped if Node isn't installed.
"""

import dataclasses
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from scamcheck.commands import CommandError
from scamcheck.commands import parse as parse_command
from test_mailbox import GMAIL_WITH_ARC, MAMI, PASS, TIO

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "google-apps-script" / "Code.gs"
OWNER = "owner@example.net"
OWNER_PASS = PASS.replace("example.org", "example.net")
MARIA = "maria@example.org"
FAMILY = {MAMI: {"language": "es", "name": "Mami"}, TIO: {"language": "en", "name": "Tio"}}

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const store = input.properties;
const sent = [];
const errors = [];
let gets = 0;
let run = 0;
const mailbox = () => (input.schedule ? input.schedule[Math.min(run, input.schedule.length - 1)] : input.messages);
const decode = s => Buffer.from(s, 'base64').toString('utf8');
const context = {
  PropertiesService: { getScriptProperties: () => ({
    getProperty: k => (k in store ? store[k] : null), setProperty: (k, v) => { store[k] = v; } }) },
  Utilities: { Charset: { UTF_8: 'utf8' },
    base64Encode: s => Buffer.from(s, 'utf8').toString('base64'),
    base64EncodeWebSafe: s => Buffer.from(s, 'utf8').toString('base64url') },
  Gmail: { Users: { Messages: {
    list: (_, options) => {  // like Gmail: newest first
      if (input.failOnRun === run) throw new Error('Gmail had a problem');
      return { messages: mailbox().filter(m => options.labelIds.every(l => m.labelIds.includes(l)))
                                  .sort((a, b) => b.internalDate - a.internalDate).map(m => ({ id: m.id })) };
    },
    get: (_, id) => { gets += 1; const m = mailbox().find(x => x.id === id);
      return { internalDate: String(m.internalDate), payload: { headers: m.headers } }; },
    send: message => {
      const raw = Buffer.from(message.raw, 'base64url').toString('utf8');
      const [head, body] = raw.split('\r\n\r\n');
      const headers = {};
      for (const line of head.split('\r\n')) { const i = line.indexOf(': '); headers[line.slice(0, i)] = line.slice(i + 2); }
      headers.Subject = decode(headers.Subject.replace(/^=\?UTF-8\?B\?|\?=$/g, ''));
      sent.push({ headers, body: decode(body), run });
    } } } },
};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), context);
const parsed = (input.parse || []).map(subject => context.parseCommand_(subject));
for (run = 0; run < input.runs; run++) {
  try { context.checkInbox(); } catch (e) { errors.push(String(e)); }
}
console.log(JSON.stringify({ sent, store, errors, gets, parsed }));
"""

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="Node isn't installed")


def message(id_, *, sender=MAMI, auth=PASS, minutes_old=1, extra=None, subject="Fwd: hi", folder="INBOX"):
    headers = [{"name": "Authentication-Results", "value": auth}, {"name": "From", "value": f"Fam <{sender}>"},
               {"name": "Subject", "value": subject}, {"name": "Message-ID", "value": f"<{id_}@mail.example.org>"}]
    headers += [{"name": k, "value": v} for k, v in (extra or {}).items()]
    return {"id": id_, "internalDate": int((time.time() - minutes_old * 60) * 1000), "headers": headers,
            "labelIds": [folder]}


def command(id_, subject, *, sender=OWNER, auth=OWNER_PASS, **kwargs):
    return message(id_, sender=sender, auth=auth, subject=subject, **kwargs)


def run_script(tmp_path, messages=(), runs=1, properties=None, fail_on_run=None, family=FAMILY, schedule=None,
               parse=None):
    harness, data = tmp_path / "harness.js", tmp_path / "input.json"
    harness.write_text(HARNESS)
    props = {"OWNER_ADDRESS": OWNER, "OWNER_NAME": "Jason", "FAMILY_LIST": json.dumps(family), **(properties or {})}
    data.write_text(json.dumps({"messages": list(messages), "schedule": schedule, "runs": runs, "properties": props,
                                "failOnRun": fail_on_run, "parse": parse or []}))
    done = subprocess.run(["node", str(harness), str(SCRIPT), str(data)], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def to(out):
    return [m["headers"]["To"] for m in out["sent"]]


def test_got_it_goes_once_to_a_verified_family_member(tmp_path):
    out = run_script(tmp_path, [message("a"), message("b", sender=TIO, auth=GMAIL_WITH_ARC)], runs=2)
    assert sorted(to(out)) == [MAMI, TIO]  # once each, though the script ran twice
    mami = next(m for m in out["sent"] if m["headers"]["To"] == MAMI)
    assert mami["headers"]["Subject"] == "Verificador: recibido"
    assert mami["headers"]["Auto-Submitted"] == "auto-replied"
    assert mami["headers"]["In-Reply-To"] == "<a@mail.example.org>"
    assert "pregúntele a Jason" in mami["body"]


def test_family_mail_in_spam_still_gets_its_got_it(tmp_path):
    assert to(run_script(tmp_path, [message("a", folder="SPAM")])) == [MAMI]


@pytest.mark.parametrize("msg", [
    message("x", auth="mx.google.com; dkim=fail header.i=@example.org; dmarc=fail header.from=example.org"),
    message("x", auth='mx.google.com; spf=pass smtp.mailfrom="x;dmarc=pass header.from=example.org x"@evil.example.net; '
                      "dmarc=fail header.from=example.org"),
    message("x", auth='mx.google.com; spf=pass smtp.mailfrom="x;dkim=pass header.d=example.org x"@evil.example.net; '
                      "dmarc=fail header.from=example.org"),
    message("x", auth="mx.google.com; spf=pass smtp.mailfrom=dmarc=pass@evil.example.net; dmarc=fail header.from=example.org"),
    message("x", auth="evil.example.net; dmarc=pass header.from=example.org"),
    message("x", sender="stranger@example.org"),
    message("x", extra={"Auto-Submitted": "auto-replied"}),
])
def test_no_got_it_for_anything_else(tmp_path, msg):
    assert run_script(tmp_path, [msg])["sent"] == []


def test_a_display_name_holding_another_address_is_refused(tmp_path):
    msg = message("x")
    msg["headers"][1]["value"] = f'"{MAMI}" <attacker@example.net>'
    assert run_script(tmp_path, [msg])["sent"] == []


def test_owner_is_alerted_once_with_a_count_and_no_names(tmp_path):
    out = run_script(tmp_path, [message("old", minutes_old=45)], runs=3)
    [alert] = out["sent"]  # too old for a "Got it"; one alert, not three
    assert alert["headers"]["To"] == OWNER
    assert "1 message(s) from people on the list" in alert["body"] and "Mami" not in alert["body"]


def test_missing_settings_stop_the_script(tmp_path):
    out = run_script(tmp_path, [message("a")], properties={"OWNER_NAME": ""})
    assert out["sent"] == [] and "OWNER_NAME" in out["errors"][0]


def test_junk_is_looked_at_once_a_few_at_a_time(tmp_path):
    junk = [message(f"j{n}", sender=f"spam{n}@example.net", minutes_old=5, folder="SPAM") for n in range(60)]
    out = run_script(tmp_path, [*junk, message("a")], runs=4)
    assert out["gets"] == 61 and to(out) == [MAMI]
    assert out["sent"][0]["run"] == 2  # junk can't use up a run, but it can delay a "Got it" a little


def test_got_it_has_a_daily_cap_per_address(tmp_path):
    out = run_script(tmp_path, [message(f"m{n}") for n in range(20)])
    assert len(out["sent"]) == 15


def test_a_gmail_problem_doesnt_make_it_forget(tmp_path):
    out = run_script(tmp_path, [message("a"), message("old", minutes_old=20)], runs=3, fail_on_run=1)
    assert out["errors"] == ["Error: Gmail had a problem"]
    assert sorted(to(out)) == sorted([MAMI, MAMI, OWNER])  # one "Got it" each, one alert, despite the failed run


# The owner's commands, emailed from their phone

def test_owner_adds_someone_from_their_phone(tmp_path):
    early = message("m", sender=MARIA, minutes_old=3)  # she wrote before being added
    out = run_script(tmp_path, [command("c", f"add {MARIA} es María José"), early], runs=2, family={})
    assert json.loads(out["store"]["FAMILY_LIST"]) == {MARIA: {"language": "es", "name": "María José"}}
    reply, got_it = out["sent"]
    assert reply["headers"]["To"] == OWNER and reply["headers"]["Subject"] == "Scam checker: added María José"
    assert "Spanish" in reply["body"]
    assert got_it["headers"]["To"] == MARIA and got_it["headers"]["Subject"] == "Verificador: recibido"


def test_a_message_ruled_out_earlier_counts_once_its_sender_is_added(tmp_path):
    first = [message("m", sender=MARIA)]
    out = run_script(tmp_path, schedule=[first, [*first, command("c", f"add {MARIA} en Maria")]], runs=3, family={})
    assert to(out) == [OWNER, MARIA]


def test_owner_removes_someone(tmp_path):
    out = run_script(tmp_path, schedule=[[command("c", f"remove {TIO}")], [message("t", sender=TIO)]], runs=2)
    assert TIO not in json.loads(out["store"]["FAMILY_LIST"]) and to(out) == [OWNER]
    assert out["sent"][0]["headers"]["Subject"] == "Scam checker: removed"


def test_list_and_help_reply_to_the_owner_only(tmp_path):
    out = run_script(tmp_path, [command("l", "list", minutes_old=2), command("h", "help")])
    listing, help_ = out["sent"]
    assert to(out) == [OWNER, OWNER] and f"Mami, Spanish: {MAMI}" in listing["body"]
    assert "add name@example.com es Maria" in help_["body"]


def test_a_command_is_carried_out_once(tmp_path):
    out = run_script(tmp_path, [command("c", f"add {MARIA} es")], runs=3, family={})
    assert to(out) == [OWNER]


def test_an_unreadable_command_gets_help_and_changes_nothing(tmp_path):
    out = run_script(tmp_path, [command("c", "add maria es")])
    assert json.loads(out["store"]["FAMILY_LIST"]) == FAMILY
    [reply] = out["sent"]
    assert reply["headers"]["To"] == OWNER and "Nothing was changed" in reply["body"]


@pytest.mark.parametrize("kwargs", [
    {"auth": "mx.google.com; dmarc=fail header.from=example.net"},  # someone faking the owner
    {"auth": 'mx.google.com; spf=pass smtp.mailfrom="x;dmarc=pass header.from=example.net"@evil.example.net'},
    {"sender": MAMI, "auth": PASS},  # only the owner can add people
    {"extra": {"Auto-Submitted": "auto-replied"}},
])
def test_only_the_real_owner_can_add_people(tmp_path, kwargs):
    out = run_script(tmp_path, [command("c", f"add {MARIA} es Maria", **kwargs)])
    assert json.loads(out["store"]["FAMILY_LIST"]) == FAMILY
    assert OWNER not in to(out)


def test_owner_commands_in_spam_still_count(tmp_path):
    out = run_script(tmp_path, [command("c", f"add {MARIA} es Maria", folder="SPAM")], family={})
    assert MARIA in json.loads(out["store"]["FAMILY_LIST"])


def test_script_and_checker_read_commands_the_same_way(tmp_path):
    subjects = ["add maria@example.org es María José", "ADD Maria@Example.org EN", "remove maria@example.org",
                "list", "Help", "add maria@example.org fr Maria", "add maria es Maria",
                "add <maria@example.org> es Maria", "add maria@example.org es Maria, Tio", "add maria@example.org es 123",
                "remove maria@example.org now", "list everyone", "add maria@example.org es O'Neil-Peña Jr.",
                "add a@b.c es " + "x" * 41, "add a@b.c es " + "x" * 40, 'add a@b"c.d es Maria', "add  a@b.c   es  Ana  Luz",
                "wrong 27 it was a real Wells Fargo promo", "WRONG #27", "wrong", "wrong abc why", "wrong 1234567890 x",
                "wrong ２７ x", "forget 27", "forget #27", "forget 27 please", "forget", "corrections", "corrections all",
                "wrong 27   it   was  real"]
    out = run_script(tmp_path, parse=subjects)
    for subject, from_script in zip(subjects, out["parsed"], strict=True):
        try:
            command_ = parse_command(subject)
            ours = {k: v for k, v in dataclasses.asdict(command_).items() if v}
        except CommandError:
            ours = None
        assert from_script == ours, subject


def test_corrections_are_left_to_the_checker(tmp_path):
    out = run_script(tmp_path, [command("w", "wrong 27 it was a real promo", minutes_old=3),
                                command("f", "forget 27", minutes_old=2), command("c", "corrections")], runs=2)
    assert out["sent"] == []  # no help email and no "Got it": the checker replies


def test_owners_reply_to_an_alert_gets_no_got_it(tmp_path):
    out = run_script(tmp_path, [command("r", "Re: Scam checker: Mami was sent a scam")],
                     family={**FAMILY, OWNER: {"language": "en", "name": "Jason"}})
    assert out["sent"] == []


def test_a_bad_correction_still_gets_help(tmp_path):
    [reply] = run_script(tmp_path, [command("w", "wrong abc")])["sent"]
    assert "Nothing was changed" in reply["body"] and "forget 27" in reply["body"]
