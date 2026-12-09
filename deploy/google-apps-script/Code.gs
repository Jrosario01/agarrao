/**
 * Scam checker, the part that runs on Google's servers (every minute), so it works while
 * the home computer is asleep or off:
 *   1. The owner's commands, emailed from their phone with the instruction in the subject:
 *        add maria@example.com es Maria    remove maria@example.com    list    help
 *      It keeps its own copy of the list and replies to the owner. The checker on the
 *      computer reads the same emails (src/scamcheck/commands.py, same rules). Corrections
 *      (wrong 27 why, forget 27, corrections) and the owner's replies to the checker's
 *      emails are the checker's alone: this script stays quiet about them.
 *   2. The instant "Got it" to someone on the list, only after Gmail's sender check passes
 *      (the same rules as src/scamcheck/incoming.py), at most 15 a day per address.
 *   3. An alert to the owner when a message from someone on the list has waited 10 minutes.
 *
 * Its permissions (appsscript.json) let it see labels and headers only, never what a message
 * says, and send email. Script properties (Project Settings > Script properties):
 *   OWNER_ADDRESS  the owner's own email (commands come from it, alerts go to it)
 *   OWNER_NAME     the name family and friends know the owner by
 * Setup: docs/email-setup.md, step 6.
 */

const WAIT_MINUTES = 10;
const ACK_WITHIN_MINUTES = 30; // older than this (e.g. right after setup): no "Got it"
const MAX_ACKS_PER_DAY = 15; // per address, so a taken-over account can't make it send a flood
const MAX_LOOKS_PER_RUN = 25; // headers read per run, so a pile of junk can't use up Google's time limit
const AUTHSERV = 'mx.google.com';
const KEYWORDS = ['add', 'remove', 'list', 'help', 'wrong', 'forget', 'corrections'];
const CHECKER_ONLY = ['wrong', 'forget', 'corrections']; // the checker on the computer answers these
const REPLY_TO_CHECKER = /^\s*(?:(?:re|aw|sv|rv|res|r|antw|odp)\s*:\s*)+scam checker:/i;
const ADDRESS = /^[^@\s,<>"';]+@[^@\s,<>"';]+\.[^@\s,<>"';]+$/;
const NAME = /^\p{L}[\p{L}\p{N} .'\-]{0,39}$/u;
const HEADERS = ['From', 'Subject', 'Authentication-Results', 'Message-ID', 'Auto-Submitted', 'Precedence',
                 'List-Id', 'X-Autoreply', 'X-Autorespond', 'Content-Type'];
const USAGE = 'Put the instruction in the subject line:\n' +
  '  add name@example.com es Maria   (es = Spanish, en = English; the name is optional)\n' +
  '  remove name@example.com\n' +
  '  list\n' +
  'The same name on two addresses means one person (they share a daily limit).\n\n' +
  'Correcting answers (the checker replies when it is on). Silence means an answer was right:\n' +
  '  reply to an alert and say why it was wrong, or: wrong 27 why it was wrong\n' +
  '  forget 27      (undo that correction)\n' +
  '  corrections    (see them)';

function ack_(language, owner) {
  // Same words as NOTICES["ack"] in src/scamcheck/replies.py (a test checks).
  if (language === 'es') {
    return {
      subject: 'Verificador: recibido',
      body: [
        `Recibido, lo estoy revisando.`,
        `Hasta que reciba mi respuesta, no toque, no llame ni responda a nada de ese mensaje.`,
        `Si la respuesta tarda más de 10 minutos, puede que el verificador esté apagado: le responderá cuando vuelva. Si es urgente, pregúntele a ${owner}.`,
      ].join('\n'),
    };
  }
  return {
    subject: 'Scam check: got it',
    body: [
      `Got it, checking now.`,
      `Until you get my answer, don't click, call, or reply to anything in it.`,
      `If the answer takes more than 10 minutes, the checker may be off: it will answer when it's back. If it's urgent, ask ${owner}.`,
    ].join('\n'),
  };
}

function checkInbox() {
  const props = PropertiesService.getScriptProperties();
  const owner = setting_(props, 'OWNER_ADDRESS').toLowerCase();
  const ownerName = setting_(props, 'OWNER_NAME');
  const state = loadState_(props);
  let present = null;
  let waiting = null;
  try {
    const ids = listIds_('INBOX', false).concat(listIds_('SPAM', true));
    // Read the headers of messages not sorted yet (a few per run, so a pile of junk can't
    // use up Google's time limit), then go through them oldest first.
    const looked = [];
    for (const id of ids.slice().reverse()) {
      if (state.seen.has(id) || id in state.known || looked.length >= MAX_LOOKS_PER_RUN) continue;
      const msg = Gmail.Users.Messages.get('me', id, { format: 'metadata', metadataHeaders: HEADERS });
      looked.push({ id, headers: (msg.payload && msg.payload.headers) || [], at: Number(msg.internalDate) });
    }
    looked.sort((a, b) => a.at - b.at);
    // The owner's commands first, so someone just added is recognised below.
    for (const m of looked) {
      const replyToChecker = isOwnerReplyToChecker_(m.headers, owner);
      if (!isOwnerCommand_(m.headers, owner) && !replyToChecker) continue;
      m.command = true;
      state.seen.add(m.id);
      if (replyToChecker || state.done.has(m.id)) continue; // the checker handles replies to its emails
      state.done.add(m.id); // before replying: if anything fails later, it isn't done twice
      runCommand_(header_(m.headers, 'Subject'), state, owner);
    }
    for (const m of looked) {
      if (m.command) continue;
      const address = verifiedFamilySender_(m.headers, state.family);
      if (!address) {
        state.seen.add(m.id); // looked at again only if the list changes
        continue;
      }
      state.known[m.id] = m.at;
      const minutes = (Date.now() - m.at) / 60000;
      if (!state.acked.has(m.id) && minutes < ACK_WITHIN_MINUTES && (state.counts[address] || 0) < MAX_ACKS_PER_DAY) {
        state.acked.add(m.id); // before sending: if anything fails later, it isn't sent twice
        state.counts[address] = (state.counts[address] || 0) + 1;
        const text = ack_(state.family[address].language, ownerName);
        sendPlain_(address, text.subject, text.body, header_(m.headers, 'Message-ID'));
      }
      state.acked.add(m.id);
    }
    present = new Set(ids);
    waiting = Object.keys(state.known).filter(id => present.has(id) && Date.now() - state.known[id] >= WAIT_MINUTES * 60000);
    if (waiting.some(id => !state.alerted.has(id))) {
      sendPlain_(owner, `Scam checker: ${waiting.length} message(s) waiting`,
        `${waiting.length} message(s) from people on the list have waited over ${WAIT_MINUTES} minutes without an answer.\n\n` +
        'The checker on your computer is probably asleep, off, or stopped. Waiting messages are ' +
        'answered, oldest first, when it is back.\n' +
        'To look: systemctl --user status scamcheck-mailbox, and journalctl --user -u scamcheck-mailbox\n\n' +
        'No message content is included in alerts.', '');
    }
  } finally {
    saveState_(props, state, present, waiting);
  }
}

/** Run once by hand after setup: proves alerts reach the owner and the settings read. */
function sendTestAlert() {
  const props = PropertiesService.getScriptProperties();
  setting_(props, 'OWNER_NAME');
  const family = loadState_(props).family;
  sendPlain_(setting_(props, 'OWNER_ADDRESS'), 'Scam checker: test alert',
    `If you can read this, alerts from the checker's Google account reach you. ` +
    `People on the list: ${Object.keys(family).length}.\n\nTo add someone, email this account from your phone.\n${USAGE}`, '');
}

// The owner's commands (the same rules as src/scamcheck/commands.py).

function isOwnerCommand_(headers, owner) {
  const first = (header_(headers, 'Subject').trim().split(/\s+/)[0] || '').toLowerCase();
  if (!KEYWORDS.includes(first) || isAutomatic_(headers)) return false;
  const address = singleSender_(headers);
  return address === owner && authenticated_(header_(headers, 'Authentication-Results'), owner.split('@')[1]);
}

function isOwnerReplyToChecker_(headers, owner) {
  if (!REPLY_TO_CHECKER.test(header_(headers, 'Subject')) || isAutomatic_(headers)) return false;
  return singleSender_(headers) === owner && authenticated_(header_(headers, 'Authentication-Results'), owner.split('@')[1]);
}

function parseCommand_(subject) {
  const words = subject.trim().split(/\s+/).filter(Boolean);
  const action = (words[0] || '').toLowerCase();
  if (['list', 'help', 'corrections'].includes(action)) return words.length === 1 ? { action } : null;
  if (action === 'wrong' || action === 'forget') {
    const number = /^#?([0-9]{1,9})$/.exec(words[1] || '');
    if (!number || (action === 'forget' && words.length !== 2)) return null;
    const command = { action, number: parseInt(number[1], 10) };
    const text = words.slice(2).join(' ');
    if (text) command.text = text;
    return command;
  }
  const address = (words[1] || '').toLowerCase();
  if (!['add', 'remove'].includes(action) || !ADDRESS.test(address)) return null;
  if (action === 'remove') return words.length === 2 ? { action, address } : null;
  const language = (words[2] || '').toLowerCase();
  if (!['en', 'es'].includes(language)) return null;
  const name = words.slice(3).join(' ') || address.split('@')[0];
  return NAME.test(name) ? { action, address, language, name } : null;
}

function runCommand_(subject, state, owner) {
  const command = parseCommand_(subject);
  const languageName = l => (l === 'es' ? 'Spanish' : 'English');
  if (!command) {
    sendPlain_(owner, 'Scam checker: command not understood', `Nothing was changed.\n\n${USAGE}`, '');
  } else if (CHECKER_ONLY.includes(command.action)) {
    // The checker on the computer carries it out and replies when it is on.
  } else if (command.action === 'add') {
    state.family[command.address] = { language: command.language, name: command.name };
    state.seen.clear(); // their messages from before this may now count
    sendPlain_(owner, `Scam checker: added ${command.name}`,
      `Added ${command.name} (${command.address}), ${languageName(command.language)}. They can email the checker now.\n` +
      `People on the list: ${Object.keys(state.family).length}.`, '');
  } else if (command.action === 'remove') {
    const was = command.address in state.family;
    delete state.family[command.address];
    state.known = {}; // sorted again against the new list
    state.seen.clear();
    sendPlain_(owner, 'Scam checker: ' + (was ? 'removed' : 'not on the list'),
      was ? `Removed ${command.address}.` : `${command.address} wasn't on the list. Nothing was changed.`, '');
  } else if (command.action === 'list') {
    const lines = Object.keys(state.family).sort().map(a => `  ${state.family[a].name}, ${languageName(state.family[a].language)}: ${a}`);
    sendPlain_(owner, 'Scam checker: the list', `People on the list (${lines.length}):\n${lines.join('\n') || '  (no one yet)'}`, '');
  } else {
    sendPlain_(owner, 'Scam checker: help', USAGE, '');
  }
}

// The sender check, the same rules as sender_verified() in src/scamcheck/incoming.py.

function singleSender_(headers) {
  const found = header_(headers, 'From').match(/[^\s<>,;"]+@[^\s<>,;"]+/g) || [];
  return found.length === 1 ? found[0].toLowerCase() : null;
}

function verifiedFamilySender_(headers, family) {
  if (isAutomatic_(headers)) return null;
  const address = singleSender_(headers);
  if (!address || !(address in family)) return null;
  const auth = header_(headers, 'Authentication-Results'); // the first one is the topmost
  return auth && authenticated_(auth, address.split('@')[1]) ? address : null;
}

function authenticated_(header, domain) {
  if (!header || /["\\]/.test(header)) return false; // quotes or escapes could hide a fake result
  const text = header.replace(/\([^()]*\)/g, ' ');
  if (/[()]/.test(text)) return false; // nested or unbalanced comments
  const parts = text.split(';').map(part => part.trim());
  if ((parts[0].split(/\s+/)[0] || '').toLowerCase() !== AUTHSERV) return false;
  const counts = { dmarc: 0, dkim: 0, spf: 0 };
  let ok = false;
  for (const part of parts.slice(1)) {
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0 || !tokens[0].includes('=')) continue;
    const at = tokens[0].indexOf('=');
    const method = tokens[0].slice(0, at).toLowerCase();
    const result = tokens[0].slice(at + 1).toLowerCase();
    if (method in counts) counts[method] += 1;
    const props = {};
    for (const token of tokens.slice(1)) {
      const eq = token.indexOf('=');
      if (eq > 0) props[token.slice(0, eq).toLowerCase()] = token.slice(eq + 1).toLowerCase();
    }
    if (result !== 'pass') continue;
    if (method === 'dmarc' && props['header.from'] === domain) ok = true;
    if (method === 'dkim') {
      const signer = props['header.d'] || (props['header.i'] || '').split('@').pop();
      if (signer && (signer === domain || domain.endsWith('.' + signer))) ok = true;
    }
  }
  for (const method of Object.keys(counts)) {
    const written = (text.match(new RegExp('\\b' + method + '=', 'gi')) || []).length;
    if (written !== counts[method]) return false; // a result name somewhere a result doesn't go
  }
  return counts.dmarc <= 1 && ok;
}

function isAutomatic_(headers) {
  const auto = (header_(headers, 'Auto-Submitted') || 'no').trim().toLowerCase();
  if (auto !== '' && auto !== 'no') return true;
  const precedence = header_(headers, 'Precedence').trim().toLowerCase();
  if (['bulk', 'junk', 'list', 'auto_reply'].includes(precedence)) return true;
  if (header_(headers, 'X-Autoreply') || header_(headers, 'X-Autorespond') || header_(headers, 'List-Id')) return true;
  return /^\s*multipart\/report/i.test(header_(headers, 'Content-Type'));
}

// Remembering things between runs (script properties).

function loadState_(props) {
  const read = (name, empty) => JSON.parse(props.getProperty(name) || empty);
  const today = new Date().toISOString().slice(0, 10);
  const counts = read('ACK_COUNTS', '{}');
  return {
    family: read('FAMILY_LIST', '{}'), // address -> {language, name}; changed only by commands
    known: read('KNOWN', '{}'), // message ID -> time received, for messages from people on the list
    seen: new Set(read('SEEN', '[]')), // ruled out: not looked at again until the list changes
    acked: new Set(read('ACKED', '[]')),
    alerted: new Set(read('ALERTED', '[]')),
    done: new Set(read('DONE', '[]')), // commands already carried out
    today,
    counts: counts.day === today ? counts.counts : {},
  };
}

function saveState_(props, state, present, waiting) {
  // Only what's still in the mailbox is remembered, so these never grow. If Gmail had a
  // problem part-way (present is null), everything is kept so nothing is sent twice.
  const keep = set => (present ? [...set].filter(id => present.has(id)) : [...set]);
  const known = {};
  Object.keys(state.known).filter(id => !present || present.has(id)).forEach(id => { known[id] = state.known[id]; });
  props.setProperty('FAMILY_LIST', JSON.stringify(state.family));
  props.setProperty('ACK_COUNTS', JSON.stringify({ day: state.today, counts: state.counts }));
  props.setProperty('KNOWN', JSON.stringify(known));
  props.setProperty('SEEN', JSON.stringify(keep(state.seen)));
  props.setProperty('ACKED', JSON.stringify(keep(state.acked)));
  props.setProperty('DONE', JSON.stringify(keep(state.done)));
  props.setProperty('ALERTED', JSON.stringify(waiting || [...state.alerted]));
}

// Small helpers.

function listIds_(label, includeSpam) {
  const list = Gmail.Users.Messages.list('me', { labelIds: [label], maxResults: 100, includeSpamTrash: includeSpam });
  return (list.messages || []).map(m => m.id);
}

function header_(headers, name) {
  const found = headers.find(h => h.name.toLowerCase() === name.toLowerCase());
  return found ? found.value : '';
}

function setting_(props, name) {
  const value = (props.getProperty(name) || '').trim();
  if (!value) throw new Error(`Add the script property ${name} (Project Settings > Script properties).`);
  return value;
}

function sendPlain_(to, subject, body, inReplyTo) {
  // Built by hand so it can carry Auto-Submitted (no out-of-office loops) and join the
  // conversation. `to` is an address from the list or the owner's, never one taken from a
  // message's Reply-To.
  if (!ADDRESS.test(to)) throw new Error('Not an address the script will send to.');
  const lines = [
    `To: ${to}`,
    `Subject: =?UTF-8?B?${Utilities.base64Encode(subject, Utilities.Charset.UTF_8)}?=`,
    'Auto-Submitted: auto-replied',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
  ];
  if (/^<[^<>\s]{1,250}>$/.test(inReplyTo || '')) lines.push(`In-Reply-To: ${inReplyTo}`, `References: ${inReplyTo}`);
  const raw = lines.join('\r\n') + '\r\n\r\n' + Utilities.base64Encode(body, Utilities.Charset.UTF_8);
  Gmail.Users.Messages.send({ raw: Utilities.base64EncodeWebSafe(raw, Utilities.Charset.UTF_8) }, 'me');
}
