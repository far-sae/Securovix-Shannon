// Guard for IONOS mailboxes (IMAP): the phishing check, the connector against a fake IMAP server
// (no real mailbox or password is ever used), and the alert -> quarantine -> undo flow.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

const { analyzeEmail, lookalikeOf, mismatchedLinks, domainName } = await import(
  './packages/dashboard/guard/mail-check.mjs'
);
const { createImapProvider, validateImap, readMessage, IONOS_SERVERS, QUARANTINE_FOLDER } = await import(
  './packages/dashboard/guard/imap.mjs'
);
const { detect } = await import('./packages/dashboard/guard/detect.mjs');
const { recommendedActions } = await import('./packages/dashboard/guard/incidents.mjs');
const { containmentMet, AUTOPILOT_ACTIONS } = await import('./packages/dashboard/guard/engine.mjs');
const { PROVIDERS, ACTIONS, RULES } = await import('./packages/dashboard/guard/catalog.mjs');

const ORG = ['securovix.com'];
const NOW = Date.parse('2026-12-08T12:00:00Z');

// ---------- the phishing check ----------

test('an ordinary email is not flagged', () => {
  const out = analyzeEmail({
    fromAddress: 'news@supplier.example',
    fromName: 'Supplier News',
    subject: 'Our December opening hours',
    text: 'We are closed on 25 and 26 December. Happy holidays from the team.',
    authResults: 'mx.ionos.co.uk; spf=pass smtp.mailfrom=supplier.example; dkim=pass; dmarc=pass',
    orgDomains: ORG,
  });
  assert.equal(out.risk, 'low');
  assert.equal(out.findings.length, 0);
});

test('mail that pretends to come from your own domain is enough on its own to raise an alert', () => {
  const out = analyzeEmail({
    fromAddress: 'ceo@securovix.com',
    fromName: 'CEO',
    subject: 'Quick favour',
    text: 'Are you at your desk?',
    authResults: 'mx.ionos.co.uk; spf=fail smtp.mailfrom=securovix.com; dmarc=fail header.from=securovix.com',
    orgDomains: ORG,
  });
  assert.equal(out.risk, 'high', 'alerts are raised from high');
  assert.equal(out.findings[0].id, 'spoofed-own-domain');
  assert.equal(out.findings[0].severity, 'critical');
});

test('look-alike domains are caught, real subdomains are not', () => {
  for (const fake of ['securovlx.com', 'secur0vix.com', 'securovix.co', 'securovix-support.com', 'login-securovix.net'])
    assert.equal(lookalikeOf(fake, ORG), 'securovix.com', fake);
  for (const fine of ['securovix.com', 'mail.securovix.com', 'supplier.example', 'gmail.com'])
    assert.equal(lookalikeOf(fine, ORG), null, fine);
  assert.equal(domainName('mail.securovix.co.uk'), 'securovix');
  assert.equal(lookalikeOf('anything.example', ['ab.com']), null, 'very short names are not compared');
});

test('a classic credential-phishing email from a look-alike domain is critical', () => {
  const out = analyzeEmail({
    fromAddress: 'it-support@securovix-support.com',
    fromName: 'IT Support',
    subject: 'Action required: your mailbox will be suspended',
    text: 'Your account will be suspended within 24 hours. Verify your password here to continue.',
    html: '<p>Sign in at <a href="https://evil.example/login">https://mail.securovix.com/login</a></p>',
    authResults: 'mx.ionos.co.uk; spf=pass; dkim=pass; dmarc=pass',
    orgDomains: ORG,
  });
  assert.equal(out.risk, 'critical');
  const ids = out.findings.map((f) => f.id);
  for (const id of ['lookalike-domain', 'link-mismatch', 'credential-request']) assert.ok(ids.includes(id), id);
});

test('display-name tricks, replies elsewhere and dangerous attachments', () => {
  const out = analyzeEmail({
    fromAddress: 'x7@random.example',
    fromName: 'accounts@securovix.com',
    replyTo: ['payments@other.example'],
    subject: 'Invoice',
    text: 'Please see the attached invoice.',
    attachments: [{ filename: 'invoice.pdf.exe' }, { filename: 'statement.html' }],
    orgDomains: ORG,
  });
  const ids = out.findings.map((f) => f.id);
  for (const id of ['display-name-spoof', 'reply-to-elsewhere', 'disguised-attachment', 'web-page-attachment'])
    assert.ok(ids.includes(id), id);
  assert.equal(out.risk, 'critical');
  assert.deepEqual(
    mismatchedLinks(
      '<a href="https://securovix.com/a">securovix.com</a><a href="https://www.securovix.com">https://securovix.com</a>',
    ),
    [],
    'a link that goes where it says is fine',
  );
});

// ---------- connecting ----------

test('only IONOS mail servers are accepted, and the password is kept apart from the settings', () => {
  const ok = validateImap({ email: ' Faraz@Example.co.uk ', password: 'mailbox-password', server: 'imap.ionos.co.uk' });
  assert.deepEqual(ok.config, {
    email: 'faraz@example.co.uk',
    host: 'imap.ionos.co.uk',
    port: 993,
    quarantineFolder: QUARANTINE_FOLDER,
    domains: ['example.co.uk'],
  });
  assert.deepEqual(ok.secret, { password: 'mailbox-password' });
  assert.equal(validateImap({ email: 'a@b.com', password: 'x' }).config.host, IONOS_SERVERS[0], 'UK server by default');
  for (const server of ['127.0.0.1', 'localhost', 'imap.gmail.com', '10.0.0.5', 'imap.ionos.co.uk.evil.example'])
    assert.throws(() => validateImap({ email: 'a@b.com', password: 'x', server }), /IONOS/, server);
  assert.throws(() => validateImap({ email: 'not-an-email', password: 'x' }), /email address/);
  assert.throws(() => validateImap({ email: 'a@b.com', password: '' }), /password/);
});

// ---------- a fake IMAP server ----------

function rfc822({ from, fromName = '', subject, text, html = '', auth = '', replyTo = '', attachment = null }) {
  const lines = [
    ...(auth ? [`Authentication-Results: ${auth}`] : []),
    `From: ${fromName ? `"${fromName}" ` : ''}<${from}>`,
    ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
    'To: faraz@securovix.com',
    `Subject: ${subject}`,
    `Message-ID: <${Math.random().toString(36).slice(2)}@test>`,
    'MIME-Version: 1.0',
  ];
  const parts = [`Content-Type: text/plain; charset=utf-8\r\n\r\n${text}`];
  if (html) parts.push(`Content-Type: text/html; charset=utf-8\r\n\r\n${html}`);
  if (attachment)
    parts.push(
      `Content-Type: application/octet-stream; name="${attachment}"\r\nContent-Disposition: attachment; filename="${attachment}"\r\nContent-Transfer-Encoding: base64\r\n\r\nTVo=`,
    );
  lines.push('Content-Type: multipart/mixed; boundary="b1"', '', ...parts.map((p) => `--b1\r\n${p}`), '--b1--', '');
  return Buffer.from(lines.join('\r\n'));
}

const PHISH = {
  from: 'it-support@securovix-support.com',
  fromName: 'IT Support',
  subject: 'Your mailbox will be suspended',
  text: 'Your account will be suspended within 24 hours. Verify your password here to continue.',
  html: '<a href="https://evil.example/login">https://mail.securovix.com/login</a>',
};
const NORMAL = { from: 'news@supplier.example', subject: 'Opening hours', text: 'We are closed on 25 December.' };

class FakeImap {
  constructor(server) {
    this.server = server;
    this.mailbox = false;
  }
  async connect() {
    this.server.logins += 1;
    if (this.server.password !== this.options.auth.pass) {
      const error = new Error('Command failed');
      error.authenticationFailed = true;
      throw error;
    }
  }
  async getMailboxLock(path) {
    const box = this.server.boxes[path];
    if (!box) throw new Error(`No mailbox ${path}`);
    this.box = box;
    this.mailbox = { path, uidValidity: box.validity, exists: box.messages.length };
    return { release: () => {} };
  }
  async search(query) {
    const all = this.box.messages;
    if (query.since) return all.filter((m) => m.date >= query.since.getTime()).map((m) => m.uid);
    if (query.uid) {
      const from = Number(query.uid.split(':')[0]);
      const hits = all.filter((m) => m.uid >= from).map((m) => m.uid);
      // Like a real server, "n:*" returns the newest message even when n is past it.
      return hits.length ? hits : all.slice(-1).map((m) => m.uid);
    }
    if (query.header) return all.filter((m) => m.messageId === query.header['message-id']).map((m) => m.uid);
    return [];
  }
  async *fetch(range) {
    this.server.fetched.push(range);
    const wanted = new Set(range.split(',').map(Number));
    for (const m of this.box.messages)
      if (wanted.has(m.uid)) yield { uid: m.uid, internalDate: new Date(m.date), source: m.source };
  }
  async list() {
    return Object.keys(this.server.boxes).map((path) => ({ path, name: path }));
  }
  async mailboxCreate(path) {
    this.server.boxes[path] = { validity: 7n, next: 1, messages: [] };
    return { path, created: true };
  }
  async messageMove(range, destination) {
    const uid = Number(range);
    const index = this.box.messages.findIndex((m) => m.uid === uid);
    if (index < 0) return false;
    const [message] = this.box.messages.splice(index, 1);
    const target = this.server.boxes[destination];
    const newUid = target.next++;
    target.messages.push({ ...message, uid: newUid });
    return { path: this.mailbox.path, destination, uidValidity: target.validity, uidMap: new Map([[uid, newUid]]) };
  }
  async logout() {}
}

function fakeServer() {
  const server = {
    password: 'mailbox-password',
    logins: 0,
    fetched: [],
    boxes: { INBOX: { validity: 1n, next: 1, messages: [] } },
  };
  server.deliver = (mail, date = NOW - 60_000) => {
    const box = server.boxes.INBOX;
    const source = rfc822(mail);
    box.messages.push({ uid: box.next++, date, source, messageId: /Message-ID: <([^>]+)>/.exec(source)[0].slice(12) });
  };
  server.provider = createImapProvider({
    clientFactory: (options) => Object.assign(new FakeImap(server), { options }),
  });
  return server;
}

const connection = (overrides = {}) => ({
  id: 'gcn_test',
  orgId: 'org_test',
  provider: 'imap',
  config: validateImap({ email: 'faraz@securovix.com', password: 'mailbox-password' }).config,
  ...overrides,
});
const secret = { password: 'mailbox-password' };

test('reading a message keeps the sender, subject, links and attachment names', async () => {
  const mail = await readMessage(rfc822({ ...PHISH, auth: 'mx; dmarc=fail', attachment: 'invoice.pdf.exe' }));
  assert.equal(mail.fromAddress, 'it-support@securovix-support.com');
  assert.equal(mail.subject, 'Your mailbox will be suspended');
  assert.match(mail.html, /evil\.example/);
  assert.equal(mail.authResults, 'mx; dmarc=fail');
  assert.deepEqual(
    mail.attachments.map((a) => a.filename),
    ['invoice.pdf.exe'],
  );
});

test('testing the connection signs in and creates the quarantine folder; a wrong password is explained', async () => {
  const server = fakeServer();
  const ok = await server.provider.test(connection(), secret);
  assert.equal(ok.ok, true, JSON.stringify(ok.checks));
  assert.ok(server.boxes[QUARANTINE_FOLDER], 'quarantine folder created');
  assert.deepEqual(ok.domains, ['securovix.com']);
  const bad = await server.provider.test(connection(), { password: 'wrong' });
  assert.equal(bad.ok, false);
  assert.match(bad.checks[0].detail, /mailbox password/);
});

test('each sync checks only new mail and raises an event only for phishing, without the message body', async () => {
  const server = fakeServer();
  server.deliver(NORMAL, NOW - 10 * 24 * 60 * 60_000); // older than the first look
  server.deliver(NORMAL);
  server.deliver(PHISH);
  server.deliver({ ...NORMAL, subject: 'Lunch?' });
  let state = {};
  const first = await server.provider.collect(connection(), secret, { state, now: NOW });
  state = first.state;
  assert.equal(first.events.length, 1);
  assert.equal(state.checked, 3, 'the 10-day-old message is outside the first look');
  assert.equal(state.lastUid, 4);
  const event = first.events[0];
  assert.equal(event.type, 'mail.phishing');
  assert.equal(event.user.email, 'faraz@securovix.com');
  assert.equal(event.mail.message, '1:3');
  assert.equal(event.mail.from, 'it-support@securovix-support.com');
  assert.ok(['high', 'critical'].includes(event.mail.risk));
  assert.doesNotMatch(JSON.stringify(event), /Verify your password here/, 'the message text is not kept');

  const quiet = await server.provider.collect(connection(), secret, { state, now: NOW });
  assert.equal(quiet.events.length, 0);
  assert.equal(quiet.state.checked, 3, 'nothing is checked twice');

  server.deliver({ ...PHISH, subject: 'Second attempt' });
  const next = await server.provider.collect(connection(), secret, { state: quiet.state, now: NOW });
  assert.equal(next.events.length, 1);
  assert.equal(next.events[0].mail.message, '1:5');

  server.boxes.INBOX.validity = 2n; // the server renumbered the inbox
  const renumbered = await server.provider.collect(connection(), secret, { state: next.state, now: NOW });
  assert.equal(renumbered.state.uidValidity, '2');
  assert.equal(renumbered.events.length, 2, 'recent phishing is checked again under the new numbering');
});

test('phishing becomes an alert; quarantine contains it, undo puts the email back', async () => {
  const server = fakeServer();
  server.deliver(NORMAL);
  server.deliver(PHISH);
  const { events } = await server.provider.collect(connection(), secret, { state: {}, now: NOW });
  const { alerts } = detect(events, { orgId: 'org_test', connectionId: 'gcn_test', orgDomains: new Set(ORG) });
  assert.equal(alerts.length, 1);
  const alert = alerts[0];
  assert.equal(alert.rule, 'phishing-email');
  assert.equal(alert.user, 'faraz@securovix.com');
  assert.match(alert.explanation, /securovix-support\.com/);
  assert.equal(alert.mitre[0].id, 'T1566');

  const [action] = recommendedActions([alert]);
  assert.equal(action.type, 'quarantine-email');
  assert.equal(action.params.message, '1:2');
  assert.equal(action.connectionId, 'gcn_test');

  const incident = { alerts: [alert] };
  assert.equal(containmentMet(incident, []), false);

  const done = await server.provider.act(connection(), secret, 'quarantine-email', action.params);
  assert.match(done.detail, /Guard quarantine/);
  assert.equal(server.boxes.INBOX.messages.length, 1, 'the phishing email left the inbox');
  assert.equal(server.boxes[QUARANTINE_FOLDER].messages.length, 1);
  assert.equal(
    containmentMet(incident, [{ type: 'quarantine-email', params: action.params, connectionId: 'gcn_test' }]),
    true,
  );
  assert.equal(
    containmentMet(incident, [{ type: 'quarantine-email', params: action.params, connectionId: 'gcn_other' }]),
    false,
    'a move in another mailbox with the same message number does not count',
  );

  const undone = await server.provider.act(connection(), secret, 'restore-email', action.params, done.undo);
  assert.match(undone.detail, /back to faraz@securovix\.com's inbox/);
  assert.equal(server.boxes.INBOX.messages.length, 2);
  assert.equal(server.boxes[QUARANTINE_FOLDER].messages.length, 0);

  await assert.rejects(
    server.provider.act(connection(), secret, 'quarantine-email', { message: '9:2' }),
    /renumbered/,
    'an alert from before a renumbering does not move the wrong email',
  );
});

test('the catalogue, Autopilot and the database all know about IONOS mailboxes', () => {
  for (const type of PROVIDERS.imap.actions) assert.ok(ACTIONS[type], type);
  assert.ok(RULES['phishing-email'].actions.every((type) => PROVIDERS.imap.actions.includes(type)));
  assert.ok(AUTOPILOT_ACTIONS.includes('quarantine-email'));
  assert.equal(ACTIONS['quarantine-email'].undo, 'restore-email');

  // The newest migration that sets the provider rule must allow every provider the code has.
  const dir = join(process.cwd(), 'supabase', 'migrations');
  const rule = readdirSync(dir)
    .filter((name) => name.endsWith('.sql'))
    .sort()
    .map((name) => readFileSync(join(dir, name), 'utf8'))
    .flatMap((sql) => [...sql.matchAll(/provider[^;]*?check \(provider in \(([^)]*)\)\)/gis)].map((m) => m[1]))
    .at(-1);
  const allowed = [...rule.matchAll(/'([^']+)'/g)].map((m) => m[1]).sort();
  assert.deepEqual(allowed, Object.keys(PROVIDERS).sort());
});

// ---------- review follow-ups ----------

test('forwarded mail that passes DMARC is not called a spoof of your own domain', () => {
  const forwarded = analyzeEmail({
    fromAddress: 'colleague@securovix.com',
    subject: 'Notes from today',
    text: 'Here are the notes.',
    authResults:
      'mx.ionos.co.uk; spf=fail smtp.mailfrom=forwarder.example; dkim=pass header.d=securovix.com; dmarc=pass',
    orgDomains: ORG,
  });
  assert.ok(!forwarded.findings.some((f) => f.id === 'spoofed-own-domain' || f.id === 'sender-not-verified'));
  const spoofed = analyzeEmail({
    fromAddress: 'colleague@securovix.com',
    subject: 'Notes',
    text: 'Hi',
    authResults: 'mx.ionos.co.uk; spf=fail; dkim=none; dmarc=none',
    orgDomains: ORG,
  });
  assert.equal(spoofed.findings[0].id, 'spoofed-own-domain', 'SPF fail with nothing else passing is still a spoof');
});

test('links with unquoted addresses are checked, and a name showing another address at the same domain is noticed', () => {
  assert.deepEqual(mismatchedLinks('<a href=https://evil.example/x>https://securovix.com</a>'), [
    { shown: 'securovix.com', target: 'evil.example' },
  ]);
  const sameDomain = analyzeEmail({
    fromAddress: 'newsletter@supplier.example',
    fromName: 'finance@supplier.example',
    subject: 'Statement',
    text: 'Your statement.',
    orgDomains: ORG,
  });
  const finding = sameDomain.findings.find((f) => f.id === 'display-name-spoof');
  assert.equal(finding?.severity, 'medium');
});

test('a link in a phishing subject is shown as text, not as something to click', () => {
  const { alerts } = detect(
    [
      {
        id: 'imap:faraz@securovix.com:mid:abc',
        type: 'mail.phishing',
        at: NOW,
        user: { email: 'faraz@securovix.com' },
        mail: {
          message: '1:9',
          from: 'x@evil.example',
          subject: 'Reset at https://evil.example/reset <https://evil.example>',
          risk: 'high',
          findings: [{ id: 'link-mismatch', title: 'A link goes somewhere other than it says' }],
        },
      },
    ],
    { orgId: 'org_test', connectionId: 'gcn_test' },
  );
  const text = alerts[0].explanation;
  assert.match(text, /`x@evil\.example`/);
  assert.match(text, /`Reset at https:\/\/evil\.example\/reset <https:\/\/evil\.example>`/, 'inside a code span');
});

test('an email moved back with Undo is not raised (and quarantined) again', async () => {
  const server = fakeServer();
  server.deliver(PHISH);
  const first = await server.provider.collect(connection(), secret, { state: {}, now: NOW });
  const detection = { orgId: 'org_test', connectionId: 'gcn_test', orgDomains: new Set(ORG), orgState: undefined };
  const one = detect(first.events, detection);
  assert.equal(one.alerts.length, 1);
  const [action] = recommendedActions(one.alerts);
  const done = await server.provider.act(connection(), secret, 'quarantine-email', action.params);
  await server.provider.act(connection(), secret, 'restore-email', action.params, done.undo);
  assert.equal(server.boxes.INBOX.messages[0].uid, 2, 'back in the inbox under a new number');
  const again = await server.provider.collect(connection(), secret, { state: first.state, now: NOW });
  assert.equal(again.events.length, 1, 'the connector sees it again');
  assert.equal(again.events[0].id, first.events[0].id, 'but under the same identity');
  assert.equal(detect(again.events, { ...detection, orgState: one.orgState }).alerts.length, 0, 'so no new alert');
});

test('a first look of more than 200 emails is worked through oldest first, nothing skipped', async () => {
  const server = fakeServer();
  server.deliver(PHISH, NOW - 2 * 24 * 60 * 60_000); // the oldest message in the window
  for (let i = 0; i < 204; i += 1) server.deliver({ ...NORMAL, subject: `Message ${i}` });
  const first = await server.provider.collect(connection(), secret, { state: {}, now: NOW });
  assert.equal(first.state.checked, 200);
  assert.equal(first.events.length, 1, 'the oldest message was checked');
  const second = await server.provider.collect(connection(), secret, { state: first.state, now: NOW });
  assert.equal(second.state.checked, 205, 'the rest followed');
});

test('company domains from Guard settings count, not just the mailbox domain', async () => {
  const server = fakeServer();
  server.deliver({
    ...NORMAL,
    from: 'billing@securovix-support.com',
    subject: 'Invoice',
    text: 'See attached.',
    attachment: 'invoice.html',
  });
  const mailbox = connection({
    config: validateImap({ email: 'faraz@other-company.example', password: 'mailbox-password' }).config,
  });
  const without = await server.provider.collect(mailbox, secret, { state: {}, now: NOW });
  const withDomains = await server.provider.collect(mailbox, secret, { state: {}, now: NOW, orgDomains: ORG });
  assert.ok(withDomains.events[0].mail.findings.some((f) => f.id === 'lookalike-domain'));
  assert.ok(!(without.events[0]?.mail.findings || []).some((f) => f.id === 'lookalike-domain'));
});

test('quarantine refuses an email that is already gone; undo finds the email even if the folder was recreated', async () => {
  const server = fakeServer();
  server.deliver(PHISH);
  server.deliver(PHISH);
  const { events } = await server.provider.collect(connection(), secret, { state: {}, now: NOW });
  const [first, second] = recommendedActions(
    detect(events, { orgId: 'o', connectionId: 'gcn_test', orgDomains: new Set(ORG) }).alerts,
  );
  server.boxes.INBOX.messages = server.boxes.INBOX.messages.filter((m) => m.uid !== 1); // the user deleted it
  await assert.rejects(
    server.provider.act(connection(), secret, 'quarantine-email', first.params),
    /no longer in the inbox/,
  );

  const done = await server.provider.act(connection(), secret, 'quarantine-email', second.params);
  assert.equal(done.undo.folderValidity, '7');
  // The quarantine folder is deleted and recreated; another email now has the stored UID.
  const box = server.boxes[QUARANTINE_FOLDER];
  box.validity = 8n;
  box.messages = [
    { ...box.messages[0], uid: 5 },
    { uid: done.undo.uid, date: NOW, source: Buffer.from('x'), messageId: '<other@test>' },
  ];
  await server.provider.act(connection(), secret, 'restore-email', second.params, done.undo);
  assert.deepEqual(
    box.messages.map((m) => m.messageId),
    ['<other@test>'],
    'the unrelated email stayed put',
  );
  assert.equal(server.boxes.INBOX.messages.length, 1, 'the phishing email is back, found by Message-ID');
});

// ---------- PR #15 review follow-ups ----------

test('only a real type="password" input counts as a password form', async () => {
  const { hasPasswordField, linkForLookup } = await import('./packages/dashboard/guard/mail-check.mjs');
  for (const html of [
    '<form><input type="password" name="p"></form>',
    "<input name=p TYPE='Password'>",
    '<input type=password>',
  ])
    assert.equal(hasPasswordField(html), true, html);
  for (const html of [
    '<input data-type="password" type="text">',
    '<input type="text" value="type=password">',
    '<input type="hidden" name="password">',
    '<p>type="password"</p>',
  ])
    assert.equal(hasPasswordField(html), false, html);
  assert.equal(linkForLookup('evil.example/path'), 'https://evil.example/path');
  assert.equal(linkForLookup('http://evil.example/'), 'http://evil.example/');
  assert.equal(linkForLookup('  '), '');
});
