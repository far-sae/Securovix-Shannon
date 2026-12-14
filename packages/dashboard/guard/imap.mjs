// IONOS mailbox connector for Guard (IMAP).
//
// IONOS has no admin API like Microsoft Graph or Google's Admin SDK, so Guard signs in to each
// mailbox on its own, over IMAP with TLS, using that mailbox's address and password. One Guard
// connection is one mailbox.
//
// Reads: new messages in INBOX. Each one is checked by mail-check.mjs; only a message that looks
// like phishing becomes an event, carrying the sender, the subject and the reasons, never the
// message itself. Acts: move a message to a "Guard quarantine" folder, and move it back (undo).
import { createHash } from 'node:crypto';
import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import { ProviderError } from './http.mjs';
import { addressDomain, analyzeEmail } from './mail-check.mjs';

// IONOS IMAP servers by country. Only these hosts are accepted, so a connection cannot be pointed
// at an arbitrary or internal address.
export const IONOS_SERVERS = Object.freeze([
  'imap.ionos.co.uk',
  'imap.ionos.com',
  'imap.ionos.de',
  'imap.ionos.es',
  'imap.ionos.fr',
  'imap.ionos.it',
  'imap.ionos.mx',
]);
export const QUARANTINE_FOLDER = 'Guard quarantine';
const PORT = 993;
const FIRST_LOOK_MS = 3 * 24 * 60 * 60_000; // the first sync checks the last three days
const MAX_PER_SYNC = 200;
const MAX_MESSAGE_BYTES = 512 * 1024; // enough for the headers, text and attachment names
const ALERT_RISKS = new Set(['high', 'critical']);

export function validateImap(input = {}) {
  const email = String(input.email || '')
    .trim()
    .toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254)
    throw new Error('Enter the full email address of the mailbox, like name@yourcompany.com.');
  const password = String(input.password || '');
  if (!password || password.length > 256) throw new Error('Enter the mailbox password.');
  const host = String(input.server || IONOS_SERVERS[0])
    .trim()
    .toLowerCase();
  if (!IONOS_SERVERS.includes(host))
    throw new Error(`Server must be one of IONOS's mail servers: ${IONOS_SERVERS.join(', ')}.`);
  return {
    config: { email, host, port: PORT, quarantineFolder: QUARANTINE_FOLDER, domains: [addressDomain(email)] },
    secret: { password },
  };
}

function friendly(error) {
  if (
    error?.authenticationFailed ||
    /AUTHENTICATIONFAILED|invalid credentials|login failed/i.test(error?.message || '')
  )
    return new ProviderError(
      'IONOS refused the email address or password. Use the mailbox password (the one you sign in to webmail with), not your IONOS account password.',
    );
  if (/ENOTFOUND|ECONNREFUSED|ETIMEDOUT|timeout/i.test(`${error?.code || ''} ${error?.message || ''}`))
    return new ProviderError('Could not reach the IONOS mail server. Check the server name for your country.');
  return error instanceof Error ? error : new Error(String(error));
}

const first = (list) => (Array.isArray(list) ? list[0] : list) || {};
const trim = (value, max) =>
  String(value || '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);

/** Turns a fetched message into the inputs mail-check needs. Exported for tests. */
export async function readMessage(source) {
  const mail = await simpleParser(source, {
    skipImageLinks: true,
    skipTextToHtml: true,
    maxHtmlLengthToParse: 500_000,
  });
  const from = first(mail.from?.value);
  const authLine = (mail.headerLines || []).find((h) => h.key === 'authentication-results');
  return {
    messageId: trim(mail.messageId, 300),
    fromAddress: String(from.address || '').toLowerCase(),
    fromName: trim(from.name, 200),
    replyTo: (mail.replyTo?.value || []).map((a) => String(a.address || '').toLowerCase()).filter(Boolean),
    subject: trim(mail.subject, 300),
    text: String(mail.text || '').slice(0, 20_000),
    html: typeof mail.html === 'string' ? mail.html.slice(0, 500_000) : '',
    authResults: authLine ? authLine.line.replace(/^authentication-results:\s*/i, '') : '',
    attachments: (mail.attachments || []).map((a) => ({
      sha256: a.content?.length ? createHash('sha256').update(a.content).digest('hex') : null,
      filename: a.filename || '',
      contentType: a.contentType || '',
    })),
  };
}

export function createImapProvider({ clientFactory = (options) => new ImapFlow(options) } = {}) {
  async function open(config, secret) {
    const client = clientFactory({
      host: config.host,
      port: config.port || PORT,
      secure: true,
      auth: { user: config.email, pass: secret?.password || '' },
      logger: false,
      connectionTimeout: 20_000,
      greetingTimeout: 15_000,
      socketTimeout: 60_000,
      disableAutoIdle: true,
    });
    try {
      await client.connect();
    } catch (error) {
      throw friendly(error);
    }
    return client;
  }

  async function withMailbox(config, secret, path, work) {
    const client = await open(config, secret);
    try {
      const lock = await client.getMailboxLock(path);
      try {
        return await work(client);
      } finally {
        lock.release();
      }
    } catch (error) {
      throw friendly(error);
    } finally {
      await client.logout().catch(() => {});
    }
  }

  async function ensureQuarantine(client, folder) {
    const folders = await client.list();
    if (folders.some((f) => f.path === folder || f.name === folder)) return false;
    await client.mailboxCreate(folder);
    return true;
  }

  return {
    id: 'imap',
    validate: validateImap,

    async test(connection, secret) {
      const checks = [];
      let exists = 0;
      try {
        await withMailbox(connection.config, secret, 'INBOX', async (client) => {
          exists = client.mailbox?.exists || 0;
          checks.push({ name: 'Sign in to the mailbox', ok: true });
          checks.push({
            name: 'Read the inbox',
            ok: true,
            detail: `${exists} message${exists === 1 ? '' : 's'} in the inbox.`,
          });
          try {
            const created = await ensureQuarantine(client, connection.config.quarantineFolder || QUARANTINE_FOLDER);
            checks.push({
              name: 'Quarantine folder',
              ok: true,
              detail: created ? `Created "${QUARANTINE_FOLDER}".` : `"${QUARANTINE_FOLDER}" is ready.`,
            });
          } catch (error) {
            checks.push({ name: 'Quarantine folder', ok: false, detail: error.message });
          }
        });
      } catch (error) {
        checks.push({ name: 'Sign in to the mailbox', ok: false, detail: error.message });
      }
      return { ok: checks.length > 0 && checks.every((c) => c.ok), checks, domains: connection.config.domains || [] };
    },

    async collect(connection, secret, { state = {}, now = Date.now(), orgDomains = [], indicators } = {}) {
      const { config } = connection;
      // Look-alikes and spoofing are judged against every company domain, not just this mailbox's.
      const domains = [...new Set([...(config.domains || []), ...orgDomains].map((x) => String(x).toLowerCase()))];
      const events = [];
      const errors = [];
      await withMailbox(config, secret, 'INBOX', async (client) => {
        const validity = String(client.mailbox?.uidValidity ?? '');
        // A new UIDVALIDITY means the server renumbered the inbox: start again from recent mail.
        if (state.uidValidity !== validity) Object.assign(state, { uidValidity: validity, lastUid: 0 });
        let uids;
        if (!state.lastUid) {
          uids = ((await client.search({ since: new Date(now - FIRST_LOOK_MS) }, { uid: true })) || []).sort(
            (a, b) => a - b,
          );
          uids = uids.slice(0, MAX_PER_SYNC); // oldest first; the rest follow on the next syncs
        } else {
          uids = ((await client.search({ uid: `${state.lastUid + 1}:*` }, { uid: true })) || [])
            .filter((uid) => uid > state.lastUid)
            .sort((a, b) => a - b)
            .slice(0, MAX_PER_SYNC); // oldest first, so a backlog is worked through in order
        }
        if (!uids.length) return;
        const fetched = [];
        for await (const message of client.fetch(
          uids.join(','),
          { uid: true, internalDate: true, source: { maxLength: MAX_MESSAGE_BYTES } },
          { uid: true },
        ))
          fetched.push({ uid: message.uid, internalDate: message.internalDate, source: message.source });
        for (const message of fetched.sort((a, b) => a.uid - b.uid)) {
          state.lastUid = Math.max(state.lastUid || 0, message.uid);
          state.checked = (state.checked || 0) + 1;
          try {
            const mail = await readMessage(message.source || Buffer.alloc(0));
            const verdict = analyzeEmail({ ...mail, orgDomains: domains, indicators });
            if (!ALERT_RISKS.has(verdict.risk)) continue;
            const at = new Date(message.internalDate || now).getTime() || now;
            events.push({
              // Known by Message-ID, so an email moved back after an undo (it gets a new UID) is not
              // raised, and quarantined by Autopilot, all over again.
              id: mail.messageId
                ? `imap:${config.email}:mid:${createHash('sha256').update(mail.messageId).digest('hex').slice(0, 32)}`
                : `imap:${config.email}:${validity}:${message.uid}`,
              type: 'mail.phishing',
              at,
              user: { email: config.email },
              ip: null,
              target: { from: mail.fromAddress, subject: mail.subject.slice(0, 150) },
              mail: {
                message: `${validity}:${message.uid}`,
                messageId: mail.messageId,
                from: mail.fromAddress,
                fromName: mail.fromName.slice(0, 120),
                subject: mail.subject.slice(0, 150),
                risk: verdict.risk,
                score: verdict.score,
                // No quote from the message text is kept, only addresses, link domains and file names.
                findings: verdict.findings.slice(0, 6).map(({ id, title, severity, evidence, fromText }) => ({
                  id,
                  title,
                  severity,
                  evidence: fromText ? '' : String(evidence || '').slice(0, 160),
                })),
              },
            });
          } catch (error) {
            errors.push(`message ${message.uid}: ${error.message}`);
          }
        }
      });
      return { events, state, errors: errors.slice(0, 5) };
    },

    async act(connection, secret, type, params = {}, undo = {}) {
      const { config } = connection;
      const folder = config.quarantineFolder || QUARANTINE_FOLDER;
      switch (type) {
        case 'quarantine-email': {
          const [validity, uidText] = String(params.message || '').split(':');
          const uid = Number(uidText);
          if (!Number.isInteger(uid) || uid <= 0) throw new ProviderError('This alert does not name an email.');
          return withMailbox(config, secret, 'INBOX', async (client) => {
            if (String(client.mailbox?.uidValidity ?? '') !== validity)
              throw new ProviderError('The inbox was renumbered since the alert. Move the email by hand.');
            // A server answers OK to moving a message that is no longer there, so check first.
            const present = (await client.search({ uid: String(uid) }, { uid: true })) || [];
            if (!present.includes(uid))
              throw new ProviderError(
                'The email is no longer in the inbox. It may have been moved or deleted already.',
              );
            await ensureQuarantine(client, folder);
            const moved = await client.messageMove(String(uid), folder, { uid: true });
            if (!moved) throw new ProviderError('IONOS did not move the email. Try again, or move it by hand.');
            return {
              detail: `Moved "${params.subject || 'the email'}" out of ${config.email}'s inbox into "${folder}".`,
              undo: {
                folder,
                uid: moved.uidMap?.get(uid) || null,
                // A UID only means something together with the folder's UIDVALIDITY.
                folderValidity: moved.uidValidity != null ? String(moved.uidValidity) : null,
                messageId: params.messageId || null,
              },
            };
          });
        }
        case 'restore-email': {
          const here = undo?.folder || folder;
          return withMailbox(config, secret, here, async (client) => {
            // Trust the stored UID only in the same folder (a deleted and recreated folder can give that
            // UID to another email); otherwise find the email by its Message-ID.
            let uid =
              Number(undo?.uid) &&
              undo?.folderValidity &&
              String(client.mailbox?.uidValidity ?? '') === undo.folderValidity
                ? Number(undo.uid)
                : null;
            if (uid && !((await client.search({ uid: String(uid) }, { uid: true })) || []).includes(uid)) uid = null;
            if (!uid && undo?.messageId) {
              const found = await client.search({ header: { 'message-id': undo.messageId } }, { uid: true });
              uid = (found || [])[0] || null;
            }
            if (!uid) throw new ProviderError(`Could not find the email in "${here}". Move it back by hand.`);
            const moved = await client.messageMove(String(uid), 'INBOX', { uid: true });
            if (!moved) throw new ProviderError('IONOS did not move the email back. Try again, or move it by hand.');
            return { detail: `Moved "${params.subject || 'the email'}" back to ${config.email}'s inbox.` };
          });
        }
        default:
          throw new ProviderError(`An IONOS mailbox cannot "${type}".`);
      }
    },
  };
}
