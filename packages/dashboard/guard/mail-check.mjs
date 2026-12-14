// Phishing check for one received email. Pure and deterministic: no links are opened, nothing is
// executed, no AI model is asked, nothing is stored. Used by Guard's IMAP mailbox connector.
//
// It adds what only an email has (sender authentication, the From and Reply-To addresses, links
// and attachments) to the text checks Personal Shield already runs on pasted messages.
import { createHash } from 'node:crypto';
import { analyzePersonalThreat } from '../personal-shield.mjs';

// Exact URL matches only. Never visit a destination or keep the signed URL as evidence.
export function knownLink(text, html, links) {
  if (!links?.size) return null;
  const source = `${String(text || '').slice(0, 20000)}\n${String(html || '').slice(0, 500000)}`;
  for (const match of source.matchAll(/https?:\/\/[^\s"'<>]+/gi)) {
    if (match[0].length > 4096) continue;
    try {
      const url = new URL(match[0].replace(/&amp;/gi, '&'));
      if (links.has(createHash('sha256').update(url.href).digest('hex'))) return url.hostname;
    } catch {}
  }
  return null;
}

/** An <input> whose own type attribute is "password" (not data-type, not text inside a value). */
export function hasPasswordField(html) {
  for (const tag of String(html || '')
    .slice(0, 500_000)
    .matchAll(/<input\b([^>]{0,1000})>/gi)) {
    for (const attr of tag[1].matchAll(/(?:^|\s)([^\s"'=<>/]+)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)/g)) {
      if (attr[1].toLowerCase() !== 'type') continue;
      if (
        attr[2]
          .replace(/^["']|["']$/g, '')
          .trim()
          .toLowerCase() === 'password'
      )
        return true;
      break; // the first type attribute is the one a browser uses
    }
  }
  return false;
}

/** The form Personal Shield and the sandbox use for a link typed without a scheme. */
export function linkForLookup(link) {
  const value = String(link || '').trim();
  if (!value) return '';
  return /^[a-z][a-z0-9+.-]*:/i.test(value) ? value : `https://${value}`;
}

const RISK = (score) => (score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low');
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

// Second-level suffixes where the name people recognise is one label further left.
const TWO_PART_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'ltd.uk',
  'plc.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.nz',
  'co.za',
  'com.br',
  'co.in',
  'co.jp',
  'com.mx',
  'com.tr',
]);

// Files that run code when opened, disk images that hide them, and web pages that imitate a login.
const RUNS_CODE =
  /\.(exe|scr|com|pif|bat|cmd|msi|msix|js|jse|vbs|vbe|wsf|wsh|hta|ps1|psm1|jar|lnk|cpl|reg|dll|appx|iso|img|vhd|vhdx)$/i;
const MACRO_DOCS = /\.(docm|xlsm|pptm|dotm|xltm|xlam|ppam|one)$/i;
const WEB_PAGES = /\.(html?|shtml|xhtml|svg|mht|mhtml)$/i;
const DOUBLE_EXTENSION = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)\.[a-z0-9]{2,5}$/i;

export function addressDomain(address) {
  const at = String(address || '').lastIndexOf('@');
  return at < 0
    ? ''
    : String(address)
        .slice(at + 1)
        .trim()
        .toLowerCase()
        .replace(/\.$/, '');
}

/** The part of a domain people recognise: "securovix" for mail.securovix.co.uk. */
export function domainName(domain) {
  const labels = String(domain || '')
    .toLowerCase()
    .split('.')
    .filter(Boolean);
  if (labels.length < 2) return labels[0] || '';
  const lastTwo = labels.slice(-2).join('.');
  return TWO_PART_SUFFIXES.has(lastTwo) && labels.length >= 3 ? labels[labels.length - 3] : labels[labels.length - 2];
}

const sameOrSubdomain = (domain, of) => domain === of || domain.endsWith(`.${of}`);

// Characters swapped in to make a name look right at a glance.
const unconfuse = (name) =>
  name
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/[1|]/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's');

function editDistance(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 3;
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let previous = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const kept = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, previous + (a[i - 1] === b[j - 1] ? 0 : 1));
      previous = kept;
    }
  }
  return row[b.length];
}

/** Is `domain` made to look like one of the organisation's own domains without being one? */
export function lookalikeOf(domain, orgDomains) {
  const d = String(domain || '').toLowerCase();
  if (!d) return null;
  for (const own of orgDomains) {
    const o = String(own).toLowerCase();
    if (!o || sameOrSubdomain(d, o)) continue;
    const mine = domainName(o);
    const theirs = domainName(d);
    if (mine.length < 4 || !theirs) continue;
    if (theirs === mine) return o; // same name, other ending: securovix.co instead of securovix.com
    if (unconfuse(theirs) === unconfuse(mine)) return o; // secur0vix
    if (mine.length >= 6 && editDistance(theirs, mine) <= 2) return o; // securovlx
    if (mine.length >= 5 && theirs.includes(mine)) return o; // securovix-support
  }
  return null;
}

/** Results from the first Authentication-Results header, the one the receiving server added. */
export function authStatus(authResults) {
  const text = String(authResults || '').toLowerCase();
  const of = (method) => new RegExp(`\\b${method}=([a-z]+)`).exec(text)?.[1] || '';
  return { spf: of('spf'), dkim: of('dkim'), dmarc: of('dmarc') };
}

const hostOf = (value) => {
  try {
    return new URL(value).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
};

/** Links whose visible text names one website while the link goes to another. */
export function mismatchedLinks(html) {
  const out = [];
  // href may be double-quoted, single-quoted or unquoted.
  const anchor = /<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))[^>]*>([\s\S]{0,300}?)<\/a>/gi;
  for (const match of String(html || '')
    .slice(0, 500_000)
    .matchAll(anchor)) {
    const href = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    const shown = match[4]
      .replace(/<[^>]+>/g, ' ')
      .replace(/&amp;/g, '&')
      .replace(/\s+/g, ' ')
      .trim();
    const shownUrl = /^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(\/\S*)?$/i.test(shown)
      ? hostOf(/^https?:\/\//i.test(shown) ? shown : `https://${shown}`)
      : '';
    const target = hostOf(href);
    if (!shownUrl || !target || !/^https?:/i.test(href)) continue;
    if (sameOrSubdomain(target, shownUrl) || sameOrSubdomain(shownUrl, target)) continue;
    out.push({ shown: shownUrl, target });
    if (out.length >= 5) break;
  }
  return out;
}

/**
 * Checks one email. Returns { risk, score, findings } in the same shape as Personal Shield.
 * `orgDomains` are the organisation's own domains (lookalikes of them are a strong signal).
 */
export function analyzeEmail({
  fromAddress = '',
  fromName = '',
  replyTo = [],
  subject = '',
  text = '',
  html = '',
  authResults = '',
  attachments = [],
  indicators,
  orgDomains = [],
} = {}) {
  const base = analyzePersonalThreat({ message: `${subject}\n\n${text}`.slice(0, 20_000) });
  // Findings from the message text are marked, so a caller that must not keep the text can drop
  // their quoted evidence; the others quote only addresses, link domains and file names.
  const findings = base.findings.map((f) => ({ ...f, fromText: true }));
  let score = base.score;
  const seen = new Set(findings.map((f) => f.id));
  const add = (id, title, severity, weight, evidence, explanation) => {
    if (seen.has(id)) return;
    seen.add(id);
    score += weight;
    findings.push({ id, title, severity, evidence: String(evidence || '').slice(0, 160), explanation });
  };

  const hit = knownLink(text, html, indicators?.links);
  if (hit)
    add(
      'malicious-link',
      'Link identified by your sandbox',
      'critical',
      90,
      hit,
      'This exact address matches a malicious link previously analysed for your organization.',
    );
  if (hasPasswordField(html))
    add(
      'password-form',
      'Password field inside the message',
      'high',
      50,
      'HTML password field',
      'This message contains a form asking for a password. Use your usual sign-in page instead.',
    );

  const sender = String(fromAddress || '').toLowerCase();
  const senderDomain = addressDomain(sender);
  const own = [...new Set((orgDomains || []).map((d) => String(d).toLowerCase()).filter(Boolean))];
  const fromOwnDomain = own.some((d) => sameOrSubdomain(senderDomain, d));
  const auth = authStatus(authResults);
  const spfFailed = auth.spf === 'fail' || auth.spf === 'softfail';
  // Forwarded mail can fail SPF yet pass DMARC through an aligned DKIM signature: that is no spoof.
  const spoofed = auth.dmarc === 'fail' || (spfFailed && auth.dmarc !== 'pass' && auth.dkim !== 'pass');

  if (fromOwnDomain && spoofed) {
    add(
      'spoofed-own-domain',
      'Pretends to come from your own domain',
      'critical',
      50,
      sender,
      `The message claims to be from ${senderDomain}, but the receiving mail server found it was not sent by a server allowed to send for that domain.`,
    );
  } else if (auth.dmarc === 'fail') {
    add(
      'sender-not-verified',
      'Sender could not be verified',
      'high',
      30,
      sender,
      `The domain ${senderDomain || 'in the From address'} says its mail is checked, and this message failed that check (DMARC). It was probably not sent by them.`,
    );
  } else if (spfFailed && auth.dkim === 'fail' && auth.dmarc !== 'pass') {
    add(
      'sender-not-verified',
      'Sender could not be verified',
      'medium',
      20,
      sender,
      'Both sender checks (SPF and DKIM) failed for this message.',
    );
  }

  const imitated = lookalikeOf(senderDomain, own);
  if (imitated)
    add(
      'lookalike-domain',
      'Sent from a look-alike of your domain',
      'high',
      40,
      sender,
      `${senderDomain} is made to look like ${imitated}, your own domain, but it is a different domain.`,
    );

  const shownAddress = String(fromName || '')
    .match(/[^\s<>"']+@[^\s<>"']+\.[a-z]{2,}/i)?.[0]
    ?.toLowerCase();
  // Any address in the name that is not the real sender, even at the same domain.
  if (shownAddress && shownAddress !== sender)
    add(
      'display-name-spoof',
      'The name shows a different email address',
      addressDomain(shownAddress) === senderDomain ? 'medium' : 'high',
      addressDomain(shownAddress) === senderDomain ? 20 : 35,
      `${fromName} <${sender}>`,
      `The sender's name shows ${shownAddress}, but the message really came from ${sender}.`,
    );
  else if (
    !fromOwnDomain &&
    own.some(
      (d) =>
        String(fromName || '')
          .toLowerCase()
          .includes(domainName(d)) && domainName(d).length >= 4,
    )
  )
    add(
      'display-name-impersonation',
      'Uses your company name from an outside address',
      'medium',
      20,
      `${fromName} <${sender}>`,
      `The sender's name mentions your company, but the address ${sender} is outside it.`,
    );

  for (const reply of replyTo || []) {
    const replyDomain = addressDomain(reply);
    if (
      !replyDomain ||
      !senderDomain ||
      sameOrSubdomain(replyDomain, senderDomain) ||
      sameOrSubdomain(senderDomain, replyDomain)
    )
      continue;
    if (own.some((d) => sameOrSubdomain(replyDomain, d))) continue;
    add(
      'reply-to-elsewhere',
      'Replies go to a different address',
      'medium',
      15,
      String(reply).toLowerCase(),
      `Answering this message would send your reply to ${String(reply).toLowerCase()}, not to ${sender}.`,
    );
    break;
  }

  const links = mismatchedLinks(html);
  if (links.length)
    add(
      'link-mismatch',
      'A link goes somewhere other than it says',
      'high',
      30,
      `shows ${links[0].shown}, goes to ${links[0].target}`,
      `The link text shows ${links[0].shown}, but clicking it opens ${links[0].target}.`,
    );

  for (const file of attachments || []) {
    if (file?.sha256 && indicators?.map?.has(file.sha256))
      add(
        'malicious-attachment',
        'Known malicious attachment',
        'critical',
        90,
        file.filename || file.sha256,
        'The attachment matches a malicious SHA-256 fingerprint in Guard.',
      );
    const name = String(file?.filename || '')
      .trim()
      .toLowerCase();
    if (!name) continue;
    if (DOUBLE_EXTENSION.test(name) && (RUNS_CODE.test(name) || WEB_PAGES.test(name) || MACRO_DOCS.test(name))) {
      add(
        'disguised-attachment',
        'Attachment disguised as a document',
        'critical',
        50,
        name,
        `"${name}" is named to look like an ordinary file, but it is really a different kind of file.`,
      );
    } else if (RUNS_CODE.test(name)) {
      add(
        'dangerous-attachment',
        'Attachment that runs a program',
        'high',
        40,
        name,
        `"${name}" runs a program when it is opened.`,
      );
    } else if (WEB_PAGES.test(name)) {
      add(
        'web-page-attachment',
        'Web page sent as an attachment',
        'high',
        30,
        name,
        `"${name}" is a web page. Attached web pages are a common way to show a fake sign-in form.`,
      );
    } else if (MACRO_DOCS.test(name)) {
      add('macro-attachment', 'Office file with macros', 'medium', 20, name, `"${name}" can run macros when opened.`);
    }
  }

  return {
    risk: RISK(score),
    score,
    findings: findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)),
  };
}
