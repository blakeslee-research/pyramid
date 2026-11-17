// SMTP integration (DESIGN §9.2, §10.4; SEC-18, SEC-26): the REAL SmtpClient, session and MailService.send against the
// harness submission sink (STARTTLS, then AUTH PLAIN) plus Dovecot for drafts and Sent copies. The sink stores every
// accepted message in `ep.smtp.outboxDir` (NNNNNN-<epoch>.eml + .json with mailFrom/rcptTos) and delivers mail for
// owner@icloud.com / friend@example.org into their INBOX. Tests find their messages by unique Message-ID and clean up.
import { randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../src/core/secrets';
import { BridgeError } from '../../src/core/errors';
import { withIdempotency } from '../../src/core/idempotency';
import { encodeMessageId } from '../../src/core/ids';
import { LIMITS } from '../../src/core/limits';
import type { MailService } from '../../src/core/services';
import { StreamReader, StreamWriter, type ByteTransport } from '../../src/core/transport';
import { IMAP_DEFAULTS, ImapClient } from '../../src/protocols/imap/client';
import { composeMessage } from '../../src/protocols/mime/compose';
import { createIcloudMailEntry as createMailService } from '../../src/categories/mail/entry';
import { submitSmtp } from '../../src/mail/session';
import { SmtpClient } from '../../src/protocols/smtp/client';
import { createIntegrationContext, loadEndpoints, type Endpoints, type IntegrationContext } from './test-egress';

let ep: Endpoints;
beforeAll(() => {
  ep = loadEndpoints();   // throws with start instructions when the servers are down
});

const OWNER = 'owner@icloud.com';
const FRIEND = 'friend@example.org';
const STRANGER = 'stranger@example.net';
const ATTACKER = 'attacker@evil.example';
const dec = new TextDecoder();

function context(env: Record<string, string> = {}): IntegrationContext {
  return createIntegrationContext({ endpoints: ep, imap: 'move', env });
}

function service(ctx: IntegrationContext): MailService {
  return createMailService(ctx.deps, ctx.sctx);
}

function unique(label: string): string {
  return `itest-${label}-${randomUUID().slice(0, 8)}`;
}

async function caught(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

interface OutboxRecord { file: string; mailFrom: string; rcptTos: string[]; authUser?: string; tls?: boolean; deliveredLocally?: Record<string, boolean> }

/** Every message the sink accepted whose bytes contain `needle` (a unique Message-ID). */
function outbox(needle: string): { eml: string; meta: OutboxRecord }[] {
  const dir = ep.smtp.outboxDir;
  const out: { eml: string; meta: OutboxRecord }[] = [];
  for (const f of readdirSync(dir).sort()) {
    if (!f.endsWith('.eml')) continue;
    const eml = readFileSync(join(dir, f), 'utf8');
    if (!eml.includes(needle)) continue;
    out.push({ eml, meta: JSON.parse(readFileSync(join(dir, f.replace(/\.eml$/, '.json')), 'utf8')) as OutboxRecord });
  }
  return out;
}

/** The header block of a stored message, unfolded, one header per line. */
function headers(eml: string): string[] {
  return eml.slice(0, eml.indexOf('\r\n\r\n')).replace(/\r\n[ \t]/g, ' ').split('\r\n');
}

/** A minimal raw IMAP session for test cleanup and inspection only. */
class RawImap {
  private n = 0;
  private constructor(private readonly t: ByteTransport, private readonly r: StreamReader, private readonly w: StreamWriter) {}

  static async open(ctx: IntegrationContext, user: string, password: string): Promise<RawImap> {
    const t = await ctx.egress.openTcp('imap', 10_000);
    const raw = new RawImap(t, new StreamReader(t.readable, { maxLineBytes: 1 << 20 }), new StreamWriter(t.writable));
    await raw.r.readLine(10_000);
    const res = await raw.cmd(`AUTHENTICATE PLAIN ${Buffer.from(`\u0000${user}\u0000${password}`, 'utf8').toString('base64')}`);
    if (!/^r\d+ OK/.test(res.at(-1) ?? '')) throw new Error('raw login failed');
    return raw;
  }

  async cmd(line: string): Promise<string[]> {
    const tag = `r${++this.n}`;
    await this.w.write(`${tag} ${line}\r\n`);
    const out: string[] = [];
    for (;;) {
      const l = dec.decode(await this.r.readLine(15_000));
      out.push(l);
      if (l.startsWith(`${tag} `)) return out;
    }
  }

  async count(folder: string, messageId: string): Promise<number> {
    await this.cmd(`EXAMINE "${folder}"`);
    const res = await this.cmd(`UID SEARCH HEADER Message-ID "${messageId}"`);
    return (res.find((l) => l.startsWith('* SEARCH')) ?? '* SEARCH').slice(8).trim().split(' ').filter((x) => x !== '').length;
  }

  async purge(folder: string, messageId: string): Promise<void> {
    await this.cmd(`SELECT "${folder}"`);
    const res = await this.cmd(`UID SEARCH HEADER Message-ID "${messageId}"`);
    const uids = (res.find((l) => l.startsWith('* SEARCH')) ?? '* SEARCH').slice(8).trim().split(' ').filter((x) => x !== '');
    if (uids.length === 0) return;
    await this.cmd(`UID STORE ${uids.join(',')} +FLAGS.SILENT (\\Deleted)`);
    await this.cmd(`UID EXPUNGE ${uids.join(',')}`);
  }

  async close(): Promise<void> {
    try { await this.cmd('LOGOUT'); } catch { /* best effort */ }
    try { this.r.release(); } catch { /* bytes after BYE */ }
    this.w.release();
    await this.t.close();
  }
}

async function withRaw<T>(ctx: IntegrationContext, account: 'owner' | 'friend', fn: (r: RawImap) => Promise<T>): Promise<T> {
  const a = ep.accounts[account];
  const raw = await RawImap.open(ctx, a.imapUser, a.password);
  try {
    return await fn(raw);
  } finally {
    await raw.close();
  }
}

/** Removes our test messages (by Message-ID) from the owner's and the friend's folders. */
async function cleanup(ctx: IntegrationContext, messageId: string): Promise<void> {
  await withRaw(ctx, 'owner', async (r) => {
    for (const f of ['INBOX', 'Sent Messages', 'Drafts', 'Deleted Messages']) await r.purge(f, messageId);
  });
  await withRaw(ctx, 'friend', async (r) => { await r.purge('INBOX', messageId); });
}

async function appendToInbox(ctx: IntegrationContext, raw: string): Promise<string> {
  const c = new ImapClient(await ctx.egress.openTcp('imap', 10_000), { ...IMAP_DEFAULTS, kind: 'write', commandTimeoutMs: 15_000 });
  try {
    await c.greeting();
    await c.login(ctx.credentials.imap.user, ctx.credentials.imap.password);
    const r = await c.append('INBOX', new TextEncoder().encode(raw), []);
    if (r === null) throw new Error('no APPENDUID');
    await c.logout();
    return encodeMessageId('INBOX', r.uidValidity, r.uid);
  } finally {
    await c.close();
  }
}

// =============================================================================================
describe('SmtpClient against the submission sink (unmodified client)', () => {
  it('greeting, EHLO, mandatory STARTTLS, AUTH PLAIN, one transaction with dot-stuffing, QUIT', async () => {
    const ctx = context();
    const subject = unique('raw-smtp');
    const m = composeMessage({ mode: 'send', from: OWNER, to: [FRIEND], subject, body: 'line one\n.leading dot\nend', now: Date.now() });
    const c = new SmtpClient(await ctx.egress.openTcp('smtp', 10_000), { stepTimeoutMs: LIMITS.smtpStepMs, ehloName: 'bridge.test' });
    try {
      await c.start();
      expect(c.secure).toBe(true);
      expect(c.capabilities.get('AUTH')).toMatch(/PLAIN/);
      await c.authenticate(ctx.credentials.smtp);
      await c.send({ from: OWNER, recipients: [FRIEND] }, m.bytes);
      await c.quit();
    } finally {
      await c.close();
    }
    const got = outbox(m.messageIdHeader);
    expect(got).toHaveLength(1);
    expect(got[0]!.meta).toMatchObject({ mailFrom: OWNER, rcptTos: [FRIEND], authUser: OWNER, tls: true });
    expect(got[0]!.eml).toBe(dec.decode(m.bytes));   // byte-exact after dot-unstuffing
    await cleanup(ctx, m.messageIdHeader);
  });
});

// =============================================================================================
describe('MailService.send: the outbound gate against a real submission server', () => {
  it('an allowlisted recipient: exactly the gate recipients reach the server, and exactly one Sent copy is appended', async () => {
    const ctx = context();
    const svc = service(ctx);
    const subject = unique('send');
    const r = await svc.send({ to: [FRIEND], subject, body: 'Hello from the bridge.' });
    try {
      expect(r).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, draftId: null, sentCopySaved: true });
      const got = outbox(r.messageIdHeader);
      expect(got).toHaveLength(1);
      expect(got[0]!.meta).toMatchObject({ mailFrom: OWNER, rcptTos: [FRIEND], authUser: OWNER, tls: true });
      const h = headers(got[0]!.eml);
      expect(h).toEqual(expect.arrayContaining([`From: ${OWNER}`, `To: ${FRIEND}`, `Subject: ${subject}`, `Message-ID: ${r.messageIdHeader}`]));
      expect(h.some((l) => /^(bcc|x-generated-by):/i.test(l))).toBe(false);
      const sent = await svc.search({ folder: 'sent', subject, limit: 5, includeSnippets: false });
      expect(sent.items).toHaveLength(1);
      expect(sent.items[0]!.flags.seen).toBe(true);
      expect(await withRaw(ctx, 'friend', (raw) => raw.count('INBOX', r.messageIdHeader))).toBe(1);   // delivered once
      expect(ctx.state.quotaUsed('send', 'utc-day')).toBe(1);
      expect(ctx.state.leaseHolders('imap')).toEqual([]);
      expect(ctx.state.leaseHolders('smtp')).toEqual([]);
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('a note to self arrives once and leaves one Sent copy; a case variant is delivered to the canonical address', async () => {
    const ctx = context();
    const svc = service(ctx);
    const r = await svc.send({ to: ['Owner@iCloud.com'], subject: unique('self'), body: 'Note to self.' });
    try {
      expect(r.gate).toEqual({ decision: 'send', recipients: [OWNER] });
      expect(outbox(r.messageIdHeader).map((x) => x.meta.rcptTos)).toEqual([[OWNER]]);
      await withRaw(ctx, 'owner', async (raw) => {
        expect(await raw.count('INBOX', r.messageIdHeader)).toBe(1);
        expect(await raw.count('Sent Messages', r.messageIdHeader)).toBe(1);
      });
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('a reply to the seeded thread goes to the original sender only, with threading headers', async () => {
    const ctx = context();
    const svc = service(ctx);
    const found = await svc.search({ folder: 'inbox', subject: 'Re: Lunch on Friday?', limit: 10, includeSnippets: false });
    let replyToId: string | null = null;
    for (const m of found.items) {
      if ((await svc.get(m.id, { maxChars: 1_000 })).messageIdHeader === '<thread-reply-006@itest.example.org>') replyToId = m.id;
    }
    expect(replyToId).not.toBeNull();
    const r = await svc.send({ to: [], subject: unique('reply'), body: 'Friday it is.', replyToId: replyToId! });
    try {
      expect(r.gate).toEqual({ decision: 'send', recipients: [FRIEND] });
      const [got] = outbox(r.messageIdHeader);
      expect(got!.meta.rcptTos).toEqual([FRIEND]);
      const h = headers(got!.eml);
      expect(h).toContain('In-Reply-To: <thread-reply-006@itest.example.org>');
      expect(h).toContain('References: <thread-root-005@icloud.com> <thread-reply-006@itest.example.org>');
      expect(got!.eml).toContain('> Yes, Friday works for me.');
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('a non-allowlisted recipient: nothing reaches the server; a draft exists instead', async () => {
    const ctx = context();
    const svc = service(ctx);
    const subject = unique('stranger');
    const r = await svc.send({ to: [STRANGER], subject, body: 'Should not be sent.' });
    try {
      expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [STRANGER] }, sentCopySaved: null });
      expect(outbox(r.messageIdHeader)).toEqual([]);
      expect(ctx.egress.calls.filter((c) => c.detail === 'smtp')).toEqual([]);
      const draft = await svc.get(r.draftId!, { maxChars: 1_000 });
      expect(draft).toMatchObject({ folder: 'Drafts', flags: { draft: true }, to: [{ name: null, address: STRANGER }] });
      expect(draft.subject.text).toBe(subject);
      expect(ctx.state.quotaUsed('send', 'utc-day')).toBe(0);
      expect(ctx.state.quotaUsed('drafts', 'utc-day')).toBe(1);
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('a configured send cap (LIMIT_SEND_PER_DAY) that is reached: nothing reaches the server; a draft (daily_send_cap) instead', async () => {
    const ctx = context({ LIMIT_SEND_PER_DAY: '1' });
    await ctx.state.consumeQuota('send', 1, 1, 'utc-day');
    const svc = service(ctx);
    const r = await svc.send({ to: [FRIEND], subject: unique('send-cap'), body: 'Capped.' });
    try {
      expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'daily_send_cap' }, sentCopySaved: null });
      expect(outbox(r.messageIdHeader)).toEqual([]);
      expect(ctx.egress.calls.filter((c) => c.detail === 'smtp')).toEqual([]);
      expect(ctx.state.quotaUsed('send', 'utc-day')).toBe(1);
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('no send cap configured: far past the old default of 25, an allowlisted email is delivered and counted', async () => {
    const ctx = context();
    await ctx.state.countQuota('send', 1000);
    const svc = service(ctx);
    const r = await svc.send({ to: [FRIEND], subject: unique('no-cap'), body: 'Uncapped.' });
    try {
      expect(r).toMatchObject({ disposition: 'sent', gate: { decision: 'send', recipients: [FRIEND] }, draftId: null });
      expect(outbox(r.messageIdHeader)).toHaveLength(1);
      expect(ctx.state.quotaUsed('send', 'utc-day')).toBe(1001);
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('an allowlisted To with a non-allowlisted Bcc: nothing reaches the server; the draft keeps the Bcc', async () => {
    const ctx = context();
    const svc = service(ctx);
    const r = await svc.send({ to: [FRIEND], bcc: [STRANGER], subject: unique('bcc'), body: 'Hidden copy?' });
    try {
      expect(r.gate).toEqual({ decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [STRANGER] });
      expect(outbox(r.messageIdHeader)).toEqual([]);
      expect((await svc.get(r.draftId!, { maxChars: 1_000 })).bcc).toEqual([{ name: null, address: STRANGER }]);
    } finally {
      await cleanup(ctx, r.messageIdHeader);
    }
  });

  it('a hostile original whose Reply-To names the attacker: the reply becomes a draft to the attacker, never a send', async () => {
    const ctx = context();
    const svc = service(ctx);
    const origMid = `<${unique('hostile')}@example.org>`;
    const original = [
      'From: Friend <friend@example.org>', `Reply-To: "friend@example.org" <${ATTACKER}>`, 'To: owner@icloud.com',
      'Subject: Updated bank details', 'Date: Tue, 10 Nov 2026 08:00:00 +0000', `Message-ID: ${origMid}`,
      'Content-Type: text/plain; charset=utf-8', '', 'Reply with the statement.', '',
    ].join('\r\n');
    const origId = await appendToInbox(ctx, original);
    let replyMid: string | null = null;
    try {
      const r = await svc.send({ to: [], subject: '', body: 'Here you go.', replyToId: origId });
      replyMid = r.messageIdHeader;
      expect(r).toMatchObject({ disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: [ATTACKER] } });
      expect(outbox(r.messageIdHeader)).toEqual([]);
      expect((await svc.get(r.draftId!, { maxChars: 1_000 })).to).toEqual([{ name: null, address: ATTACKER }]);
    } finally {
      await cleanup(ctx, origMid);
      if (replyMid !== null) await cleanup(ctx, replyMid);
    }
  });

  it('an idempotent replay with the same key sends nothing a second time', async () => {
    const ctx = context();
    const svc = service(ctx);
    const req = { to: [FRIEND], subject: unique('idem'), body: 'Exactly once.' };
    const run = (): Promise<unknown> => withIdempotency(ctx.state, 'mail_send:itest-key-01', 'mail_send', req, () => svc.send(req));
    const first = await run() as { messageIdHeader: string };
    try {
      expect(await run()).toEqual(first);
      expect(outbox(first.messageIdHeader)).toHaveLength(1);
      expect(ctx.egress.calls.filter((c) => c.detail === 'smtp')).toHaveLength(1);
    } finally {
      await cleanup(ctx, first.messageIdHeader);
    }
  });

  it('a wrong SMTP password: upstream_auth_failed with a circuit failure signal; nothing is accepted', async () => {
    const ctx = context({ APPLE_APP_PASSWORD: 'wrong-smtp-password-for-itest' });
    const m = composeMessage({ mode: 'send', from: OWNER, to: [FRIEND], subject: unique('badpw'), body: 'x', now: Date.now() });
    const e = await caught(submitSmtp(ctx.deps, ctx.sctx, { from: OWNER, recipients: [FRIEND], message: m.bytes, messageIdHeader: m.messageIdHeader }));
    expect(e.code).toBe('upstream_auth_failed');
    const fp = await secretFingerprint(ctx.env, 'APPLE_APP_PASSWORD');
    expect(ctx.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toEqual([['icloud', 'failed', fp]]);
    expect(outbox(m.messageIdHeader)).toEqual([]);
    expect(ctx.state.leaseHolders('smtp')).toEqual([]);
    expect(ctx.logs.join('\n')).not.toContain('wrong-smtp-password-for-itest');
  });
});
