// IMAP integration (DESIGN §10.4): the REAL ImapClient, session and MailService against Dovecot 2.4 in both profiles
// ('move': MOVE + UIDPLUS; 'nomove': UIDPLUS only). Requires the harness servers (test/integration/README.md).
// Seeded INBOX (owner@icloud.com): 1 Welcome (unseen) · 2 Grüße aus Köln (RFC 2047, hidden HTML) · 3 Quarterly report
// (\Flagged) · 4 Notes attached (notes.txt) · 5/6 a thread. Tests use unique subjects/Message-IDs and remove what they
// create (by Message-ID); `servers/start-local.sh --reset` restores the pristine seed.
import { randomUUID } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../src/core/secrets';
import { BridgeError } from '../../src/core/errors';
import { encodeMessageId } from '../../src/core/ids';
import type { MailEnvelope, MailService } from '../../src/core/services';
import { StreamReader, StreamWriter, type ByteTransport } from '../../src/core/transport';
import { IMAP_DEFAULTS, ImapClient, isImapAuthFailure } from '../../src/protocols/imap/client';
import { resolveRoles } from '../../src/protocols/imap/folders';
import { createIcloudMailEntry as createMailService } from '../../src/categories/mail/entry';
import { withImapSession } from '../../src/mail/session';
import { HIDDEN_MARKERS, HTML_ONLY_HIDDEN } from '../fixtures/mail/mime/messages';
import {
  createIntegrationContext, createProviderContext, loadEndpoints, PROVIDER_ACCOUNT, type Endpoints, type IntegrationContext,
} from './test-egress';

let ep: Endpoints;
beforeAll(() => {
  ep = loadEndpoints();   // throws with start instructions when the servers are down
});

const dec = new TextDecoder();
const U = String.fromCharCode(0xfc);
const SZ = String.fromCharCode(0xdf);
const O = String.fromCharCode(0xf6);
const GRUESSE_SUBJECT = `Gr${U}${SZ}e aus K${O}ln`;
const SEED = {
  welcome: { subject: 'Welcome to the harness', mid: '<welcome-001@itest.example.org>' },
  umlaut: { subject: GRUESSE_SUBJECT, mid: '<umlaut-002@itest.example.net>' },
  report: { subject: 'Quarterly report', mid: '<report-003@itest.example.com>' },
  notes: { subject: 'Notes attached', mid: '<attach-004@itest.example.org>' },
  root: { subject: 'Lunch on Friday?', mid: '<thread-root-005@icloud.com>' },
  reply: { subject: 'Re: Lunch on Friday?', mid: '<thread-reply-006@itest.example.org>' },
} as const;

/** A fresh context per test: its own state (leases, quotas, cache, circuit) and a fresh 60 s budget. */
function context(profile: 'move' | 'nomove' = 'move', env: Record<string, string> = {}): IntegrationContext {
  return createIntegrationContext({ endpoints: ep, imap: profile, env });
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

/** The id of a seeded INBOX message, found by subject and confirmed by its Message-ID. */
async function seedId(svc: MailService, seed: { subject: string; mid: string }): Promise<string> {
  const page = await svc.search({ folder: 'inbox', subject: seed.subject, limit: 50, includeSnippets: false });
  for (const m of page.items) {
    if ((await svc.get(m.id, { maxChars: 1_000 })).messageIdHeader === seed.mid) return m.id;
  }
  throw new Error(`seeded message ${seed.mid} not found (run servers/start-local.sh --reset?)`);
}

/** All pages of a search, following cursors. */
async function allPages(svc: MailService, q: Parameters<MailService['search']>[0]): Promise<MailEnvelope[]> {
  const out: MailEnvelope[] = [];
  let cursor: string | null = null;
  for (let i = 0; i < 100; i++) {
    const page = await svc.search(cursor === null ? q : { ...q, cursor });
    out.push(...page.items);
    cursor = page.nextCursor;
    if (cursor === null) return out;
  }
  throw new Error('too many pages');
}

/** A minimal raw IMAP session for test setup/cleanup only (STORE \Deleted + uid expunge of OUR test messages). */
class RawImap {
  private n = 0;
  private constructor(private readonly t: ByteTransport, private readonly r: StreamReader, private readonly w: StreamWriter) {}

  static async open(ctx: IntegrationContext, user = ep.accounts.owner.imapUser, password = ep.accounts.owner.password): Promise<RawImap> {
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

  async uidsByMessageId(folder: string, messageId: string): Promise<number[]> {
    await this.cmd(`SELECT "${folder}"`);
    const res = await this.cmd(`UID SEARCH HEADER Message-ID "${messageId}"`);
    const line = res.find((l) => l.startsWith('* SEARCH')) ?? '* SEARCH';
    return line.slice('* SEARCH'.length).trim().split(' ').filter((x) => x !== '').map(Number);
  }

  async flags(folder: string, uid: number): Promise<string> {
    await this.cmd(`EXAMINE "${folder}"`);
    const res = await this.cmd(`UID FETCH ${uid} (FLAGS)`);
    return res.find((l) => l.includes('FETCH')) ?? '';
  }

  /** Permanently removes our own test messages (by Message-ID) from `folder`; returns how many. */
  async purge(folder: string, messageId: string): Promise<number> {
    const uids = await this.uidsByMessageId(folder, messageId);
    if (uids.length > 0) {
      await this.cmd(`UID STORE ${uids.join(',')} +FLAGS.SILENT (\\Deleted)`);
      await this.cmd(`UID EXPUNGE ${uids.join(',')}`);
    }
    return uids.length;
  }

  async close(): Promise<void> {
    try { await this.cmd('LOGOUT'); } catch { /* best effort */ }
    try { this.r.release(); } catch { /* bytes after BYE */ }
    this.w.release();
    await this.t.close();
  }
}

async function purgeEverywhere(ctx: IntegrationContext, messageId: string): Promise<void> {
  const raw = await RawImap.open(ctx);
  try {
    for (const folder of ['INBOX', 'Drafts', 'Archive', 'Deleted Messages', 'Sent Messages']) await raw.purge(folder, messageId);
  } finally {
    await raw.close();
  }
}

/** APPENDs a raw message to INBOX with the real ImapClient and returns its MessageId. */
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
describe('ImapClient against Dovecot (unmodified client, both profiles)', () => {
  it.each(['move', 'nomove'] as const)('%s: greeting, SASL-IR login, capabilities, LIST, STATUS, read-only EXAMINE', async (profile) => {
    const ctx = context(profile);
    const c = new ImapClient(await ctx.egress.openTcp('imap', 10_000), { ...IMAP_DEFAULTS, kind: 'write', commandTimeoutMs: 15_000 });
    try {
      await c.greeting();
      await c.login(ctx.credentials.imap.user, ctx.credentials.imap.password);
      expect(c.hasCapability('UIDPLUS')).toBe(true);
      expect(c.hasCapability('MOVE')).toBe(profile === 'move');
      const entries = await c.list();
      const names = entries.map((e) => e.name);
      for (const n of ['INBOX', 'Sent Messages', 'Deleted Messages', 'Drafts', 'Junk', 'Archive']) expect(names).toContain(n);
      // No seeded folder carries a SPECIAL-USE flag: roles resolve by name, as on iCloud without SPECIAL-USE.
      expect(resolveRoles(entries, {})).toEqual({ inbox: 'INBOX', sent: 'Sent Messages', drafts: 'Drafts', trash: 'Deleted Messages', junk: 'Junk', archive: 'Archive' });
      const st = await c.status('INBOX');
      expect(st.messages).toBeGreaterThanOrEqual(6);
      expect(st.uidValidity).toBeGreaterThan(0);
      const sel = await c.examine('INBOX');
      expect(sel).toMatchObject({ name: 'INBOX', mode: 'examine', uidValidity: st.uidValidity });
      await expect(c.storeFlags([1], '+', ['\\Seen'])).rejects.toMatchObject({ code: 'internal' });   // writes need SELECT
      await c.logout();
    } finally {
      await c.close();
    }
  });

  it('a wrong password is a tagged NO: upstream_auth_failed, the circuit failure signal', async () => {
    const ctx = context('move');
    const c = new ImapClient(await ctx.egress.openTcp('imap', 10_000), { ...IMAP_DEFAULTS, kind: 'read', commandTimeoutMs: 30_000 });
    try {
      await c.greeting();
      const e = await caught(c.login(ctx.credentials.imap.user, 'definitely-not-the-password'));
      expect(e.code).toBe('upstream_auth_failed');
      expect(isImapAuthFailure(e)).toBe(true);
    } finally {
      await c.close();
    }
  });
});

// =============================================================================================
describe('MailService over Dovecot: folders, search, read', () => {
  it('lists folders with roles resolved by name and fresh counts; caches the LIST; releases its lease', async () => {
    const ctx = context();
    const folders = await service(ctx).listFolders();
    const byName = new Map(folders.map((f) => [f.name, f]));
    expect(byName.get('INBOX')).toMatchObject({ role: 'inbox' });
    expect(byName.get('INBOX')!.messages).toBeGreaterThanOrEqual(6);
    expect(byName.get('INBOX')!.unseen).toBeGreaterThanOrEqual(1);
    expect(byName.get('Sent Messages')?.role).toBe('sent');
    expect(byName.get('Drafts')?.role).toBe('drafts');
    expect(byName.get('Deleted Messages')?.role).toBe('trash');
    expect(byName.get('Junk')).toMatchObject({ role: 'junk', unseen: 1 });
    expect(byName.get('Archive')?.role).toBe('archive');
    expect(await ctx.state.cacheGet('mail:folders')).not.toBeNull();
    expect(ctx.state.leaseHolders('imap')).toEqual([]);
    // One login, one unit of the per-minute login quota (asserted on the call: the window is wall-clock minutes).
    expect(ctx.state.calls.filter((c) => c.method === 'consumeQuota').map((c) => c.args)).toEqual([['imap-logins', 1, 20, 'minute']]);
  });

  it('searches with each criterion (Dovecot SEARCH semantics)', async () => {
    const svc = service(context());
    const subjects = async (q: Partial<Parameters<MailService['search']>[0]>): Promise<string[]> =>
      (await svc.search({ folder: 'inbox', limit: 50, includeSnippets: false, ...q })).items.map((m) => m.subject.text);
    const all = await svc.search({ folder: 'inbox', limit: 50, includeSnippets: true });
    const allSubjects = all.items.map((m) => m.subject.text);
    for (const s of Object.values(SEED)) expect(allSubjects).toContain(s.subject);
    const uids = all.items.map((m) => Number(m.id.split('.').at(-1)));
    expect(uids).toEqual([...uids].sort((a, b) => b - a));   // newest (highest UID) first
    const welcome = all.items.find((m) => m.subject.text === SEED.welcome.subject)!;
    expect(welcome.snippet?.text).toContain('Hello from the integration harness.');
    expect(welcome.from).toEqual([{ name: 'Friend Example', address: 'friend@example.org' }]);

    expect(await subjects({ from: 'juergen' })).toEqual([GRUESSE_SUBJECT]);
    expect(await subjects({ subject: `Gr${U}${SZ}e` })).toEqual([GRUESSE_SUBJECT]);   // CHARSET UTF-8 literal
    expect(await subjects({ text: 'quarterly report is flagged' })).toEqual([SEED.report.subject]);
    const toOwner = await subjects({ to: 'owner@icloud.com' });
    expect(toOwner).toContain(SEED.reply.subject);
    expect(toOwner).not.toContain(SEED.root.subject);   // the thread root went to the friend
    expect(await subjects({ since: '2026-10-03', before: '2026-10-05' })).toEqual([SEED.notes.subject, SEED.report.subject]);
    const unread = await subjects({ unreadOnly: true });
    expect(unread).toContain(SEED.welcome.subject);
    expect(unread).not.toContain(SEED.report.subject);
    const flagged = await subjects({ flaggedOnly: true });
    expect(flagged).toContain(SEED.report.subject);
    expect(flagged).not.toContain(SEED.welcome.subject);
    expect(await caught(svc.search({ folder: 'No Such Folder', limit: 5, includeSnippets: false }))).toMatchObject({ code: 'not_found', detail: { field: 'folder' } });
  });

  it('pages with cursors through the whole folder in the same order as one big page', async () => {
    const svc = service(context());
    const big = await svc.search({ folder: 'INBOX', limit: 50, includeSnippets: false });
    const paged = await allPages(svc, { folder: 'INBOX', limit: 2, includeSnippets: false });
    expect(paged.map((m) => m.id)).toEqual(big.items.map((m) => m.id));
  });

  it('reads every seeded message without setting \\Seen; the HTML part with hidden text is not used', async () => {
    const ctx = context();
    const svc = service(ctx);
    const welcome = await svc.get(await seedId(svc, SEED.welcome), { maxChars: 20_000 });
    expect(welcome).toMatchObject({ folder: 'INBOX', bodySource: 'text', flags: { seen: false }, attachments: [] });
    expect(welcome.body.text).toContain('Hello from the integration harness.');
    const umlaut = await svc.get(await seedId(svc, SEED.umlaut), { maxChars: 20_000 });
    expect(umlaut.subject.text).toBe(GRUESSE_SUBJECT);
    expect(umlaut.bodySource).toBe('text');
    expect(umlaut.body.text).toContain('Textversion');
    expect(umlaut.body.text).not.toContain('hidden text');
    expect(umlaut.from[0]!.address).toBe('juergen@example.net');
    expect((await svc.get(await seedId(svc, SEED.report), { maxChars: 20_000 })).flags).toMatchObject({ flagged: true, seen: true });
    const notes = await svc.get(await seedId(svc, SEED.notes), { maxChars: 20_000 });
    expect(notes).toMatchObject({ hasAttachments: true, attachmentsComplete: true });
    expect(notes.attachments).toEqual([expect.objectContaining({ index: 0, mimeType: 'text/plain', readable: true, filename: expect.objectContaining({ text: 'notes.txt' }) })]);
    const reply = await svc.get(await seedId(svc, SEED.reply), { maxChars: 20_000 });
    expect(reply).toMatchObject({ messageIdHeader: SEED.reply.mid, inReplyTo: SEED.root.mid, flags: { answered: true } });
    // Still unseen on the server after all those reads (BODY.PEEK / EXAMINE only).
    const raw = await RawImap.open(ctx);
    try {
      const [uid] = await raw.uidsByMessageId('INBOX', SEED.welcome.mid);
      expect(await raw.flags('INBOX', uid!)).not.toContain('\\Seen');
    } finally {
      await raw.close();
    }
  });

  it('drops hidden HTML content and reads the text attachment', async () => {
    const ctx = context();
    const svc = service(ctx);
    const mid = `<${unique('hidden')}@example.org>`;
    const raw = HTML_ONLY_HIDDEN.replace('Subject: newsletter', `Subject: ${unique('hidden')}\r\nMessage-ID: ${mid}`);
    const id = await appendToInbox(ctx, raw);
    try {
      const m = await svc.get(id, { maxChars: 20_000 });
      expect(m.bodySource).toBe('html');
      expect(m.body.text).toContain('Visible greeting.');
      for (const marker of HIDDEN_MARKERS) expect(m.body.text).not.toContain(marker);
      const att = await svc.getAttachment(await seedId(svc, SEED.notes), 0, { maxChars: 50_000 });
      expect(att).toMatchObject({ index: 0, mimeType: 'text/plain', text: { kind: 'untrusted' } });
      expect(att.text.text).toContain('These are the attached notes.\nSecond line of notes.');
    } finally {
      await purgeEverywhere(ctx, mid);
    }
  });
});

// =============================================================================================
describe('MailService over Dovecot: flags, move, trash, drafts', () => {
  it('flags and unflags, marks read and unread (restoring the seed)', async () => {
    const ctx = context();
    const svc = service(ctx);
    const id = await seedId(svc, SEED.welcome);
    expect((await svc.update({ ids: [id], flagged: true, markRead: true })).results).toEqual([{ id, ok: true, newId: null, error: null }]);
    expect((await svc.get(id, { maxChars: 1_000 })).flags).toMatchObject({ flagged: true, seen: true });
    expect((await svc.update({ ids: [id], flagged: false, markRead: false })).results[0]!.ok).toBe(true);
    expect((await svc.get(id, { maxChars: 1_000 })).flags).toMatchObject({ flagged: false, seen: false });
    expect(ctx.state.quotaUsed('mail-updates', 'utc-day')).toBe(2);
  });

  it.each(['move', 'nomove'] as const)('%s: moves to Archive and trashes, with new ids that resolve; nothing is permanently deleted', async (profile) => {
    const ctx = context(profile);
    const svc = service(ctx);
    const subject = unique(`move-${profile}`);
    const draft = await svc.saveDraft({ to: ['friend@example.org'], subject, body: 'to be moved' });
    try {
      expect(draft.draftId).not.toBeNull();
      const moved = (await svc.update({ ids: [draft.draftId!], moveTo: 'Archive' })).results[0]!;
      expect(moved).toMatchObject({ ok: true, error: null });
      expect(moved.newId).not.toBeNull();
      const inArchive = await svc.get(moved.newId!, { maxChars: 1_000 });
      expect(inArchive).toMatchObject({ folder: 'Archive', messageIdHeader: draft.messageIdHeader });
      expect(inArchive.subject.text).toBe(subject);
      expect((await caught(svc.get(draft.draftId!, { maxChars: 1_000 }))).code).toBe('not_found');   // gone from Drafts
      const trashed = (await svc.update({ ids: [moved.newId!], trash: true })).results[0]!;
      expect(trashed.ok).toBe(true);
      const inTrash = await svc.get(trashed.newId!, { maxChars: 1_000 });
      expect(inTrash).toMatchObject({ folder: 'Deleted Messages', messageIdHeader: draft.messageIdHeader });   // trash = move
      // The move to Trash is counted in today's trash usage (no cap configured here); the move to Archive is not.
      expect(ctx.state.quotaUsed('mail-trash', 'utc-day')).toBe(1);
      // Trashing again from Trash is a no-op (no copy, no removal) and is not counted.
      expect((await svc.update({ ids: [trashed.newId!], trash: true })).results[0]).toMatchObject({ ok: true, newId: null });
      expect((await svc.get(trashed.newId!, { maxChars: 1_000 })).folder).toBe('Deleted Messages');
      expect(ctx.state.quotaUsed('mail-trash', 'utc-day')).toBe(1);
      expect(ctx.state.leaseHolders('imap')).toEqual([]);
    } finally {
      await purgeEverywhere(ctx, draft.messageIdHeader);
    }
  });

  it('past the daily trash cap the whole call is refused and nothing moves (LIMIT_MAIL_TRASH_PER_DAY)', async () => {
    const ctx = context('move', { LIMIT_MAIL_TRASH_PER_DAY: '1' });
    const svc = service(ctx);
    const a = await svc.saveDraft({ to: ['friend@example.org'], subject: unique('trash-cap-a'), body: 'a' });
    const b = await svc.saveDraft({ to: ['friend@example.org'], subject: unique('trash-cap-b'), body: 'b' });
    try {
      const e = await caught(svc.update({ ids: [a.draftId!, b.draftId!], trash: true }));
      expect(e).toMatchObject({ code: 'daily_cap_reached', detail: { limit: 1, reason: 'daily_trash_cap' } });
      // Both are still in Drafts, untouched.
      expect((await svc.get(a.draftId!, { maxChars: 1_000 })).folder).toBe('Drafts');
      expect((await svc.get(b.draftId!, { maxChars: 1_000 })).folder).toBe('Drafts');
      expect(ctx.state.quotaUsed('mail-trash', 'utc-day')).toBe(0);
      expect(ctx.state.leaseHolders('imap')).toEqual([]);
    } finally {
      await purgeEverywhere(ctx, a.messageIdHeader);
      await purgeEverywhere(ctx, b.messageIdHeader);
    }
  });

  it('with no trash cap configured, moves to Trash far past the old default of 50 still happen, and are counted', async () => {
    const ctx = context('move');
    const svc = service(ctx);
    await ctx.state.countQuota('mail-trash', 600);
    const a = await svc.saveDraft({ to: ['friend@example.org'], subject: unique('no-cap-a'), body: 'a' });
    const b = await svc.saveDraft({ to: ['friend@example.org'], subject: unique('no-cap-b'), body: 'b' });
    try {
      const r = await svc.update({ ids: [a.draftId!, b.draftId!], trash: true });
      expect(r.results.every((x) => x.ok)).toBe(true);
      for (const x of r.results) expect((await svc.get(x.newId!, { maxChars: 1_000 })).folder).toBe('Deleted Messages');
      expect(ctx.state.quotaUsed('mail-trash', 'utc-day')).toBe(602);
      expect(ctx.state.leaseHolders('imap')).toEqual([]);
    } finally {
      await purgeEverywhere(ctx, a.messageIdHeader);
      await purgeEverywhere(ctx, b.messageIdHeader);
    }
  });

  it('saves a draft that is visible in Drafts (\\Draft \\Seen, Bcc kept, From fixed, bare addresses), never via SMTP', async () => {
    const ctx = context();
    const svc = service(ctx);
    const subject = unique('draft');
    const d = await svc.saveDraft({ to: ['friend@example.org'], cc: ['owner@icloud.com'], bcc: ['stranger@example.net'], subject, body: 'Draft body' });
    try {
      expect(d.messageIdHeader).toMatch(/^<[0-9a-f-]{36}@icloud\.com>$/);
      const m = await svc.get(d.draftId!, { maxChars: 1_000 });
      expect(m).toMatchObject({ folder: 'Drafts', flags: { draft: true, seen: true }, messageIdHeader: d.messageIdHeader });
      expect(m.from).toEqual([{ name: null, address: 'owner@icloud.com' }]);
      expect(m.to).toEqual([{ name: null, address: 'friend@example.org' }]);
      expect(m.bcc).toEqual([{ name: null, address: 'stranger@example.net' }]);
      expect((await svc.search({ folder: 'drafts', subject, limit: 5, includeSnippets: false })).items).toHaveLength(1);
      expect(ctx.egress.calls.filter((c) => c.detail === 'smtp')).toEqual([]);
    } finally {
      await purgeEverywhere(ctx, d.messageIdHeader);
    }
  });
});

// =============================================================================================
describe('session behaviour against a real server', () => {
  it('a wrong app-specific password: upstream_auth_failed and a failure signal; the breaker then opens with no further connection', async () => {
    const ctx = context('move', { APPLE_APP_PASSWORD: 'wrong-app-password-for-itest' });
    const fp = await secretFingerprint(ctx.env, 'APPLE_APP_PASSWORD');
    // Two earlier failures with this credential (Dovecot delays each failed login, so only one real one here).
    await ctx.state.noteAppleAuth('imap', 'failed', fp);
    await ctx.state.noteAppleAuth('imap', 'failed', fp);
    const svc = service(ctx);
    const e = await caught(svc.listFolders());
    expect(e.code).toBe('upstream_auth_failed');
    expect(ctx.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args)).toContainEqual(['icloud', 'failed', fp]);
    expect(ctx.state.circuit.open).toBe(true);
    const connections = ctx.egress.calls.length;
    expect((await caught(svc.listFolders())).code).toBe('circuit_open');
    expect(ctx.egress.calls.length).toBe(connections);
    expect(ctx.logs.join('\n')).not.toContain('wrong-app-password-for-itest');
    expect(ctx.state.leaseHolders('imap')).toEqual([]);
  });

  it('withImapSession logs in once, logs out and releases its lease', async () => {
    const ctx = context('nomove');
    const caps = await withImapSession(ctx.deps, ctx.sctx, 'read', async (s) => [...(await s.imap.capability())]);
    expect(caps).toContain('UIDPLUS');
    expect(caps).not.toContain('MOVE');
    expect(ctx.state.leaseHolders('imap')).toEqual([]);
    expect(ctx.state.calls.filter((c) => c.method === 'noteAuthFor').map((c) => c.args.slice(0, 2))).toEqual([['icloud', 'ok']]);
  });
});

// S5a: the same servers as an account at another provider, so the GENERIC imap connector runs: the account's own login and
// sealed password, folder roles found by name (no seeded folder carries a SPECIAL-USE flag), and its own Sent copy.
describe('generic imap connector (an account at another provider) against Dovecot', () => {
  async function provider(): Promise<MailService> {
    const ctx = await createProviderContext({ endpoints: ep, mail: true });
    return createMailService(ctx.deps, ctx.sctx, PROVIDER_ACCOUNT);
  }

  it('finds every folder role by name, then searches and reads the inbox', async () => {
    const svc = await provider();
    const byRole = Object.fromEntries((await svc.listFolders()).filter((f) => f.role !== null).map((f) => [f.role, f.name]));
    expect(byRole).toMatchObject({ inbox: 'INBOX', sent: 'Sent Messages', trash: 'Deleted Messages', drafts: 'Drafts', junk: 'Junk', archive: 'Archive' });
    const id = await seedId(svc, SEED.welcome);
    expect((await svc.get(id, { maxChars: 1_000 })).subject.text).toBe(SEED.welcome.subject);
  });

  it('sends over STARTTLS as the account itself and files its own Sent copy', async () => {
    const svc = await provider();
    const subject = unique('provider-send');
    const r = await svc.send({ to: [ep.accounts.friend.address], subject, body: 'From another provider.' });
    try {
      expect(r).toMatchObject({ disposition: 'sent', draftId: null, sentCopySaved: true });
      const got = await svc.search({ folder: 'sent', subject, limit: 5, includeSnippets: false });
      expect(got.items.map((m) => m.subject.text)).toEqual([subject]);
      // The sink saw the account's own login, over TLS.
      const dir = ep.smtp.outboxDir;
      const file = readdirSync(dir).find((f) => f.endsWith('.eml') && readFileSync(join(dir, f), 'utf8').includes(r.messageIdHeader))!;
      const meta = JSON.parse(readFileSync(join(dir, file.replace(/\.eml$/, '.json')), 'utf8')) as Record<string, unknown>;
      expect(meta).toMatchObject({ authUser: ep.accounts.owner.imapUser, rcptTos: [ep.accounts.friend.address], tls: true });
    } finally {
      await purgeEverywhere(context(), r.messageIdHeader);
    }
  });
});
