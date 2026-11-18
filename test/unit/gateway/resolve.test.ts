// src/gateway/resolve.ts (D6b; GATEWAY-DESIGN §9.2, §9.4, §9.8; plan §2): selectors and id fields → targets, pure.
//  - SEC-80: a write naming an id of another account is refused with cross_account_reference; W1 (account required), W3
//    (unknown account, read-only, op off) — all from the function's arguments alone, so before idempotency, quota, lease
//    or egress (resolveCall takes no deps: there is nothing it could call).
//  - SEC-81: every selector, id and container reference is checked against the visible bindings; an unknown account and
//    an invisible one get IDENTICAL answers (same code, same detail, nothing else).
//  - SEC-97: a container reference is resolved against a listing (resolveContainerRef); a forged `f2.` id naming a
//    protected container that is not listed is not_found, and one that is listed resolves to its REAL role, on which the
//    caller applies the protected-role rules (Graph recoverableitemsdeletions/sentitems/drafts/outbox, IMAP "Sent
//    Messages", Gmail SENT/DRAFT).
import { describe, expect, it } from 'vitest';
import type { GatewayBinding } from '../../../src/config/schema';
import { encodeGmailMessageId, encodeM365MessageId, encodeMessageId, encodePathId } from '../../../src/core/ids';
import { BridgeError } from '../../../src/core/errors';
import type { VisibleBinding } from '../../../src/gateway/accounts';
import type { CategoryName, OpClass } from '../../../src/gateway/contract';
import { encodeGlobalId } from '../../../src/gateway/ids';
import { resolveCall, resolveContainerRef, type ContainerRef } from '../../../src/gateway/resolve';
import type { AnyToolSpec, IdField } from '../../../src/gateway/tools';
import { b64urlEncode } from '../../../src/core/crypto';
import { packMailboxLocal } from '../../../src/protocols/imap/local-id';

/** The connector of a mail binding of the fixture: Run 2 S2 decodes a mail id by the KIND of its account's mail binding. */
function connectorOf(account: string, category: CategoryName): string {
  if (category !== 'mail') return 'test';
  return account === 'm365' ? 'graph-mail' : account === 'gmail' ? 'gmail-mail' : 'icloud-mail';
}

function vb(account: string, category: CategoryName, o: { ops?: Partial<Record<OpClass, boolean>>; tags?: string[]; readOnly?: boolean; connector?: string } = {}): VisibleBinding {
  return Object.freeze({
    account, label: `Label ${account}`, tags: o.tags ?? ['personal'], address: null, category,
    binding: { connector: o.connector ?? connectorOf(account, category) } as unknown as GatewayBinding,
    ops: { read: true, write: true, send: true, ...o.ops }, readOnly: o.readOnly ?? false, draftOnly: false,
  });
}

function spec(o: { targeting: 'fanout' | 'byId' | 'account'; category?: CategoryName; op?: OpClass; idFields?: IdField[] }): AnyToolSpec {
  return {
    name: 'test_tool', title: 't', description: 'd', category: o.category ?? 'mail', op: o.op ?? (o.targeting === 'account' ? 'write' : 'read'),
    annotations: {}, write: o.targeting === 'account', input: null, idFields: o.idFields ?? [], outputIds: [], legacyFamilies: [],
    targeting: o.targeting, merge: { key: 'received', dir: 'desc', compare: 'instant' }, run: async () => null, page: async () => ({ items: [], next: null }),
  } as unknown as AnyToolSpec;
}

function caught(f: () => unknown): BridgeError {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a BridgeError');
}
const err = (e: BridgeError): { code: string; detail: unknown } => ({ code: e.code, detail: e.detail });

// The visible world: icloud (mail, calendar, contacts; tag personal), m365 (mail; tag work), gmail (mail; tags personal,
// school), cal2 (calendar only; tag family). `hidden` exists in the config but the grant cannot see it: it is simply not in
// the list, exactly like an account that does not exist.
const WORLD: readonly VisibleBinding[] = [
  vb('icloud', 'mail'), vb('icloud', 'calendar'), vb('icloud', 'contacts'),
  vb('m365', 'mail', { tags: ['work'], ops: { write: false, send: false } }),
  vb('gmail', 'mail', { tags: ['personal', 'school'], ops: { write: false, send: false } }),
  vb('cal2', 'calendar', { tags: ['family'] }),
];

const M1 = encodeMessageId('INBOX', 1712, 4411);
const MO1 = encodeM365MessageId('AAMkAGI2TG93AAA=');
const MG1 = encodeGmailMessageId('18c2f0a1b2');
const m2 = (account: string, legacy: string): string => encodeGlobalId('message', account, legacy);
const K1 = encodePathId('k1', '/123/calendars/home/');
const K1B = encodePathId('k1', '/9/calendars/team/');
const k2 = (account: string, legacy: string): string => encodeGlobalId('calendar', account, legacy);
/** A forged-looking second-format id of any account (built by hand, as an attacker would). */
const forged = (letter: string, account: string, local: string): string => `${letter}2.${account}.${b64urlEncode(local)}`;

const SEARCH = spec({ targeting: 'fanout', idFields: [{ path: 'folder', kind: 'folder', accepts: ['id', 'role', 'name'] }] });
const LIST_EVENTS = spec({ targeting: 'fanout', category: 'calendar', idFields: [{ path: 'calendarIds[]', kind: 'calendar' }] });
const GET = spec({ targeting: 'byId', idFields: [{ path: 'id', kind: 'message' }] });
const UPDATE = spec({ targeting: 'account', idFields: [{ path: 'ids[]', kind: 'message' }, { path: 'moveTo', kind: 'folder', accepts: ['id', 'role'] }] });
const DRAFT = spec({ targeting: 'account', op: 'send', idFields: [{ path: 'replyToId', kind: 'message' }] });

describe('fan-out targets (GATEWAY-DESIGN §9.2)', () => {
  it('no selector: every visible binding of the category with the op, in binding order', () => {
    expect(resolveCall(SEARCH, {}, WORLD, 8).targets.map((t) => t.account)).toEqual(['icloud', 'm365', 'gmail']);
    expect(resolveCall(LIST_EVENTS, {}, WORLD, 8).targets.map((t) => t.account)).toEqual(['icloud', 'cal2']);
  });

  it('accounts and tags intersect (tags: any of them)', () => {
    expect(resolveCall(SEARCH, { accounts: ['gmail', 'icloud'] }, WORLD, 8).targets.map((t) => t.account)).toEqual(['icloud', 'gmail']);
    expect(resolveCall(SEARCH, { tags: ['work', 'school'] }, WORLD, 8).targets.map((t) => t.account)).toEqual(['m365', 'gmail']);
    expect(resolveCall(SEARCH, { accounts: ['icloud', 'gmail'], tags: ['school'] }, WORLD, 8).targets.map((t) => t.account)).toEqual(['gmail']);
  });

  it('a binding with the op off is not a target', () => {
    const world = [vb('icloud', 'mail', { ops: { read: false } }), vb('m365', 'mail')];
    expect(resolveCall(SEARCH, {}, world, 8).targets.map((t) => t.account)).toEqual(['m365']);
  });

  it('nothing left → no_matching_accounts; more than the cap → too_many_targets with the hint', () => {
    expect(err(caught(() => resolveCall(SEARCH, { accounts: ['cal2'] }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { reason: 'no_matching_accounts' } });
    expect(err(caught(() => resolveCall(SEARCH, { tags: ['family'] }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { reason: 'no_matching_accounts' } });
    // Named accounts that are visible but all have the op off answer as a by-id call to them does (W3), not "nothing left".
    const off = [vb('icloud', 'mail', { ops: { read: false } }), vb('m365', 'mail', { ops: { read: false } }), vb('gmail', 'mail')];
    expect(err(caught(() => resolveCall(SEARCH, { accounts: ['m365'] }, off, 8)))).toEqual({ code: 'disabled', detail: { reason: 'op_disabled' } });
    expect(err(caught(() => resolveCall(SEARCH, { accounts: ['icloud', 'm365'] }, off, 8)))).toEqual({ code: 'disabled', detail: { reason: 'op_disabled' } });
    expect(resolveCall(SEARCH, { accounts: ['m365', 'gmail'] }, off, 8).targets.map((t) => t.account)).toEqual(['gmail']);
    expect(err(caught(() => resolveCall(SEARCH, { tags: ['work'] }, [vb('m365', 'mail', { tags: ['work'], ops: { read: false } })], 8)))).toEqual({ code: 'invalid_input', detail: { reason: 'no_matching_accounts' } });
    expect(err(caught(() => resolveCall(SEARCH, {}, WORLD, 2)))).toEqual({ code: 'invalid_input', detail: { reason: 'too_many_targets', hint: 'narrow with accounts or tags' } });
    expect(resolveCall(SEARCH, {}, WORLD, 3).targets).toHaveLength(3);
  });

  it('ids imply accounts: calendarIds of two accounts target exactly those, and each source gets only its own ids (legacy form)', () => {
    const r = resolveCall(LIST_EVENTS, { calendarIds: [k2('icloud', K1), k2('cal2', K1B)], limit: 5 }, WORLD, 8);
    expect(r.targets.map((t) => t.account)).toEqual(['icloud', 'cal2']);
    expect(r.input).toEqual({ calendarIds: [K1, K1B], limit: 5 });
    expect(r.perTarget.icloud).toEqual({ calendarIds: [K1], limit: 5 });
    expect(r.perTarget.cal2).toEqual({ calendarIds: [K1B], limit: 5 });
    const one = resolveCall(LIST_EVENTS, { calendarIds: [k2('cal2', K1B)] }, WORLD, 8);
    expect(one.targets.map((t) => t.account)).toEqual(['cal2']);
  });

  it('the selectors are removed from the input; cursor and every other field pass unchanged; the argument is not changed', () => {
    const input = Object.freeze({ accounts: Object.freeze(['icloud']), tags: Object.freeze(['personal']), cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA', query: 'x', limit: 3 });
    const r = resolveCall(SEARCH, input as unknown as Record<string, unknown>, WORLD, 8);
    expect(r.input).toEqual({ cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA', query: 'x', limit: 3 });
    expect(input).toEqual({ accounts: ['icloud'], tags: ['personal'], cursor: 'p2.AAAAAAAAAAAAAAAAAAAAAA', query: 'x', limit: 3 });
  });
});

describe('container fields become ContainerRefs (the entries resolve them in their own session)', () => {
  it('a role word → {role} for every target; an f2 id → {local} and selects its account; any other string → {name}, one target only', () => {
    expect(resolveCall(SEARCH, { folder: 'inbox' }, WORLD, 8).input.folder).toEqual({ role: 'inbox' });
    const sent = forged('f', 'm365', 'wk:sentitems');
    const r = resolveCall(SEARCH, { folder: sent }, WORLD, 8);
    expect(r.targets.map((t) => t.account)).toEqual(['m365']);
    expect(r.input.folder).toEqual({ local: 'wk:sentitems' });
    const icloudSent = `f2.icloud.${b64urlEncode(packMailboxLocal('Sent Messages')!)}`;
    expect(resolveCall(SEARCH, { folder: icloudSent }, WORLD, 8).input.folder).toEqual({ local: packMailboxLocal('Sent Messages') });
    expect(resolveCall(SEARCH, { folder: 'Receipts', accounts: ['icloud'] }, WORLD, 8).input.folder).toEqual({ name: 'Receipts' });
    expect(err(caught(() => resolveCall(SEARCH, { folder: 'Receipts' }, WORLD, 8))))
      .toEqual({ code: 'invalid_input', detail: { field: 'folder', reason: 'too_many_targets', hint: 'narrow with accounts or tags' } });
  });

  it('a field that does not accept names refuses a non-id, non-role string', () => {
    expect(err(caught(() => resolveCall(UPDATE, { account: 'icloud', ids: [m2('icloud', M1)], moveTo: 'Receipts' }, WORLD, 8))))
      .toEqual({ code: 'invalid_input', detail: { field: 'moveTo' } });
  });
});

describe('by id', () => {
  it('the id decides the account; the input carries the legacy id', () => {
    for (const [acct, legacy] of [['icloud', M1], ['m365', MO1], ['gmail', MG1]] as const) {
      const r = resolveCall(GET, { id: m2(acct, legacy) }, WORLD, 8);
      expect(r.targets.map((t) => t.account)).toEqual([acct]);
      expect(r.input).toEqual({ id: legacy });
    }
  });

  it('read op off → disabled{op_disabled}', () => {
    const world = [vb('icloud', 'mail', { ops: { read: false } })];
    expect(err(caught(() => resolveCall(GET, { id: m2('icloud', M1) }, world, 8)))).toEqual({ code: 'disabled', detail: { reason: 'op_disabled' } });
  });

  it('a malformed id is invalid_input{field}; a first-format id is stale_id{legacy_format}', () => {
    expect(err(caught(() => resolveCall(GET, { id: 'm2.icloud.!!!' }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'id' } });
    expect(err(caught(() => resolveCall(GET, { id: 'm2.icloud.QUJD' }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'id' } });
    expect(err(caught(() => resolveCall(GET, { id: M1 }, WORLD, 8))))
      .toEqual({ code: 'stale_id', detail: { field: 'id', reason: 'legacy_format', hint: 'Search again for current ids.' } });
    expect(err(caught(() => resolveCall(UPDATE, { account: 'icloud', ids: [m2('icloud', M1), M1] }, WORLD, 8))))
      .toEqual({ code: 'stale_id', detail: { field: 'ids', reason: 'legacy_format', hint: 'Search again for current ids.' } });
  });
});

describe('Run 2 S2: mail ids decode by the KIND of the account\'s mail binding, never by its name', () => {
  const kinds = (account: string, kind: 'icloud' | 'm365' | 'gmail'): (legacy: string) => string =>
    (legacy) => encodeGlobalId('message', account, legacy, (a) => (a === account ? kind : null));
  // Two Microsoft accounts and two Google ones, one of each named after the OTHER provider.
  const MANY: readonly VisibleBinding[] = [
    vb('icloud', 'mail'),
    vb('work', 'mail', { connector: 'graph-mail', tags: ['work'] }), vb('gmail', 'mail', { connector: 'graph-mail', tags: ['work'] }),
    vb('home', 'mail', { connector: 'gmail-mail' }), vb('m365', 'mail', { connector: 'gmail-mail' }),
  ];

  it('any number of accounts per provider: each id names its own account and carries its kind\'s legacy form', () => {
    for (const [acct, kind, legacy] of [['work', 'm365', MO1], ['gmail', 'm365', MO1], ['home', 'gmail', MG1], ['m365', 'gmail', MG1]] as const) {
      const r = resolveCall(GET, { id: kinds(acct, kind)(legacy) }, MANY, 8);
      expect(r.targets.map((t) => t.account), acct).toEqual([acct]);
      expect(r.input, acct).toEqual({ id: legacy });
    }
  });

  it('the name is never the kind: an id spelled for the provider the name suggests is invalid_input (or read as the kind\'s own)', () => {
    // `m365` is a Google account here: a Graph payload is not one of its ids.
    expect(err(caught(() => resolveCall(GET, { id: `m2.m365.${MO1.slice(4)}` }, MANY, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'id' } });
    // `gmail` is a Microsoft account here. A Gmail id (hex) is also a well-formed Graph id (any printable text of 1 to
    // 512 characters), so the payload is read as a MICROSOFT id of `gmail`: the legacy form handed on is mo1., never mg1.
    const r = resolveCall(GET, { id: `m2.gmail.${b64urlEncode(MG1.slice(4))}` }, MANY, 8);
    expect(r.targets.map((t) => t.account)).toEqual(['gmail']);
    expect(r.input).toEqual({ id: encodeM365MessageId(MG1.slice(4)) });
  });

  it('a write in a REST account takes only its own ids (W2) and a folder id of that account', () => {
    const own = kinds('work', 'm365')(MO1);
    const r = resolveCall(UPDATE, { account: 'work', ids: [own], moveTo: forged('f', 'work', 'wk:archive') }, MANY, 8);
    expect(r.targets.map((t) => t.account)).toEqual(['work']);
    expect(r.input).toEqual({ ids: [MO1], moveTo: { local: 'wk:archive' } });
    const other = kinds('gmail', 'm365')(MO1);
    expect(caught(() => resolveCall(UPDATE, { account: 'work', ids: [own, other] }, MANY, 8)).detail).toMatchObject({ field: 'ids', reason: 'cross_account_reference' });
  });

  it('a fan-out targets several REST accounts of each provider, in binding order', () => {
    const r = resolveCall(SEARCH, { accounts: ['work', 'gmail', 'home'] }, MANY, 8);
    expect(r.targets.map((t) => t.account)).toEqual(['work', 'gmail', 'home']);
  });
});

describe('writes: W1-W3 and SEC-80', () => {
  it('W1: account is required', () => {
    expect(err(caught(() => resolveCall(UPDATE, { ids: [m2('icloud', M1)] }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'account' } });
    expect(err(caught(() => resolveCall(UPDATE, { account: 5, ids: [] }, WORLD, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'account' } });
  });

  it('the target is the account\'s binding of the category; ids legacy; `account` removed from the input', () => {
    const r = resolveCall(UPDATE, { account: 'icloud', ids: [m2('icloud', M1)], moveTo: 'archive', idempotencyKey: 'k' }, WORLD, 8);
    expect(r.targets.map((t) => `${t.account}/${t.category}`)).toEqual(['icloud/mail']);
    expect(r.input).toEqual({ ids: [M1], moveTo: { role: 'archive' }, idempotencyKey: 'k' });
  });

  it('SEC-80: an id of another account is cross_account_reference, before anything else could run', () => {
    for (const other of [m2('m365', MO1), m2('gmail', MG1)]) {
      expect(err(caught(() => resolveCall(UPDATE, { account: 'icloud', ids: [m2('icloud', M1), other] }, WORLD, 8)))).toEqual({
        code: 'invalid_input', detail: { field: 'ids', reason: 'cross_account_reference', hint: expect.any(String) as unknown as string },
      });
    }
    expect(caught(() => resolveCall(DRAFT, { account: 'icloud', replyToId: m2('m365', MO1) }, WORLD, 8)).detail)
      .toMatchObject({ field: 'replyToId', reason: 'cross_account_reference' });
    expect(caught(() => resolveCall(UPDATE, { account: 'icloud', ids: [m2('icloud', M1)], moveTo: forged('f', 'm365', 'wk:drafts') }, WORLD, 8)).detail)
      .toMatchObject({ field: 'moveTo', reason: 'cross_account_reference' });
  });

  it('W3: read-only policy → disabled{read_only}; op off → disabled{op_disabled}; no binding of the category → unknown_account', () => {
    const world = [vb('icloud', 'mail', { readOnly: true, ops: { write: false, send: false } }), vb('m365', 'mail', { ops: { write: false } }), vb('cal2', 'calendar')];
    expect(err(caught(() => resolveCall(UPDATE, { account: 'icloud', ids: [] }, world, 8)))).toEqual({ code: 'disabled', detail: { reason: 'read_only' } });
    expect(err(caught(() => resolveCall(UPDATE, { account: 'm365', ids: [] }, world, 8)))).toEqual({ code: 'disabled', detail: { reason: 'op_disabled' } });
    expect(err(caught(() => resolveCall(UPDATE, { account: 'cal2', ids: [] }, world, 8)))).toEqual({ code: 'invalid_input', detail: { field: 'account', reason: 'unknown_account' } });
  });
});

describe('SEC-81: unknown and invisible accounts get identical answers', () => {
  // `hidden` is configured but not visible to this grant; `nosuch` is not configured at all. Neither is in WORLD.
  const pairs: readonly [string, (a: string) => [AnyToolSpec, Record<string, unknown>]][] = [
    ['accounts selector', (a) => [SEARCH, { accounts: ['icloud', a] }]],
    ['write account', (a) => [UPDATE, { account: a, ids: [] }]],
    ['by-id message id', (a) => [GET, { id: forged('m', a, 'SU5CT1g.1.2') }]],
    ['write id of another account', (a) => [UPDATE, { account: 'icloud', ids: [forged('m', a, 'SU5CT1g.1.2')] }]],
    ['fan-out calendar id', (a) => [LIST_EVENTS, { calendarIds: [forged('k', a, '/123/calendars/home/')] }]],
    ['container id', (a) => [SEARCH, { folder: forged('f', a, 'SU5CT1g') }]],
  ];
  it.each(pairs)('%s', (_label, make) => {
    const [s1, i1] = make('hidden');
    const [s2, i2] = make('nosuch');
    const a = caught(() => resolveCall(s1, i1, WORLD, 8));
    const b = caught(() => resolveCall(s2, i2, WORLD, 8));
    expect(err(a)).toEqual(err(b));
    expect(a.detail.reason).toBe('unknown_account');
    expect(JSON.stringify(a.detail)).not.toContain('hidden');
    expect(a.message).toBe(b.message);
  });
});

describe('resolveContainerRef (SEC-97)', () => {
  interface Entry { local: string; role: string | null; fullName: string }
  // A Graph listing as graph-mail presents it: role containers by well-known id; no recoverableitemsdeletions listed.
  const GRAPH: readonly Entry[] = [
    { local: 'wk:inbox', role: 'inbox', fullName: 'Inbox' }, { local: 'wk:sentitems', role: 'sent', fullName: 'Sent Items' },
    { local: 'wk:drafts', role: 'drafts', fullName: 'Drafts' }, { local: 'AAMkFolder1', role: null, fullName: 'Projects' },
  ];
  const IMAP: readonly Entry[] = [
    { local: packMailboxLocal('INBOX')!, role: 'inbox', fullName: 'INBOX' }, { local: packMailboxLocal('Sent Messages')!, role: 'sent', fullName: 'Sent Messages' },
    { local: packMailboxLocal('Receipts')!, role: null, fullName: 'Receipts' },
  ];
  const GMAIL: readonly Entry[] = [
    { local: 'INBOX', role: 'inbox', fullName: 'INBOX' }, { local: 'SENT', role: 'sent', fullName: 'SENT' }, { local: 'DRAFT', role: 'drafts', fullName: 'DRAFT' },
  ];
  const nf = (listing: readonly Entry[], ref: ContainerRef, field = 'moveTo'): unknown => err(caught(() => resolveContainerRef(listing, ref, field)));

  it('a forged id of a container that is not listed is not_found{field} (Graph recoverableitemsdeletions, outbox)', () => {
    for (const local of ['wk:recoverableitemsdeletions', 'recoverableitemsdeletions', 'wk:outbox', 'outbox']) {
      const ref = resolveCall(UPDATE, { account: 'm365', ids: [], moveTo: forged('f', 'm365', local) },
        [vb('m365', 'mail')], 8).input.moveTo as ContainerRef;
      expect(ref).toEqual({ local });
      expect(nf(GRAPH, ref)).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    }
  });

  it('a forged id of a listed protected container resolves to its REAL role (the caller then refuses it)', () => {
    expect(resolveContainerRef(GRAPH, { local: 'wk:sentitems' }, 'moveTo').role).toBe('sent');
    expect(resolveContainerRef(GRAPH, { local: 'wk:drafts' }, 'moveTo').role).toBe('drafts');
    expect(resolveContainerRef(IMAP, { local: packMailboxLocal('Sent Messages')! }, 'moveTo').role).toBe('sent');
    expect(resolveContainerRef(GMAIL, { local: 'SENT' }, 'moveTo').role).toBe('sent');
    expect(resolveContainerRef(GMAIL, { local: 'DRAFT' }, 'moveTo').role).toBe('drafts');
    // By name: the listed container, with its role (a name is never read as a role).
    expect(resolveContainerRef(IMAP, { name: 'Sent Messages' }, 'folder').role).toBe('sent');
    expect(resolveContainerRef(IMAP, { name: 'Receipts' }, 'folder').role).toBeNull();
  });

  it('roles, exact names and exact locals only; anything else is not_found{field}', () => {
    expect(resolveContainerRef(IMAP, { role: 'inbox' }, 'folder').fullName).toBe('INBOX');
    expect(nf(IMAP, { role: 'archive' }, 'folder')).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    expect(nf(IMAP, { name: 'receipts' }, 'folder')).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    expect(nf(IMAP, { local: 'UmVjZWlwdHM=' })).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(nf(IMAP, { local: 'x', role: 'inbox' } as unknown as ContainerRef)).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(nf(IMAP, {} as ContainerRef)).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(nf(IMAP, null as unknown as ContainerRef)).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(nf([], { role: 'inbox' })).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
  });
});
