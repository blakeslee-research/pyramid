// The order of the checks of the linked (work) mail entries, before the first request: the family switch, then the link,
// then the inputs, in this order, for every method of both providers, with no request and no egress (nothing is routed on
// the fake provider, so any request would show) and with exactly the storage calls named below. D6c: this was proved
// by the facade test (test/unit/linked/linked-facade.test.ts, deleted) with the operations mocked; here it is proved over
// the real entries (src/categories/mail/entry.ts) and the real operations, which the entries must not reach.
// Run 2 S2: the accounts `m365` and `gmail` are declared through stored settings (linked-fakes.ts restDeps) and served by
// their REST entries; the family switch is the provider family, which the deployment's CAP_MAIL_READ caps. A WRITE checks
// its op, every input and the account's policy before the sign-in is read (the last describe).
import { beforeEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodeGmailMessageId, encodeM365MessageId } from '../../../src/core/ids';
import type { MailService, ReadMailService } from '../../../src/core/services';
import { forgetAccessTokens } from '../../../src/gateway/oauth/access';
import type { PanelAccount } from '../../../src/settings/doc';
import { FakeLinked } from '../../fakes/fake-linked';
import type { TestDeps } from '../../fakes/test-deps';
import { defaultRestAccounts, linkRest, restAccount, restDeps, restEntry } from '../categories/mail/linked-fakes';

type Method = 'list' | 'search' | 'get' | 'attachment';
const METHODS: readonly Method[] = ['list', 'search', 'get', 'attachment'];

const GRAPH_ID = 'AAMkAGI2THVSAAA=';
const GMAIL_ID = '18c2f0a1b2c3d4e5';

interface Prov {
  readonly p: 'm365' | 'gmail';
  /** The deployment switch that caps the provider family (Run 2 S2: CAP_MAIL_READ for every mail account). */
  readonly cap: 'CAP_MAIL_READ';
  /** The other account's message id: refused here (invalid_input{id}). */
  readonly foreignId: string;
  readonly id: string;
}

const PROVS: readonly Prov[] = [
  { p: 'm365', cap: 'CAP_MAIL_READ', foreignId: encodeGmailMessageId(GMAIL_ID), id: encodeM365MessageId(GRAPH_ID) },
  { p: 'gmail', cap: 'CAP_MAIL_READ', foreignId: encodeM365MessageId(GRAPH_ID), id: encodeGmailMessageId(GMAIL_ID) },
];

beforeEach(() => forgetAccessTokens());

interface Bed { t: TestDeps; fake: FakeLinked; svc: MailService; before: number }

/**
 * The entry over a fake provider with nothing routed, signed in unless `link` is false; `before` is the storage call count
 * once seeded (the stored settings, the sealed client secrets and the sign-in are setup, not the method's).
 */
async function bed(v: Prov, o: { env?: Record<string, string>; link?: boolean; accounts?: PanelAccount[] } = {}): Promise<Bed> {
  const fake = new FakeLinked();
  const t = await restDeps({ env: o.env ?? {}, fetch: fake.fetch, ...(o.accounts !== undefined ? { accounts: o.accounts } : {}) });
  if (o.link !== false) await linkRest(t, fake, v.p);
  return { t, fake, svc: restEntry(t, v.p), before: t.state.calls.length };
}

interface Args { readonly id?: unknown; readonly index?: unknown; readonly maxChars?: unknown; readonly q?: unknown }
const SEARCH: Readonly<Record<string, unknown>> = { folder: 'inbox', limit: 5, includeSnippets: false };

function invoke(v: Prov, svc: ReadMailService, m: Method, a: Args = {}): Promise<unknown> {
  const id = (a.id ?? v.id) as string;
  const options = { maxChars: (a.maxChars ?? 4000) as number };
  switch (m) {
    case 'list': return svc.listFolders();
    case 'search': return svc.search((a.q ?? SEARCH) as Parameters<ReadMailService['search']>[0]);
    case 'get': return svc.get(id, options);
    default: return svc.getAttachment(id, (a.index ?? 0) as number, options);
  }
}

async function rejection(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}

/** The storage calls the method made (after the bed's own), as `method arg0`. */
const stateCalls = (b: Bed): string[] => b.t.state.calls.slice(b.before).map((c) => `${String(c.method)} ${String(c.args[0])}`);

/** Nothing reached the provider: no request (token or API) at the fake, nothing through the egress. */
function expectNoRequest(b: Bed): void {
  expect(b.fake.requests.map((r) => r.url.href)).toEqual([]);
  expect(b.t.egressCalls).toEqual([]);
}

describe.each(PROVS)('the $p entry: the steps before the first request, in order', (v) => {
  it('the family switch first: switched off, every method answers disabled with no storage call and no request', async () => {
    for (const m of METHODS) {
      const b = await bed(v, { env: { [v.cap]: 'false' } });
      // Inputs every later step would refuse: the switch answers before any of them.
      const e = await rejection(invoke(v, b.svc, m, { id: v.foreignId, index: 100, maxChars: 999, q: { limit: 0 } }));
      expect(e.code, m).toBe('disabled');
      expect(e.detail, m).toEqual({});
      expect(stateCalls(b), m).toEqual([]);
      expectNoRequest(b);
    }
  });

  it('then the link: with no link, every method answers account_not_linked before any input is read, after one link read', async () => {
    for (const m of METHODS) {
      const b = await bed(v, { link: false });
      const e = await rejection(invoke(v, b.svc, m, { id: v.foreignId, index: 100, maxChars: 999, q: { limit: 0 } }));
      expect(e.code, m).toBe('disabled');
      expect(e.detail.reason, m).toBe('account_not_linked');
      expect(stateCalls(b), m).toEqual([`linkGet ${v.p}`]);
      expectNoRequest(b);
    }
  });

  const cases: readonly [string, Method, Args, string][] = [
    ['get: the id before maxChars', 'get', { id: v.foreignId, maxChars: 999 }, 'id'],
    ['get: maxChars', 'get', { maxChars: 999 }, 'maxChars'],
    ['get: maxChars not an integer', 'get', { maxChars: '2000' }, 'maxChars'],
    ['attachment: the id before the index and maxChars', 'attachment', { id: 'mo1.!!!!', index: 100, maxChars: 999 }, 'id'],
    ['attachment: the index before maxChars', 'attachment', { index: 100, maxChars: 100_001 }, 'index'],
    ['attachment: a fractional index', 'attachment', { index: 1.5 }, 'index'],
    ['attachment: maxChars', 'attachment', { maxChars: 100_001 }, 'maxChars'],
    ['search: the query (limit)', 'search', { q: { folder: 'inbox', limit: 0, includeSnippets: false } }, 'limit'],
    ['search: the query (an unknown key before the cursor)', 'search', { q: { ...SEARCH, cursor: 'not a cursor!', extra: true } }, 'extra'],
  ];
  it.each(cases)('then the inputs: %s', async (_, m, a, field) => {
    const b = await bed(v);
    const e = await rejection(invoke(v, b.svc, m, a));
    expect(e.code).toBe('invalid_input');
    expect(e.detail.field).toBe(field);
    expect(stateCalls(b)).toEqual([`linkGet ${v.p}`]);
    expectNoRequest(b);
  });
});

describe.each(PROVS)('Run 2 S2: a $p write checks its op, its inputs and the policy before the sign-in is read', (v) => {
  const app = v.p === 'm365' ? 'ms' : 'google';
  const withSwitches = (over: Partial<PanelAccount>): PanelAccount[] => [
    ...defaultRestAccounts().filter((a) => a.id !== v.p), restAccount(v.p, app, over),
  ];
  const send = { to: ['friend@example.org'], subject: 's', body: 'b' };

  it('read-only switches: every write method is disabled{op_disabled}, with no storage call and no request', async () => {
    const b = await bed(v, { accounts: withSwitches({ ops: { read: true, write: false, send: false } }) });
    for (const run of [() => b.svc.update({ ids: [v.id], markRead: true }), () => b.svc.saveDraft(send), () => b.svc.send(send)]) {
      const e = await rejection(run());
      expect([e.code, e.detail.reason]).toEqual(['disabled', 'op_disabled']);
    }
    expect(stateCalls(b)).toEqual([]);
    expectNoRequest(b);
  });

  it('the account read-only: disabled{read_only}, with no storage call and no request', async () => {
    const b = await bed(v, { accounts: withSwitches({ readOnly: true }) });
    const e = await rejection(b.svc.update({ ids: [v.id], markRead: true }));
    expect([e.code, e.detail.reason]).toEqual(['disabled', 'read_only']);
    expect(stateCalls(b)).toEqual([]);
    expectNoRequest(b);
  });

  it('writes on: a foreign or malformed id, or a bad message, is invalid_input before the sign-in is read', async () => {
    const b = await bed(v, { accounts: withSwitches({}) });
    const cases: readonly [() => Promise<unknown>, string][] = [
      [() => b.svc.update({ ids: [v.foreignId], markRead: true }), 'ids'],
      [() => b.svc.update({ ids: ['m1.SU5CT1g.1700000000.42'], markRead: true }), 'ids'],
      [() => b.svc.update({ ids: [v.id] } as never), 'action'],
      [() => b.svc.saveDraft({ ...send, replyToId: v.foreignId }), 'replyToId'],
      [() => b.svc.send({ ...send, to: ['not an address'] }), 'to'],
      [() => b.svc.send({ ...send, to: [] }), 'to'],
    ];
    for (const [run, field] of cases) {
      const e = await rejection(run());
      expect([e.code, e.detail.field], field).toEqual(['invalid_input', field]);
    }
    expect(stateCalls(b)).toEqual([]);
    expectNoRequest(b);
  });

  it('writes on, valid input, not signed in: the sign-in read is the first storage call, and it answers account_not_linked', async () => {
    const b = await bed(v, { accounts: withSwitches({}), link: false });
    const e = await rejection(b.svc.update({ ids: [v.id], markRead: true }));
    expect(e.detail.reason).toBe('account_not_linked');
    expect(stateCalls(b)).toEqual([`linkGet ${v.p}`]);
    expectNoRequest(b);
  });
});
