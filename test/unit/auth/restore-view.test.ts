// The restore check page's view (S5b, R7): it is complete. For random pairs of valid documents every changed section has a part
// with lines, and every value that appears or disappears is on the rendered page, uncut; removed mail filter rules come first;
// and a view that cannot be built completely is refused. Documents are made by the restore's own code (restoredDoc), so every
// entry carries the references a real one has. Human values carry the marker `zz`.
import { describe, expect, it } from 'vitest';
import { problemText, restoreDiff } from '../../../src/auth/owner';
import { planPage, ruleSentence } from '../../../src/auth/pages';
import { PART_TITLES, RestoreViewError, restoreView, splitNeeds, type RestoreViewInput } from '../../../src/auth/restore-view';
import type { Env } from '../../../src/core/env';
import { htmlEscape } from '../../../src/core/http';
import { ALL_SECTION_NAMES, canonicalJson, emptyDoc, type PanelDoc, type SectionName } from '../../../src/settings/doc';
import { DEFAULT_FILTER_AI, type FilterRule } from '../../../src/settings/mail-filter-doc';
import { changedPathsOf, classifyChange, flattenDoc, partVerdicts } from '../../../src/settings/plan';
import { needsOf, restoredDoc } from '../../../src/settings/transfer';
import { validateDoc, type ValidatedDoc } from '../../../src/settings/validate';
import { testConfig, testEnv } from '../../fakes/test-deps';

const KEY = { LINKED_TOKEN_KEY: 'pk-9Xq2-Lm7R-v4Tz-8Wc3-Hn6B-d1Fg-5Js0-Ke' } as Partial<Env>;
const env = testEnv(KEY);
const cfg = testConfig(KEY);
/** A deployment without the Worker secret APPLE_APP_PASSWORD: everything the config file alone allows is off. */
const NO_PASSWORD = { ...KEY, APPLE_APP_PASSWORD: undefined } as Partial<Env>;
const noPwEnv = testEnv(NO_PASSWORD);
const noPwCfg = testConfig(NO_PASSWORD);
const CALENDARS = ['k1.L2NhbC9hLw', 'k1.L2NhbC9iLw'];
const EXPORTED = '2026-11-02T10:00:00.000Z';

/** A small seeded generator (mulberry32): a failing seed can be run again. */
function rng(seed: number): { pick: <T>(l: readonly T[]) => T; chance: (p?: number) => boolean; some: <T>(l: readonly T[]) => T[] } {
  let a = seed >>> 0;
  const next = (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    pick: (l) => l[Math.floor(next() * l.length)]!,
    chance: (p = 0.5) => next() < p,
    some: (l) => l.filter(() => next() < 0.5),
  };
}
type R = ReturnType<typeof rng>;

const ADDRESSES = ['zza@example.org', 'zzb@example.org', 'zzc@example.org', 'zzd@example.org'];
const RULES: readonly FilterRule[] = [
  { kind: 'address', value: 'zzrule-one@example.org', effect: 'block', field: 'from' },
  { kind: 'domain', value: 'zzrule-two.example.org', effect: 'block', field: 'any' },
  { kind: 'subject', value: 'zzword', effect: 'block' },
  { kind: 'address', value: 'zzrule-three@example.org', effect: 'allow', field: 'from' },
];
const WEB_IDS = ['w_aaaaaaaaaa', 'w_bbbbbbbbbb'] as const;

const switches = (r: R): Record<string, unknown> => ({
  enabled: r.chance(0.8), ops: { read: r.chance(0.8), write: r.chance(), send: r.chance() }, readOnly: r.chance(0.2), draftOnly: r.chance(0.2),
});
const caps = (r: R): Record<string, number> => (r.chance() ? { send: r.pick([3, 7, 11]) } : {});

function filterPolicy(r: R): Record<string, unknown> {
  return { mode: r.pick(['block', 'allow']), rules: r.some(RULES), categories: r.some(['financial', 'medical', 'security']), ai: r.chance() };
}

function providerEntry(r: R, n: number): Record<string, unknown> {
  const address = r.pick([`zzp${n}@example.org`, `zzq${n}@example.org`]);
  const host = r.pick(['zzmail.example.org', 'zzpost.example.org']);
  return {
    label: r.pick([`zz other ${n}`, `zz renamed ${n}`]), kind: 'standard', tag: r.pick(['personal', 'work']), address, aliases: r.some([`zzp${n}-alias@example.org`]),
    user: address, smtpUser: null, enabled: r.chance(0.8), readOnly: r.chance(0.2), draftOnly: r.chance(0.2),
    mail: {
      imapHost: `imap.${host}`, smtpHost: `smtp.${host}`, smtpPort: 465, ops: { read: true, write: r.chance(), send: r.chance() },
      folders: r.chance() ? { sent: r.pick(['zzSent', 'zzGesendet']) } : {}, serverSavesSent: r.chance(),
    },
    calendar: r.chance(0.6) ? {
      root: `https://dav.${host}/`, hosts: r.some([`p1.${host}`]), ops: { read: true, write: r.chance() }, shared: r.some(CALENDARS),
    } : null,
    contacts: r.chance(0.6) ? { root: `https://card.${host}/`, hosts: [], ops: { read: true, write: r.chance() }, book: r.pick([null, '/zzbook/', '/zzother/']) } : null,
    ...(r.chance(0.3) ? { outboundAllowlist: r.some(ADDRESSES) } : {}), ...(r.chance(0.3) ? { dailyCaps: { send: 5 } } : {}),
  };
}

function webEntry(r: R, n: number): Record<string, unknown> {
  return {
    name: `zz_place_${n}`, description: r.pick(['Looks up one zz place.', 'Finds one zz address.']), enabled: r.chance(0.7), effect: 'read',
    host: r.pick(['zza.example.com', 'zzb.example.com']), path: r.pick(['/zzv1/places', '/zzv2/places']),
    headers: r.chance() ? [{ name: 'x-zz-mode', value: r.pick(['zzfast', 'zzslow']) }] : [],
    ...webSend(r),
    auth: r.pick([{ kind: 'none' }, { kind: 'bearer' }, { kind: 'basic', username: 'zzuser' }, { kind: 'header', name: 'x-zz-key' }]),
    dailyLimit: r.pick([null, 100, 200]), perMinute: 10, maxChars: 8000,
  };
}

/** How one argument is sent: not at all, in the address, or in a body. */
function webSend(r: R): Record<string, unknown> {
  const arg = {
    key: 'term', description: r.pick(['zzwhat to find.', 'zzthe name to find.']), required: true,
    type: 'text', maxLength: r.pick([40, 50]), format: 'word',
  };
  return r.pick([
    { method: 'GET', query: [], body: null, args: [] },
    { method: 'GET', query: [{ name: 'q', value: '{term}' }], body: null, args: [arg] },
    { method: 'POST', query: [], body: { note: r.pick(['zznote-one', 'zznote-two']), q: '{term}' }, args: [arg] },
  ]);
}

function toolsEntry(r: R): Record<string, unknown> {
  const builtin: Record<string, unknown> = {};
  if (r.chance()) builtin.mail_search = { hidden: true };
  if (r.chance()) builtin.mail_get = { name: r.pick(['zz_read_mail', 'zz_open_mail']) };
  if (r.chance()) builtin.mail_send = { description: r.pick(['Sends one zz message.', 'Writes one zz message.']) };
  const presets = Object.fromEntries(r.some(['zz_quick', 'zz_plain']).map((n) => [n,
    { base: 'mail_send', description: r.pick(['A zz preset.', 'Another zz preset.']), fixed: {}, blocked: r.pick([['bcc'], ['cc'], ['bcc', 'cc']]) }]));
  return { builtin, presets };
}

function sectionsFor(r: R): Partial<Record<SectionName, unknown>> {
  const out: Partial<Record<SectionName, unknown>> = {};
  if (r.chance(0.7)) {
    out.apps = { google: { provider: 'google', label: r.pick(['zz app a', 'zz app b']), clientId: r.pick(['zzclient-1.apps.googleusercontent.com', 'zzclient-2.apps.googleusercontent.com']), authority: 'google' } };
    out.accounts = r.some(['work-a', 'work-b']).map((id) => ({
      id, label: r.pick([`zz ${id}`, `zz new ${id}`]), app: 'google', ...switches(r),
      ...(r.chance() ? { loginHint: r.pick(ADDRESSES) } : {}), ...(r.chance(0.4) ? { outboundAllowlist: r.some(ADDRESSES) } : {}),
      ...(r.chance(0.3) ? { dailyCaps: caps(r) } : {}),
    }));
  }
  if (r.chance()) out.icloud = switches(r);
  if (r.chance(0.7)) out.policy = { outboundAllowlist: r.some(ADDRESSES), dailyCaps: caps(r), writableSharedCalendars: r.some(CALENDARS) };
  if (r.chance(0.6)) out.tools = toolsEntry(r);
  if (r.chance(0.7)) {
    out.mailFilter = { defaults: filterPolicy(r), accounts: r.chance(0.4) ? { icloud: filterPolicy(r) } : {}, ai: { ...DEFAULT_FILTER_AI } };
  }
  if (r.chance(0.6)) {
    out.web = { tools: Object.fromEntries(r.some([0, 1]).map((n) => [WEB_IDS[n]!, webEntry(r, n)])), dailyCalls: r.pick([null, 50, 500]) };
  }
  if (r.chance(0.6)) {
    out.providers = { accounts: Object.fromEntries(r.some([1, 2]).map((n) => [`other-${n}`, providerEntry(r, n)])), icloudPassword: r.chance() };
  }
  if (r.chance(0.6)) {
    out.basics = {
      icloud: r.chance() ? { address: r.pick(['zzme@icloud.com', 'zzme-two@icloud.com']), mailUser: null, calendarUser: r.pick([null, 'zzcal@example.com']), aliases: r.some(['zzalias@example.com']) } : null,
      folders: r.chance() ? { sent: r.pick(['zzOwnSent', 'zzOtherSent']) } : null,
      connections: r.pick([null, 1, 3]), timeZone: r.pick([null, 'Europe/Berlin', 'Asia/Tokyo']),
      switches: r.chance() ? { 'mail.send': r.chance() } : {},
    };
  }
  return out;
}

async function docOf(sections: Partial<Record<SectionName, unknown>>): Promise<ValidatedDoc> {
  const doc = await restoredDoc({ exportedAt: EXPORTED, from: { hostname: 'bridge.test', revision: 1 }, covers: ALL_SECTION_NAMES, sections, mark: null }, emptyDoc());
  return validateDoc(doc);
}

function inputFor(cur: ValidatedDoc, next: ValidatedDoc, over: Partial<RestoreViewInput> = {}): RestoreViewInput {
  return {
    file: { exportedAt: EXPORTED, from: { hostname: 'bridge.test', revision: 4 }, covers: ALL_SECTION_NAMES },
    mark: 'own', cur, next, verdicts: partVerdicts(env, cfg, cur, next), needs: needsOf(next.view), stored: new Set(), links: [],
    ...restoreDiff(cfg, cur.doc ?? emptyDoc()), cfg, ...over,
  };
}

/** Every string in `v` that carries the marker. */
/** Every single setting that differs between two documents: objects are walked (the accounts by id), anything else is one. */
function leafDiffs(a: unknown, b: unknown, path: readonly string[] = []): { path: readonly string[]; value: unknown }[] {
  if (canonicalJson(a ?? null) === canonicalJson(b ?? null)) return [];
  const obj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
  if (obj(a) && obj(b)) return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => leafDiffs(a[k], b[k], [...path, k]));
  if (Array.isArray(a) && Array.isArray(b) && path.join('/') === 'sections/accounts/items') {
    return (a as { id: string }[]).flatMap((x) => {
      const y = (b as { id: string }[]).find((v) => v.id === x.id);
      return y === undefined ? [] : leafDiffs(x, y, [...path, x.id]);
    });
  }
  return [{ path, value: b }];
}

/** `doc` with the single setting of `leaf` changed. */
function withLeaf(doc: PanelDoc, leaf: { path: readonly string[]; value: unknown }): PanelDoc {
  const out = JSON.parse(JSON.stringify(doc)) as Record<string, any>;
  let at: any = out;
  for (const k of leaf.path.slice(0, -1)) at = Array.isArray(at) ? at.find((x: { id: string }) => x.id === k) : at[k];
  const last = leaf.path.at(-1)!;
  if (leaf.value === undefined) delete at[last];
  else at[last] = leaf.value;
  return out as unknown as PanelDoc;
}

/** The items of the sentence that sends the owner to a part's lines. */
const pointedAt = (view: ReturnType<typeof restoreView>): readonly string[] =>
  view.looser.find((w) => w.text.startsWith('These parts'))?.items ?? [];
/** The items of the red list that name a change. */
const namedItems = (view: ReturnType<typeof restoreView>): string[] =>
  view.looser.filter((w) => !w.text.startsWith('These parts')).flatMap((w) => w.items ?? []);

function marked(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (typeof v === 'string') {
    if (v.includes('zz')) out.add(v);
  } else if (typeof v === 'object' && v !== null) {
    for (const x of Object.values(v)) marked(x, out);
  }
  return out;
}

/** The check page as the owner would get it. */
function pageOf(view: ReturnType<typeof restoreView>): string {
  return planPage({
    now: 0, csrf: 'c', actionToken: 'a', sessionExpiresAt: 0, hostname: 'bridge.test', notice: null, section: 'settings', summary: 'Restore',
    direction: 'widen', hash: '0'.repeat(64), lines: [], fields: { edit: 'restore' }, secretAgain: false, stepUp: {}, message: null,
    back: '/owner/settings', restore: view, file: '{}',
  }, 'nonce');
}

/** Sections whose stored values are not what a line shows word for word (rules are checked on their own below). */
const WORDS: ReadonlySet<string> = new Set(['mailFilter']);
const SEEDS = 150;

describe('the restore view is complete', () => {
  it('shows every changed section, and every value that appears or disappears, for random pairs of documents', async () => {
    let checked = 0;
    for (let seed = 1; seed <= SEEDS; seed++) {
      const r = rng(seed);
      const cur = await docOf(sectionsFor(r));
      const next = await docOf(sectionsFor(r));
      expect(cur.problems, `seed ${seed} (cur)`).toEqual([]);
      expect(next.problems, `seed ${seed} (next)`).toEqual([]);
      const view = restoreView(inputFor(cur, next));
      const page = pageOf(view);
      const changed = changedPathsOf(flattenDoc(cur.doc ?? emptyDoc()), flattenDoc(next.doc ?? emptyDoc()));
      for (const path of changed) {
        const section = path.split('/')[0]!;
        const part = view.parts.find((p) => p.name === section);
        expect(part, `seed ${seed}: ${path} has no part`).toBeDefined();
        expect(part!.lines.length, `seed ${seed}: ${section} has no line`).toBeGreaterThan(0);
        expect(page).toContain(`data-part="${section}"`);
      }
      for (const part of view.parts) {
        // Each part carries the classifier's own verdict.
        expect(part.verdict, `seed ${seed}: ${part.name}`).toBe(partVerdicts(env, cfg, cur, next)[part.name as SectionName] === 'widen' ? 'widen' : 'narrow');
        if (WORDS.has(part.name)) continue;
        const itemsOf = (d: PanelDoc | null): unknown => (d?.sections as Record<string, { items?: unknown }> | undefined)?.[part.name]?.items;
        const a = marked(itemsOf(cur.doc));
        const b = marked(itemsOf(next.doc));
        for (const value of [...a, ...b]) {
          // A secret's name is never shown; a value on both sides need not be.
          if ((a.has(value) && b.has(value)) || /^(app|tool|acct):/.test(value)) continue;
          expect(page, `seed ${seed}: ${part.name} loses ${value}`).toContain(htmlEscape(value));
          checked++;
        }
      }
    }
    expect(checked).toBeGreaterThan(200);
  }, 30_000);

  it('every single setting that lets Claude do more is named or its part is pointed at, with and without a password', async () => {
    let widening = 0;
    for (let seed = 1; seed <= 60; seed++) {
      const r = rng(seed);
      const cur = await docOf(sectionsFor(r));
      const next = await docOf(sectionsFor(r));
      const [e, c] = seed % 2 === 0 ? [env, cfg] : [noPwEnv, noPwCfg];
      const view = restoreView(inputFor(cur, next, { ...restoreDiff(c, cur.doc!), cfg: c, verdicts: partVerdicts(e, c, cur, next) }));
      const pointed = pointedAt(view);
      for (const leaf of leafDiffs(cur.doc, next.doc)) {
        const one = validateDoc(withLeaf(cur.doc!, leaf));
        if (one.doc === null || one.problems.length > 0 || classifyChange(e, c, cur, one) !== 'widen') continue;
        const title = PART_TITLES[leaf.path[1] as SectionName];
        expect(pointed, `seed ${seed}: ${leaf.path.join('/')}`).toContain(title);
        widening++;
      }
    }
    expect(widening).toBeGreaterThan(100);
  }, 30_000);

  it('lists every removed block rule first, in full, under what gets looser', async () => {
    const policy = (rules: readonly FilterRule[]) => ({ defaults: { mode: 'block', rules, categories: [], ai: false }, accounts: {}, ai: { ...DEFAULT_FILTER_AI } });
    const cur = await docOf({ mailFilter: policy(RULES.slice(0, 3)), policy: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } });
    const next = await docOf({ policy: { outboundAllowlist: ['zza@example.org'], dailyCaps: {}, writableSharedCalendars: [] } });
    const view = restoreView(inputFor(cur, next));
    expect(view.looser[0]!.items).toEqual(RULES.slice(0, 3).map((x) => `All accounts without their own settings: ${ruleSentence({ kind: x.kind, value: x.value, effect: x.effect, field: 'field' in x ? x.field : null })}`));
    expect(view.looser.some((w) => (w.items ?? []).some((i) => i.includes('zza@example.org')))).toBe(true);
    expect(view.parts[0]!.name).toBe('mailFilter');
    expect(view.parts[0]!.verdict).toBe('widen');
  });

  it('cuts no value, however long', async () => {
    const long = `zz${'x'.repeat(220)}-end`;
    const app = (clientId: string) => ({ apps: { google: { provider: 'google', label: 'zz app', clientId, authority: 'google' } } });
    const view = restoreView(inputFor(await docOf(app(`${long}-1`)), await docOf(app(`${long}-2`))));
    const page = pageOf(view);
    expect(page).toContain(`${long}-1`);
    expect(page).toContain(`${long}-2`);
  });

  it('a part the classifier calls looser is named under what gets looser', async () => {
    const cur = await docOf({});
    const next = await docOf({ policy: { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: [] } });
    const view = restoreView(inputFor(cur, next, { verdicts: { policy: 'widen' } }));
    expect(view.looser.length).toBeGreaterThan(0);
  });

  it('says what the file does not speak for', async () => {
    const d = await docOf({});
    const view = restoreView(inputFor(d, await docOf({ icloud: switches(rng(3)) }), {
      file: { exportedAt: 'not a time', from: { hostname: '<b>', revision: -1 }, covers: ['icloud'] },
    }));
    expect(view.made).toEqual({ at: null, hostname: null, revision: null });
    expect(view.kept).toContain('Mail filter');
    expect(view.kept).not.toContain('iCloud switches');
  });
});

describe('a view that cannot be complete is refused', () => {
  const change = async (): Promise<[ValidatedDoc, ValidatedDoc]> => [
    await docOf({}), await docOf({ policy: { outboundAllowlist: ['zza@example.org'], dailyCaps: {}, writableSharedCalendars: [] } }),
  ];

  it('without the stored secret names or the sign-ins', async () => {
    const [cur, next] = await change();
    expect(() => restoreView(inputFor(cur, next, { stored: null }))).toThrow(RestoreViewError);
    const withAccount = await docOf({
      apps: { google: { provider: 'google', label: 'zz app', clientId: 'zz.apps.googleusercontent.com', authority: 'google' } },
      accounts: [{ id: 'work-a', label: 'zz work', app: 'google', ...switches(rng(1)) }],
    });
    expect(() => restoreView(inputFor(cur, withAccount, { links: null }))).toThrow(RestoreViewError);
  });

  it('when a setting that would arrive cannot be put into words', async () => {
    const [cur, next] = await change();
    expect(() => restoreView(inputFor(cur, next, { shownPath: () => false }))).toThrow(RestoreViewError);
  });

  it('when a changed section has no verdict', async () => {
    const [cur, next] = await change();
    expect(() => restoreView(inputFor(cur, next, { verdicts: {} }))).toThrow(RestoreViewError);
  });

  it('when something outside the known sections changes', async () => {
    const [cur, next] = await change();
    const odd = { ...next, doc: { ...next.doc!, sections: { ...next.doc!.sections, later: { minReader: 1, items: {} } } } as unknown as PanelDoc };
    expect(() => restoreView(inputFor(cur, odd))).toThrow(RestoreViewError);
  });

  it('but a setting that only disappears is counted, not hidden', async () => {
    const [cur, next] = await change();
    const view = restoreView(inputFor(next, cur, { shownPath: () => false }));
    expect(view.parts.flatMap((p) => p.lines).some((l) => l.what.includes('cannot show'))).toBe(true);
  });
});

describe('what has to be typed again', () => {
  it('splits by the names of the stored secrets', async () => {
    const d = await docOf({ providers: { accounts: { 'other-1': providerEntry(rng(5), 1) }, icloudPassword: true } });
    const needs = needsOf(d.view);
    const all = splitNeeds(d.view, needs, new Set(), [])!;
    expect(all.usesStored).toEqual([]);
    expect(all.needs.map((n) => n.href).sort()).toEqual(['/owner/account?id=icloud', '/owner/provider-account?id=other-1']);
    const stored = new Set(needs.flatMap((n) => (n.ref === null ? [] : [n.ref])));
    const none = splitNeeds(d.view, needs, stored, [])!;
    expect(none.needs).toEqual([]);
    expect(none.usesStored).toHaveLength(2);
    expect(canonicalJson(none)).not.toContain('acct:');
  });
});

// ----- the findings of the S5b review -----

const ALL_ON = { enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false };
const app = (over: Record<string, unknown> = {}) => ({ provider: 'google', label: 'zz app', clientId: 'zz.apps.googleusercontent.com', authority: 'google', ...over });
const account = (id: string, label: string, over: Record<string, unknown> = {}) => ({ id, label, app: 'google', ...ALL_ON, ...over });
const BOX = {
  label: 'zz box', kind: 'standard', tag: 'personal', address: 'zzbox@example.org', aliases: [], user: 'zzbox@example.org', smtpUser: null,
  enabled: false, readOnly: false, draftOnly: false,
  mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465, ops: { read: true, write: true, send: true }, folders: { sent: 'zzSent' }, serverSavesSent: false },
  calendar: null, contacts: { root: 'https://card.example.org/', hosts: [], ops: { read: true, write: false }, book: null },
};
const TOOL = {
  name: 'zz_place', description: 'Looks up one zz place.', enabled: true, effect: 'change', method: 'POST', host: 'zza.example.com', path: '/zzv1',
  query: [], headers: [], body: { note: 'zznote' }, args: [], auth: { kind: 'none' }, dailyLimit: 100, perMinute: 10, maxChars: 8000,
};
const BASICS = { icloud: null, folders: { junk: 'zzJunk' }, connections: 1, timeZone: null, switches: {} };

/** restoreView of `a` → `b` (both covered in full) under `c`. */
async function viewOf(a: Partial<Record<SectionName, unknown>>, b: Partial<Record<SectionName, unknown>>, o: { e?: Env; c?: typeof cfg; stored?: 'all' } = {}) {
  const cur = await docOf(a);
  const next = await docOf(b);
  expect(cur.problems).toEqual([]);
  expect(next.problems).toEqual([]);
  const c = o.c ?? cfg;
  const stored = new Set(o.stored === 'all' ? needsOf(cur.view).flatMap((n) => (n.ref === null ? [] : [n.ref])) : []);
  return restoreView(inputFor(cur, next, { ...restoreDiff(c, cur.doc!), cfg: c, verdicts: partVerdicts(o.e ?? env, c, cur, next), stored }));
}
const linesOfView = (view: ReturnType<typeof restoreView>) => view.parts.flatMap((p) => p.lines);

describe('what an iCloud section that is not there means', () => {
  it('everything on, also without the Worker password: the switch that returns is named as looser, none as switched off', async () => {
    const view = await viewOf({ icloud: { ...ALL_ON, ops: { read: true, write: true, send: false } } }, {}, { e: noPwEnv, c: noPwCfg });
    expect(namedItems(view)).toContain('iCloud, send: on');
    expect(namedItems(view).filter((i) => i.startsWith('iCloud,'))).toEqual(['iCloud, send: on']);
    expect(view.tighter.flatMap((w) => w.items ?? []).filter((i) => i.startsWith('iCloud'))).toEqual([]);
    expect(linesOfView(view)).toEqual([{ what: 'iCloud: send', before: 'off', after: 'on' }]);
  });
});

describe('a mail filter that cannot be read now', () => {
  const unreadable = (): ValidatedDoc => validateDoc({ v: 1, sections: { mailFilter: { minReader: 2, items: {} } } } as unknown as PanelDoc);

  it('says so when no filter at all comes of the restore, and only then', async () => {
    const cur = unreadable();
    const none = namedItems(restoreView(inputFor(cur, await docOf({}))));
    expect(none).toContain('The mail filter cannot be read now, so Claude reads no mail. After the restore Claude reads mail again, with no filter at all.');
    const filtered = await docOf({ mailFilter: { defaults: { mode: 'block', rules: [RULES[0]], categories: [], ai: false }, accounts: {}, ai: { ...DEFAULT_FILTER_AI } } });
    expect(namedItems(restoreView(inputFor(cur, filtered))).join()).toContain('After the restore Claude reads mail again.');
    expect(namedItems(restoreView(inputFor(cur, filtered))).join()).not.toContain('no filter at all');
  });

  it('a file that would drop what cannot be read is refused in words', () => {
    expect(problemText({ code: 'restore_invalid', field: 'covers', reason: 'not_all_covered' })).toContain('speaks for every part of the settings');
  });
});

describe('one named change does not stand for the others of its part', () => {
  const before: Partial<Record<SectionName, unknown>> = {
    apps: { google: app() }, accounts: [account('work-a', 'zz work', { enabled: false, loginHint: 'zzold@example.org' })],
    tools: { builtin: { mail_search: { hidden: true } }, presets: { zz_quick: { base: 'mail_send', description: 'A zz preset.', fixed: {}, blocked: ['bcc'] } } },
    providers: { accounts: { box: BOX }, icloudPassword: false }, basics: BASICS,
  };
  const after: Partial<Record<SectionName, unknown>> = {
    apps: { google: app() },
    // Switched on (named) beside a changed hint.
    accounts: [account('work-a', 'zz work', { loginHint: 'zznew@example.org' })],
    // A tool shown again (named) beside new texts.
    tools: {
      builtin: { mail_get: { name: 'zz_read_mail' }, mail_send: { description: 'Writes one zz message.' } },
      presets: {
        zz_quick: { base: 'mail_send', description: 'Another zz preset.', fixed: {}, blocked: ['bcc'] },
        zz_plain: { base: 'mail_send', description: 'A plain zz preset.', fixed: {}, blocked: ['bcc'] },
      },
    },
    providers: {
      accounts: {
        box: {
          ...BOX, enabled: true, tag: 'work', mail: { ...BOX.mail, folders: { junk: 'zzBoxJunk' }, serverSavesSent: true },
          contacts: { ...BOX.contacts, book: '/zzbook/' },
        },
      },
      icloudPassword: false,
    },
    basics: { ...BASICS, folders: { junk: 'zzOther' }, connections: 3, switches: { 'mail.send': true } },
  };

  it('names tool texts, presets, hints, folders, address books, tags and connections, and points at every part that gets looser', async () => {
    const view = await viewOf(before, after);
    expect(namedItems(view)).toEqual(expect.arrayContaining([
      'mail_search',
      'Tool mail_get: Claude sees it under the new name zz_read_mail',
      'Tool mail_send: a new description',
      'Changed preset zz_quick (of mail_send)',
      'New preset zz_plain (of mail_send)',
      '“zz work” (work-a): sign-in address hint: zzold@example.org → zznew@example.org',
      '“zz box” (box): personal or work: personal → work',
      '“zz box” (box): folder for junk: found by itself → zzBoxJunk',
      '“zz box” (box): folder for sent: zzSent → found by itself',
      '“zz box” (box): the server saves sent mail itself: on',
      '“zz box” (box): address book: found by itself → /zzbook/',
      'iCloud folder for junk: zzJunk → zzOther',
      'iCloud mail connections at once: 1 → 3',
    ]));
    const widened = view.parts.filter((p) => p.verdict === 'widen').map((p) => p.title);
    expect(widened).toEqual(expect.arrayContaining([PART_TITLES.accounts, PART_TITLES.providers, PART_TITLES.tools, PART_TITLES.basics]));
    expect(pointedAt(view)).toEqual(widened);
  });
});

describe('a value reads as what it is', () => {
  it('names every account with its id, so two equal-looking labels differ', async () => {
    const view = await viewOf({ apps: { google: app() } }, { apps: { google: app() }, accounts: [account('work-1', 'Work'), account('work-2', 'Work\u200d')] });
    expect(namedItems(view)).toEqual(expect.arrayContaining([
      '“Work” (work-1): signs in through “zz app” (google)', '“Work\\u{200d}” (work-2): signs in through “zz app” (google)',
    ]));
    expect(view.needs.map((n) => n.text)).toContain('Not signed in: “Work” (work-1)');
    expect(linesOfView(view).map((l) => l.what)).toEqual(expect.arrayContaining(['Account “Work” (work-1): name', 'Account “Work\\u{200d}” (work-2): name']));
  });

  it('writes out invisible and direction-changing characters', async () => {
    const view = await viewOf({}, { web: { tools: { [WEB_IDS[0]]: { ...TOOL, body: { note: 'pay \u202eeno\u200d to' } } }, dailyCalls: 50 } });
    const page = pageOf(view);
    expect(page).toContain('\\u{202e}');
    expect(page).toContain('\\u{200d}');
    expect(page).not.toContain('\u202e');
    expect(page).not.toContain('\u200d');
  });

  it('keeps long list entries apart and cuts no user name of a web tool', async () => {
    const long = (n: number): string => `zz@${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.dddddddd-${n}.example.org`;
    const list = (l: string[]) => ({ policy: { outboundAllowlist: l, dailyCaps: {}, writableSharedCalendars: [] } });
    const view = await viewOf(list([long(1)]), list([long(1), long(2)]));
    expect(linesOfView(view)).toEqual([{ what: 'Send allowlist', before: null, after: long(2) }]);
    const web = (end: string) => ({ web: { tools: { [WEB_IDS[0]]: { ...TOOL, auth: { kind: 'basic', username: `zz${'u'.repeat(220)}${end}` } } }, dailyCalls: 50 } });
    const lines = linesOfView(await viewOf(web('-one'), web('-two'), { stored: 'all' }));
    expect(lines.map((l) => [l.before?.slice(-4), l.after?.slice(-4)])).toContainEqual(['-one', '-two']);
  });
});

describe('what the restore says about secrets', () => {
  it('a stored client secret does not serve another provider: it is typed again', async () => {
    const google = { apps: { main: app() } };
    const microsoft = { apps: { main: app({ provider: 'microsoft', authority: 'common' }) } };
    const same = await viewOf(google, { apps: { main: app({ label: 'zz renamed' }) } }, { stored: 'all' });
    expect(same.usesStored).toEqual(['The stored client secret of the provider app “zz renamed” (main)']);
    const other = await viewOf(google, microsoft, { stored: 'all' });
    expect(other.usesStored).toEqual([]);
    expect(other.needs.map((n) => n.text)).toEqual([
      'Client secret needed for the provider app “zz app” (main): its provider changes, so the stored one cannot be used. Type it on the Provider apps page (“Still needed” does not list it).',
    ]);
  });

  it('says that iCloud stops working when the panel password goes and the deployment has none', async () => {
    const panel = { providers: { accounts: {}, icloudPassword: true } };
    const file = { providers: { accounts: {}, icloudPassword: false } };
    const without = await viewOf(panel, file, { e: noPwEnv, c: noPwCfg });
    expect(namedItems(without)).toContain('iCloud stops working: the password stored on this panel is no longer used, and the deployment has no secret APPLE_APP_PASSWORD');
    expect(without.needs.map((n) => n.text)).toEqual(['iCloud needs its app-specific password']);
    const withOne = await viewOf(panel, file);
    expect(namedItems(withOne)).toContain('iCloud signs in with the deployment’s secret APPLE_APP_PASSWORD again');
    expect(withOne.needs).toEqual([]);
  });
});
