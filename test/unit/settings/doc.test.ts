// The settings document module (Run 2, S2): canonical JSON, the change hash, secret refs, the summary text rule, the
// field rules and the fail-closed defaults.
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../../../src/core/crypto';
import {
  ALL_FAIL_CLOSED_VIEW, ALL_SECTION_NAMES, CODE_SETTINGS_VERSION, DEFAULT_SWITCHES, EMPTY_VIEW, FAIL_CLOSED, MAX_DOC_BYTES, MAX_SUMMARY, PANEL_SECRET_RE,
  PanelAccountZ, PanelAppZ, PanelPolicyZ, SECTION_BUDGETS, SECTION_MIN_READER, SECTION_NAMES, SETTINGS_PROBLEM_CODES, UNPRINTABLE_RE,
  canonicalJson, changeHash, emptyDoc, isMicrosoftAuthority, isPlainLabel, plainText, secretDigest, secretRefNames, secretRefOf, utf8Bytes,
} from '../../../src/settings/doc';

describe('S3 fix pass: section budgets (S-c) and the dropped-text problem code (A-4)', () => {
  it('web 96 KiB and mailFilter 64 KiB (out of the old web 160 KiB); the total stays the document limit', () => {
    const by = Object.fromEntries(SECTION_BUDGETS.map((g) => [g.group, g]));
    expect(SECTION_BUDGETS.map((g) => g.group)).toEqual(['settings', 'tools', 'web', 'mailFilter', 'providers']);
    expect(by.web!.bytes).toBe(96 * 1_024);
    expect(by.web!.sections).toEqual(['web']);
    expect(by.mailFilter!.bytes).toBe(64 * 1_024);
    expect(by.mailFilter!.sections).toEqual(['mailFilter']);
    expect(by.settings!.bytes).toBe(448 * 1_024);
    expect(by.tools!.bytes).toBe(320 * 1_024);
    expect(by.providers!.bytes).toBe(96 * 1_024);
    expect(by.providers!.sections).toEqual(['providers']);
    expect(SECTION_BUDGETS.reduce((n, g) => n + g.bytes, 0)).toBe(MAX_DOC_BYTES);
    expect(SECTION_BUDGETS.reduce((n, g) => n + g.bytes, 0)).toBe(1_024 * 1_024);
  });
  it('tool_text_dropped is a settings problem code', () => {
    expect(SETTINGS_PROBLEM_CODES).toContain('tool_text_dropped');
    expect(SETTINGS_PROBLEM_CODES).toContain('preset_dropped');
  });
  it('S5a: the providers section has its problem codes, and one for a secret that cannot be sealed', () => {
    for (const c of ['provider_invalid', 'provider_unknown', 'provider_duplicate', 'provider_account_dropped', 'provider_password_required',
      'provider_password_invalid', 'sealing_key_missing']) expect(SETTINGS_PROBLEM_CODES).toContain(c);
    expect(new Set(SETTINGS_PROBLEM_CODES).size).toBe(SETTINGS_PROBLEM_CODES.length);
  });
});

describe('canonical JSON', () => {
  it('sorts keys at every depth, keeps array order, drops undefined members, no whitespace', () => {
    expect(canonicalJson({ b: 1, a: { d: [3, 1, { z: 1, y: undefined, x: 'é' }], c: null } })).toBe('{"a":{"c":null,"d":[3,1,{"x":"é","z":1}]},"b":1}');
    expect(canonicalJson([undefined, 1])).toBe('[null,1]');
    expect(canonicalJson(Number.NaN)).toBe('null');
  });

  it('is equal for equal documents however their keys were inserted', () => {
    expect(canonicalJson({ v: 1, sections: { policy: { items: {}, minReader: 1 } } })).toBe(canonicalJson({ sections: { policy: { minReader: 1, items: {} } }, v: 1 }));
  });

  it('round-trips through JSON.parse to the same canonical text', () => {
    const d = { v: 1, sections: { apps: { minReader: 1, items: { ms: { label: 'Ü \u{1F600}', clientId: 'x' } } } } };
    const t = canonicalJson(d);
    expect(canonicalJson(JSON.parse(t))).toBe(t);
  });
});

describe('the change hash', () => {
  it('is a sha256 hex over the base, the next document and the secret digests, and changes with each of them', async () => {
    const doc = emptyDoc();
    const h = await changeHash(3, doc, {});
    expect(h).toMatch(/^[0-9a-f]{64}$/);
    expect(await changeHash(3, emptyDoc(), {})).toBe(h);
    expect(await changeHash(4, doc, {})).not.toBe(h);
    expect(await changeHash(3, { v: 1, sections: { icloud: { minReader: 1, items: { ...DEFAULT_SWITCHES } } } }, {})).not.toBe(h);
    const d1 = await secretDigest('first-secret-value');
    const d2 = await secretDigest('other-secret-value');
    expect(await changeHash(3, doc, { 'app:ms:000000000000': d1 })).not.toBe(await changeHash(3, doc, { 'app:ms:000000000000': d2 }));
  });

  it('never contains the secret: the digest is a domain-separated hash', async () => {
    const plain = 'planted-secret-Q7x';
    const d = await secretDigest(plain);
    expect(d).toMatch(/^[0-9a-f]{64}$/);
    expect(d).not.toBe(await sha256Hex(plain));
    expect(d).not.toContain(plain);
  });
});

describe('secret refs', () => {
  it('app:<appId>:<first 12 hex of sha256(clientId)>', async () => {
    const ref = await secretRefOf({ id: 'ms', clientId: 'client-id-1' });
    expect(ref).toBe(`app:ms:${(await sha256Hex('client-id-1')).slice(0, 12)}`);
    expect(secretRefNames(ref, 'ms')).toBe(true);
    expect(secretRefNames(ref, 'other')).toBe(false);
    expect(await secretRefOf({ id: 'ms', clientId: 'client-id-2' })).not.toBe(ref);
    // The Durable Object's secret-name pattern accepts it (C§28).
    expect(ref).toMatch(/^(app|tool|acct):[a-z0-9][a-z0-9:_.-]{0,94}$/);
  });

  it('panel secrets are 8..512 printable characters', () => {
    expect(PANEL_SECRET_RE.test('12345678')).toBe(true);
    expect(PANEL_SECRET_RE.test('1234567')).toBe(false);
    expect(PANEL_SECRET_RE.test('x'.repeat(513))).toBe(false);
    expect(PANEL_SECRET_RE.test('has space')).toBe(false);
    expect(PANEL_SECRET_RE.test('tab\there!')).toBe(false);
  });
});

describe('owner-typed text in summaries (the Durable Object refuses control and format characters, C§28)', () => {
  it('strips controls, format characters (zero-width joiners in emoji included), separators and lone surrogates', () => {
    const family = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}';
    const s = plainText(`a\u0000b\u200Bc\u202Ed\u2028e ${family}\uD800 f`);
    expect(UNPRINTABLE_RE.test(s)).toBe(false);
    expect(s).toBe('abcde \u{1F468}\u{1F469}\u{1F467} f');
  });

  it('truncates to the limit without splitting a surrogate pair, and is never empty', () => {
    expect(plainText('x'.repeat(2000)).length).toBe(MAX_SUMMARY);
    const t = plainText(`${'x'.repeat(1023)}\u{1F600}`);
    expect(t.length).toBe(1023);
    expect(UNPRINTABLE_RE.test(t)).toBe(false);
    expect(plainText('\u200B\u0000')).toBe('-');
    expect(plainText('', 10, 'Change settings')).toBe('Change sett'.slice(0, 10));
  });
});

describe('field rules', () => {
  it('labels: 1..60 plain characters, no surrounding space, nothing unprintable except the emoji joiner', () => {
    for (const ok of ['Work', 'Ü', 'x'.repeat(60), 'Family \u{1F600}', 'Family \u{1F468}\u200D\u{1F469}']) expect(isPlainLabel(ok), ok).toBe(true);
    for (const bad of ['', ' lead', 'trail ', 'x'.repeat(61), 'a\u202Eb', 'a\u200Bb', 'a\nb', 'a\u2028b', '\uD800', 5]) expect(isPlainLabel(bad), String(bad)).toBe(false);
  });

  it('Microsoft authorities: common, organizations, consumers, a tenant GUID or a domain', () => {
    for (const ok of ['common', 'organizations', 'consumers', '9188040d-6c67-4c5b-b112-36a304b66dad', 'contoso.example']) expect(isMicrosoftAuthority(ok), ok).toBe(true);
    for (const bad of ['', 'Common', 'contoso', '10.0.0.1', 'a/b', '9188040D-6C67-4C5B-B112-36A304B66DAD', 'x'.repeat(254)]) expect(isMicrosoftAuthority(bad), bad).toBe(false);
  });

  it('an app: Google always has the authority "google"; the secret ref names the app', async () => {
    const secretRef = await secretRefOf({ id: 'gg', clientId: 'cid' });
    expect(PanelAppZ.safeParse({ provider: 'google', label: 'G', clientId: 'cid', authority: 'google', secretRef }).success).toBe(true);
    expect(PanelAppZ.safeParse({ provider: 'google', label: 'G', clientId: 'cid', authority: 'common', secretRef }).success).toBe(false);
    expect(PanelAppZ.safeParse({ provider: 'microsoft', label: 'M', clientId: 'cid', authority: 'google', secretRef }).success).toBe(false);
    expect(PanelAppZ.safeParse({ provider: 'microsoft', label: 'M', clientId: 'c i d', authority: 'common', secretRef }).success).toBe(false);
    expect(PanelAppZ.safeParse({ provider: 'microsoft', label: 'M', clientId: 'cid', authority: 'common', secretRef, extra: 1 }).success).toBe(false);
  });

  it('an account: never `icloud`; normalized addresses; caps within each action maximum', () => {
    const a = { id: 'work', label: 'W', app: 'ms', ...DEFAULT_SWITCHES };
    expect(PanelAccountZ.safeParse(a).success).toBe(true);
    expect(PanelAccountZ.safeParse({ ...a, id: 'icloud' }).success).toBe(false);
    expect(PanelAccountZ.safeParse({ ...a, outboundAllowlist: ['Boss@Example.com'] }).success).toBe(false);
    expect(PanelAccountZ.safeParse({ ...a, outboundAllowlist: ['boss@example.com'] }).success).toBe(true);
    expect(PanelAccountZ.safeParse({ ...a, outboundAllowlist: ['boss@example.com', 'boss@example.com'] }).success).toBe(false);
    expect(PanelAccountZ.safeParse({ ...a, dailyCaps: { send: 500 } }).success).toBe(true);
    expect(PanelAccountZ.safeParse({ ...a, dailyCaps: { send: 501 } }).success).toBe(false);
    expect(PanelAccountZ.safeParse({ ...a, dailyCaps: { nope: 1 } }).success).toBe(false);
    expect(PanelAccountZ.safeParse({ ...a, loginHint: 'me@example.com' }).success).toBe(true);
    expect(PanelAccountZ.safeParse({ ...a, loginHint: 'not an address' }).success).toBe(false);
  });

  it('a policy: ≤ 200 addresses, calendar ids in the k1 form', () => {
    const p = { outboundAllowlist: [], dailyCaps: {}, writableSharedCalendars: ['k1.L2NhbC9hLw'] };
    expect(PanelPolicyZ.safeParse(p).success).toBe(true);
    expect(PanelPolicyZ.safeParse({ ...p, writableSharedCalendars: ['k2.icloud.AAAA'] }).success).toBe(false);
    expect(PanelPolicyZ.safeParse({ ...p, outboundAllowlist: Array.from({ length: 201 }, (_, i) => `a${i}@example.com`) }).success).toBe(false);
  });
});

describe('defaults', () => {
  it('a new account has everything on (owner decision)', () => {
    expect(DEFAULT_SWITCHES).toEqual({ enabled: true, ops: { read: true, write: true, send: true }, readOnly: false, draftOnly: false });
  });

  it('the fail-closed defaults: no apps, no accounts, iCloud read-only, allowlist nobody, every cap 0, no calendar', () => {
    expect(FAIL_CLOSED.apps).toEqual({});
    expect(FAIL_CLOSED.accounts).toEqual([]);
    expect(FAIL_CLOSED.icloud).toEqual({ enabled: true, ops: { read: true, write: false, send: false }, readOnly: true, draftOnly: true });
    expect(FAIL_CLOSED.policy).toEqual({ outboundAllowlist: [], writableSharedCalendars: [],
      dailyCaps: { send: 0, drafts: 0, 'mail-updates': 0, 'mail-trash': 0, 'calendar-writes': 0, 'contact-writes': 0, deletes: 0 } });
    // F1: a mail filter that cannot be applied (it replaces S3's marker `mailFilterPresent`); no section is no filter.
    expect(FAIL_CLOSED.mailFilter).toEqual({ state: 'unreadable', cause: 'section' });
    // S5a: no provider account, and iCloud uses the Worker secret.
    expect(FAIL_CLOSED.providers).toEqual({ accounts: [], icloudPassword: false, failClosed: true });
    expect(EMPTY_VIEW.providers).toBeNull();
    expect(ALL_FAIL_CLOSED_VIEW).toEqual(FAIL_CLOSED);
    expect(EMPTY_VIEW.mailFilter).toBeNull();
    expect('mailFilterPresent' in EMPTY_VIEW).toBe(false);
    expect(Object.isFrozen(FAIL_CLOSED.policy.dailyCaps)).toBe(true);
  });

  it('S2 writes and reads version 1 of the four sections', () => {
    expect(SECTION_NAMES).toEqual(['apps', 'accounts', 'icloud', 'policy']);
    expect(ALL_SECTION_NAMES).toEqual(['apps', 'accounts', 'icloud', 'policy', 'tools', 'mailFilter', 'web', 'providers', 'basics']);
    expect(SECTION_MIN_READER).toEqual({ apps: 1, accounts: 1, icloud: 1, policy: 1 });
    expect(CODE_SETTINGS_VERSION).toBe(1);
    expect(emptyDoc()).toEqual({ v: 1, sections: {} });
    expect(utf8Bytes('é\u{1F600}')).toBe(6);
  });
});
