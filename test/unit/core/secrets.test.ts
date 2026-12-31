// The secrets broker (GATEWAY-DESIGN §6.6, P4b): every accessor, the closed name sets, missing / empty / non-string
// secrets (each must behave exactly as the call site did before the broker), the pinned credential fingerprint, and
// that nothing a function throws or logs carries a secret value. S2: the OAuth client secrets left the closed set; they
// are panel secrets now (sealPanelSecret / appClientSecret, pinned at the end of this file).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseConfig, setupTokenStrength } from '../../../src/core/config';
import { b64urlDecode, b64urlEncode, sha256Hex } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { ICLOUD_PANEL_LOGIN, endpointsHash, type PasswordOwner, type ProviderEndpoints } from '../../../src/core/provider-endpoints';
import {
  ACCOUNT_PASSWORD_RE, accountBasic, accountFingerprint, accountLogin, accountPasswordRefOf, appClientSecret, appSecretAad, basicAuthorization, linkedTokenKey, loginPassword, PANEL_SECRET_RE, SECRET_NAMES, sealPanelSecret, sealAccountPassword, secretFingerprint,
  secretPresent, secretRefOf, secretStrength, setupToken, type PasswordSecretName, type StrengthSecretName,
} from '../../../src/core/secrets';
import { PANEL_SECRET_RE as DOC_PANEL_SECRET_RE, secretRefOf as docSecretRefOf } from '../../../src/settings/doc';
import { FakeState } from '../../fakes/fake-state';
import { TEST_PASSWORD, testEnv } from '../../fakes/test-deps';
import { stateNamespace } from '../gateway/oauth/helpers';

/** A strong token (passes the SETUP_TOKEN rule) and a weak one (too short). */
const STRONG = 'k9Qz-Lr2v_Xw8TbYp4Nh6Js1Gm3Fd7Ca0Ue5';
const WEAK = 'short-token';
const CANARY = 'canary-secret-Zq81-never-leaks';

/** Values a binding can hold that are not a usable secret. */
const NON_STRINGS: readonly unknown[] = [undefined, null, 0, 42, true, {}, [], ['x'], { toString: () => CANARY }];

/** An env with `over` applied verbatim (any type, since a binding can hold anything). */
function envWith(over: Record<string, unknown>): Env {
  return { ...testEnv(), ...over } as unknown as Env;
}

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
}

function expectInternalWithoutDetail(e: unknown): void {
  expect(e).toBeInstanceOf(BridgeError);
  const be = e as BridgeError;
  expect(be.code).toBe('internal');
  expect(be.detail).toEqual({});
  for (const s of [String(be), be.message, be.stack ?? '', JSON.stringify(be), JSON.stringify(be.detail)]) {
    expect(s).not.toContain(CANARY);
    expect(s).not.toContain(TEST_PASSWORD);
  }
}

describe('the closed set', () => {
  it('names exactly the three fixed secrets (the OAuth client secrets are panel secrets since S2)', () => {
    expect([...SECRET_NAMES]).toEqual(['APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY']);
    expect(Object.isFrozen(SECRET_NAMES)).toBe(true);
  });

  it('each value accessor refuses a name outside its own set with a bare internal (no name, no value)', () => {
    const env = envWith({
      APPLE_APP_PASSWORD: CANARY, SETUP_TOKEN: CANARY, LINKED_TOKEN_KEY: CANARY, M365_CLIENT_SECRET: CANARY,
      GMAIL_CLIENT_SECRET: CANARY, MAIL_ADDRESS: CANARY,
    });
    const bad = ['SETUP_TOKEN', 'LINKED_TOKEN_KEY', 'M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET', 'MAIL_ADDRESS', '__proto__', '', 'apple_app_password'];
    for (const n of bad) {
      expectInternalWithoutDetail(thrown(() => basicAuthorization(env, 'u', n as PasswordSecretName)));
      expectInternalWithoutDetail(thrown(() => loginPassword(env, n as PasswordSecretName)));
    }
    for (const n of ['APPLE_APP_PASSWORD', 'M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET', 'MAIL_ADDRESS', '__proto__', '']) {
      expectInternalWithoutDetail(thrown(() => secretStrength(env, n as StrengthSecretName)));
    }
  });

  it('the fingerprint refuses every name but the password', async () => {
    const env = envWith({ SETUP_TOKEN: CANARY, M365_CLIENT_SECRET: CANARY });
    for (const n of ['SETUP_TOKEN', 'M365_CLIENT_SECRET', 'LINKED_TOKEN_KEY', 'MAIL_ADDRESS', '']) {
      let err: unknown;
      try {
        await secretFingerprint(env, n as PasswordSecretName);
      } catch (e) {
        err = e;
      }
      expectInternalWithoutDetail(err);
    }
  });
});

describe('secretPresent', () => {
  it('is true for a non-empty string (whitespace counts, as before) and false otherwise', () => {
    for (const n of SECRET_NAMES) {
      expect(secretPresent(envWith({ [n]: 'x' }), n), n).toBe(true);
      expect(secretPresent(envWith({ [n]: ' ' }), n), n).toBe(true);
      expect(secretPresent(envWith({ [n]: '' }), n), n).toBe(false);
      for (const v of NON_STRINGS) expect(secretPresent(envWith({ [n]: v }), n), `${n} ${String(v)}`).toBe(false);
    }
  });

  it('accepts any declared name (the config model\'s secret-name rule) and reads presence through the same index', () => {
    expect(secretPresent(envWith({ FASTMAIL_PASSWORD: 'p' }), 'FASTMAIL_PASSWORD')).toBe(true);
    expect(secretPresent(envWith({}), 'FASTMAIL_PASSWORD')).toBe(false);
    expect(secretPresent(envWith({}), 'MAIL_ADDRESS')).toBe(true);   // a var: presence only, exactly as load.ts read it
    expect(secretPresent(envWith({}), 'STATE')).toBe(false);         // a binding object, not a string
    for (const n of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', '']) expect(secretPresent(envWith({}), n), n).toBe(false);
    expect(secretPresent(envWith({}), 42 as unknown as string)).toBe(false);
  });
});

describe('secretStrength', () => {
  it('applies the SETUP_TOKEN rule to SETUP_TOKEN and LINKED_TOKEN_KEY', () => {
    for (const n of ['SETUP_TOKEN', 'LINKED_TOKEN_KEY'] as const) {
      expect(secretStrength(envWith({ [n]: STRONG }), n)).toBe('strong');
      expect(secretStrength(envWith({ [n]: WEAK }), n)).toBe('weak');
      expect(secretStrength(envWith({ [n]: 'a'.repeat(40) }), n)).toBe('weak');
      expect(secretStrength(envWith({ [n]: '' }), n)).toBe('absent');
      for (const v of NON_STRINGS) expect(secretStrength(envWith({ [n]: v }), n)).toBe('absent');
      for (const v of [STRONG, WEAK, '', undefined, 7]) expect(secretStrength(envWith({ [n]: v }), n)).toBe(setupTokenStrength(v));
    }
  });
});

describe('basicAuthorization', () => {
  it('is Basic base64(utf8(user:password)), pinned', () => {
    expect(basicAuthorization(envWith({ APPLE_APP_PASSWORD: 'pw' }), 'owner@example.com', 'APPLE_APP_PASSWORD')).toBe('Basic b3duZXJAZXhhbXBsZS5jb206cHc=');
    expect(basicAuthorization(testEnv(), 'owner@example.com', 'APPLE_APP_PASSWORD')).toBe(`Basic ${btoa(`owner@example.com:${TEST_PASSWORD}`)}`);
    // UTF-8, not Latin-1: 'ü' is two bytes.
    expect(basicAuthorization(envWith({ APPLE_APP_PASSWORD: 'p' }), 'ü', 'APPLE_APP_PASSWORD')).toBe(`Basic ${btoa('Ã¼:p')}`);
  });

  it('is null for a missing, empty or non-string password', () => {
    expect(basicAuthorization(envWith({ APPLE_APP_PASSWORD: '' }), 'u', 'APPLE_APP_PASSWORD')).toBeNull();
    for (const v of NON_STRINGS) expect(basicAuthorization(envWith({ APPLE_APP_PASSWORD: v }), 'u', 'APPLE_APP_PASSWORD')).toBeNull();
  });
});

describe('the OAuth client secrets are no longer environment secrets', () => {
  it('no accessor reads M365_CLIENT_SECRET or GMAIL_CLIENT_SECRET from env any more', () => {
    const env = envWith({ M365_CLIENT_SECRET: CANARY, GMAIL_CLIENT_SECRET: CANARY });
    for (const n of ['M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET']) {
      expect((SECRET_NAMES as readonly string[]).includes(n)).toBe(false);
      expectInternalWithoutDetail(thrown(() => loginPassword(env, n as PasswordSecretName)));
    }
  });
});

describe('loginPassword', () => {
  it('returns the password, or null when missing, empty or not a string', () => {
    expect(loginPassword(testEnv(), 'APPLE_APP_PASSWORD')).toBe(TEST_PASSWORD);
    expect(loginPassword(envWith({ APPLE_APP_PASSWORD: '' }), 'APPLE_APP_PASSWORD')).toBeNull();
    for (const v of NON_STRINGS) expect(loginPassword(envWith({ APPLE_APP_PASSWORD: v }), 'APPLE_APP_PASSWORD')).toBeNull();
  });

  it('reads the password from env at call time, never from the parsed config (migrated from the removed credentials module\'s test)', () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    expect(JSON.stringify(cfg)).not.toContain(TEST_PASSWORD);
    expect(loginPassword(env, 'APPLE_APP_PASSWORD')).toBe(TEST_PASSWORD);
    // The same config with the secret gone from env: the broker answers null (the callers then answer `disabled`).
    expect(loginPassword({ ...env, APPLE_APP_PASSWORD: undefined }, 'APPLE_APP_PASSWORD')).toBeNull();
    // An unusable password never carries a value into an error: asking for a non-password name is a bare internal.
    expectInternalWithoutDetail(thrown(() => loginPassword(env, 'caldav' as PasswordSecretName)));
    expectInternalWithoutDetail(thrown(() => loginPassword(env, 'pop3' as PasswordSecretName)));
  });
});

describe('setupToken', () => {
  it('returns any string as bound (empty and weak included), else undefined', () => {
    expect(setupToken(envWith({ SETUP_TOKEN: STRONG }))).toBe(STRONG);
    expect(setupToken(envWith({ SETUP_TOKEN: WEAK }))).toBe(WEAK);
    expect(setupToken(envWith({ SETUP_TOKEN: '' }))).toBe('');
    for (const v of NON_STRINGS) expect(setupToken(envWith({ SETUP_TOKEN: v }))).toBeUndefined();
  });

  it('never returns another secret', () => {
    expect(setupToken(envWith({ SETUP_TOKEN: undefined, LINKED_TOKEN_KEY: STRONG, APPLE_APP_PASSWORD: STRONG }))).toBeUndefined();
  });
});

describe('linkedTokenKey', () => {
  it('returns the key only when it is strong', () => {
    expect(linkedTokenKey(envWith({ LINKED_TOKEN_KEY: STRONG }))).toBe(STRONG);
    expect(linkedTokenKey(envWith({ LINKED_TOKEN_KEY: WEAK }))).toBeNull();
    expect(linkedTokenKey(envWith({ LINKED_TOKEN_KEY: '' }))).toBeNull();
    for (const v of NON_STRINGS) expect(linkedTokenKey(envWith({ LINKED_TOKEN_KEY: v }))).toBeNull();
    expect(linkedTokenKey(envWith({ LINKED_TOKEN_KEY: undefined, SETUP_TOKEN: STRONG }))).toBeNull();
  });
});

describe('secretFingerprint (the circuit breaker\'s fingerprint: its derivation is pinned)', () => {
  it('is the first 16 hex of sha256("fp1:" + password), pinned to literal values', async () => {
    // Literals computed independently (Node's sha256 of 'fp1:' + value); a change here would reset an open breaker.
    expect(await secretFingerprint(testEnv(), 'APPLE_APP_PASSWORD')).toBe('8040656a4a0bfc3f');
    expect(await secretFingerprint(envWith({ APPLE_APP_PASSWORD: 'test-app-password-xyz' }), 'APPLE_APP_PASSWORD')).toBe('c79eb0e5a0170bcb');
    expect(await secretFingerprint(envWith({ APPLE_APP_PASSWORD: undefined }), 'APPLE_APP_PASSWORD')).toBe('c45afae67221da5d');
    expect(await secretFingerprint(testEnv(), 'APPLE_APP_PASSWORD')).toBe((await sha256Hex(`fp1:${TEST_PASSWORD}`)).slice(0, 16));
  });

  it('treats empty and non-string as the empty password, exactly as before', async () => {
    const none = (await sha256Hex('fp1:')).slice(0, 16);
    expect(await secretFingerprint(envWith({ APPLE_APP_PASSWORD: '' }), 'APPLE_APP_PASSWORD')).toBe(none);
    for (const v of NON_STRINGS) expect(await secretFingerprint(envWith({ APPLE_APP_PASSWORD: v }), 'APPLE_APP_PASSWORD')).toBe(none);
  });

  it('changes when the password changes, is stable otherwise, and is defined and distinct without a password (migrated from the removed credentials module\'s test)', async () => {
    const a = await secretFingerprint(testEnv(), 'APPLE_APP_PASSWORD');
    expect(a).toMatch(/^[0-9a-f]{16}$/);
    expect(await secretFingerprint(testEnv({ MAIL_ADDRESS: 'x@y.zz' }), 'APPLE_APP_PASSWORD')).toBe(a);
    expect(await secretFingerprint(testEnv({ APPLE_APP_PASSWORD: `${TEST_PASSWORD}x` }), 'APPLE_APP_PASSWORD')).not.toBe(a);
    const none = await secretFingerprint(testEnv({ APPLE_APP_PASSWORD: undefined }), 'APPLE_APP_PASSWORD');
    expect(none).toBe((await sha256Hex('fp1:')).slice(0, 16));
    expect(none).not.toBe(a);
    expect(a).not.toContain(TEST_PASSWORD);
  });

  it('never contains the password', async () => {
    const fp = await secretFingerprint(envWith({ APPLE_APP_PASSWORD: CANARY }), 'APPLE_APP_PASSWORD');
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
    expect(fp).not.toContain(CANARY);
  });
});

describe('nothing leaks', () => {
  afterEach(() => vi.restoreAllMocks());

  it('no function writes to the console, and no error carries a secret value', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const env = envWith({
      APPLE_APP_PASSWORD: CANARY, SETUP_TOKEN: `${CANARY}-${STRONG}`, LINKED_TOKEN_KEY: `${STRONG}-${CANARY}`,
      M365_CLIENT_SECRET: CANARY, GMAIL_CLIENT_SECRET: CANARY,
    });
    const outputs: unknown[] = [];
    outputs.push(secretPresent(env, 'APPLE_APP_PASSWORD'), secretStrength(env, 'SETUP_TOKEN'), secretStrength(env, 'LINKED_TOKEN_KEY'));
    outputs.push(await secretFingerprint(env, 'APPLE_APP_PASSWORD'));
    basicAuthorization(env, 'u', 'APPLE_APP_PASSWORD');
    loginPassword(env, 'APPLE_APP_PASSWORD');
    setupToken(env);
    linkedTokenKey(env);
    for (const fn of [
      () => basicAuthorization(env, 'u', 'SETUP_TOKEN' as PasswordSecretName),
      () => loginPassword(env, 'M365_CLIENT_SECRET' as PasswordSecretName),
      () => secretStrength(env, 'APPLE_APP_PASSWORD' as StrengthSecretName),
    ]) {
      expectInternalWithoutDetail(thrown(fn));
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    // Presence, strength and the fingerprint are the only answers that are not the secret itself; none contains it.
    expect(JSON.stringify(outputs)).not.toContain(CANARY);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// S2: sealed panel secrets. Pinned against an INDEPENDENT implementation from the literal constants: HKDF-SHA-256 over
// LINKED_TOKEN_KEY, salt 'icloud-mcp-bridge/linked-accounts', info 'app-secret-v1', AES-256-GCM, the 's1.' form, the
// additional data 'app1:<appId>:<provider>:<clientId>', and the name 'app:<appId>:<first 12 hex of sha256(clientId)>'.

const enc = new TextEncoder();
const APP = { id: 'ms', provider: 'microsoft' as const, clientId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' };
const APP_SECRET = 'app-secret-canary-Qv7~x.Y_0';

async function appKey(secret = STRONG, info = 'app-secret-v1'): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode('icloud-mcp-bridge/linked-accounts'), info: enc.encode(info) }, ikm,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function openIndependently(sealed: string, aad: string, info?: string): Promise<string | null> {
  const m = /^s1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]+)$/.exec(sealed);
  if (m === null) return null;
  try {
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64urlDecode(m[1]!), additionalData: enc.encode(aad) }, await appKey(STRONG, info), b64urlDecode(m[2]!)));
  } catch {
    return null;
  }
}

async function sealIndependently(plain: string, aad: string, info?: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, await appKey(STRONG, info), enc.encode(plain));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

function panelEnv(state: FakeState, key: unknown = STRONG): Env {
  return envWith({ LINKED_TOKEN_KEY: key, STATE: stateNamespace(state) });
}

describe('sealPanelSecret / appClientSecret', () => {
  it('the constants: what sealPanelSecret writes an independent opener reads, under app1 additional data and the app-secret-v1 info', async () => {
    const env = panelEnv(new FakeState());
    expect(appSecretAad(APP)).toBe(`app1:ms:microsoft:${APP.clientId}`);
    const sealed = await sealPanelSecret(env, APP_SECRET, appSecretAad(APP));
    expect(sealed).toMatch(/^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,}$/);
    expect(await openIndependently(sealed, `app1:ms:microsoft:${APP.clientId}`)).toBe(APP_SECRET);
    // A separate key: neither the link key (seal-v1) nor any other info opens it.
    expect(await openIndependently(sealed, `app1:ms:microsoft:${APP.clientId}`, 'seal-v1')).toBeNull();
  });

  it('secretRefOf: app:<id>:<12 hex of sha256(clientId)>, the same as the settings document\'s', async () => {
    const ref = await secretRefOf(APP);
    expect(ref).toBe(`app:ms:${(await sha256Hex(APP.clientId)).slice(0, 12)}`);
    expect(ref).toBe(await docSecretRefOf(APP));
    for (const v of [APP_SECRET, 'x'.repeat(8), 'x'.repeat(512), 'short', 'x'.repeat(513), 'with space', 'tab\tx12345', 'ünïcödé-secret']) {
      expect(PANEL_SECRET_RE.test(v), v).toBe(DOC_PANEL_SECRET_RE.test(v));
    }
  });

  it('appClientSecret: one secretGet of the app\'s ref, opened with the app\'s additional data', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    await state.secretPut(await secretRefOf(APP), await sealIndependently(APP_SECRET, appSecretAad(APP)));
    expect(await appClientSecret(env, APP)).toBe(APP_SECRET);
    expect(state.calls.filter((c) => c.method === 'secretGet').map((c) => c.args)).toEqual([[await secretRefOf(APP)]]);
  });

  it('null when missing, sealed for another client id, provider or app, under another key, or tampered', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    expect(await appClientSecret(env, APP)).toBeNull();
    const ref = await secretRefOf(APP);
    for (const aad of [`app1:ms:microsoft:other-client`, `app1:ms:google:${APP.clientId}`, `app1:ms2:microsoft:${APP.clientId}`]) {
      await state.secretPut(ref, await sealIndependently(APP_SECRET, aad));
      expect(await appClientSecret(env, APP), aad).toBeNull();
    }
    await state.secretPut(ref, await sealPanelSecret(env, APP_SECRET, appSecretAad(APP)));
    expect(await appClientSecret(panelEnv(state, `${STRONG}-rotated`), APP)).toBeNull();
    expect(await appClientSecret(panelEnv(state, WEAK), APP)).toBeNull();
    const good = (await state.secretGet(ref))!.sealed;
    await state.secretPut(ref, `${good.slice(0, -2)}${good.endsWith('AA') ? 'BA' : 'AA'}`);
    expect(await appClientSecret(env, APP)).toBeNull();
    // A changed client id names another secret: the old one is not even read.
    expect(await appClientSecret(env, { ...APP, clientId: 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee' })).toBeNull();
  });

  it('refuses a value outside 8..512 printable characters, a malformed app, or no strong key, with a bare internal', async () => {
    const env = panelEnv(new FakeState());
    for (const v of ['short', 'with space inside', 'x'.repeat(513), 'tab\tinside1', 'ünïcödé-secret']) {
      expectInternalWithoutDetail(await sealPanelSecret(env, v, appSecretAad(APP)).then(() => undefined, (e: unknown) => e));
    }
    expectInternalWithoutDetail(await sealPanelSecret(panelEnv(new FakeState(), WEAK), APP_SECRET, appSecretAad(APP)).then(() => undefined, (e: unknown) => e));
    expectInternalWithoutDetail(thrown(() => appSecretAad({ ...APP, id: 'Bad Id' })));
    expectInternalWithoutDetail(thrown(() => appSecretAad({ ...APP, provider: 'yahoo' as never })));
    expectInternalWithoutDetail(await appClientSecret(env, { ...APP, clientId: 'has space' }).then(() => undefined, (e: unknown) => e));
  });

  it('a state failure is internal{state_unavailable} and carries nothing else', async () => {
    const state = new FakeState();
    state.failNext('secretGet', 1, () => new Error(`boom ${APP_SECRET}`));
    const e = await appClientSecret(panelEnv(state), APP).then(() => undefined, (x: unknown) => x);
    expect(e).toBeInstanceOf(BridgeError);
    expect((e as BridgeError).detail).toEqual({ reason: 'state_unavailable' });
    expect(JSON.stringify(e)).not.toContain(APP_SECRET);
  });

  it('never writes to the console, never returns the value in an error', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const state = new FakeState();
    const env = panelEnv(state);
    await state.secretPut(await secretRefOf(APP), await sealPanelSecret(env, APP_SECRET, appSecretAad(APP)));
    await appClientSecret(env, APP);
    const err = await sealPanelSecret(env, `${APP_SECRET} x`, appSecretAad(APP)).then(() => undefined, (e: unknown) => e);
    expect(JSON.stringify(err)).not.toContain(APP_SECRET);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });
});

describe('account passwords (S5a): sealAccountPassword / accountLogin / accountBasic', () => {
  const E: ProviderEndpoints = {
    kind: 'standard', user: 'me@example.org', smtpUser: null, mail: { imapHost: 'imap.example.org', smtpHost: 'smtp.example.org', smtpPort: 465 },
    calendar: { root: 'https://dav.example.net/', hosts: [] }, contacts: null,
  };
  const OWNER: PasswordOwner = { account: 'box', endpoints: E };
  const other = (over: Partial<ProviderEndpoints>, account = 'box'): PasswordOwner => ({ account, endpoints: { ...E, ...over } });
  /** Obviously no real password: a canary with a space and a character outside ASCII. */
  const PW = 'fake canary p\u{e4}ss 61';
  const err = (p: Promise<unknown>): Promise<unknown> => p.then(() => undefined, (e: unknown) => e);

  it('the constants: acct:<account>:<12 hex>, additional data acct1:<account>:<64 hex>, the panel-secret key', async () => {
    const env = panelEnv(new FakeState());
    const hash = await endpointsHash(E);
    expect(await accountPasswordRefOf(OWNER)).toBe(`acct:box:${hash.slice(0, 12)}`);
    const sealed = await sealAccountPassword(env, PW, OWNER);
    expect(await openIndependently(sealed, `acct1:box:${hash}`)).toBe(PW);
    expect(await openIndependently(sealed, `acct1:box:${hash.slice(0, 12)}`)).toBeNull();
    expect(await openIndependently(sealed, `acct1:box:${hash}`, 'seal-v1')).toBeNull();
    expect(await sealAccountPassword(env, PW, OWNER)).not.toBe(sealed);   // a fresh nonce every time
  });

  it('accountLogin: one secretGet, the password and its circuit-breaker fingerprint; accountBasic: the account\'s own user name, UTF-8', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    const ref = await accountPasswordRefOf(OWNER);
    await state.secretPut(ref, await sealAccountPassword(env, PW, OWNER));
    const sealed = (await state.secretGet(ref))!.sealed;
    state.calls.length = 0;
    expect(await accountLogin(env, OWNER)).toEqual({ password: PW, fingerprint: (await sha256Hex(`fp2:${sealed}`)).slice(0, 16) });
    expect(state.calls.filter((c) => c.method === 'secretGet').map((c) => c.args)).toEqual([[ref]]);
    // The breaker's row is stored unsealed: nothing in it can be computed from the password alone.
    const first = (await accountLogin(env, OWNER))!.fingerprint;
    for (const tag of ['fp1:', 'fp2:', '']) expect(first).not.toBe((await sha256Hex(`${tag}${PW}`)).slice(0, 16));
    // The same password saved again is a new sealed text, so it closes the breaker.
    await state.secretPut(ref, await sealAccountPassword(env, PW, OWNER));
    expect((await accountLogin(env, OWNER))!.fingerprint).not.toBe(first);
    const basic = await accountBasic(env, OWNER, 'me@example.org');
    expect(new TextDecoder().decode(Uint8Array.from(atob(basic!.slice('Basic '.length)), (c) => c.charCodeAt(0)))).toBe(`me@example.org:${PW}`);
    for (const user of ['you@example.org', '', 'me@example.org\r\nX: y', 'a:b']) expectInternalWithoutDetail(await err(accountBasic(env, OWNER, user)));
  });

  it('nothing opens for another server, port, user or account, even under the name of the stored one', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    const sealed = await sealAccountPassword(env, PW, OWNER);
    for (const o of [
      other({ user: 'you@example.org' }), other({ smtpUser: 'sender' }), other({ mail: { ...E.mail!, imapHost: 'imap.example.com' } }), other({ mail: { ...E.mail!, smtpHost: 'smtp.example.com' } }),
      other({ mail: { ...E.mail!, smtpPort: 587 } }), other({ calendar: { root: 'https://dav.example.net/x/', hosts: [] } }), other({ calendar: { root: 'https://dav.example.net/', hosts: ['p1.example.net'] } }),
      other({ contacts: { root: 'https://dav.example.net/', hosts: [] } }), other({ mail: null }), other({}, 'box2'),
    ]) {
      // The copied value sits where this owner's password would be: the additional data still refuses it.
      await state.secretPut(await accountPasswordRefOf(o), sealed);
      expect(await accountLogin(env, o), JSON.stringify(o)).toBeNull();
      expect(await accountBasic(env, o, o.endpoints.user)).toBeNull();
    }
  });

  it('null when missing, under another deployment key, tampered, or not sealed as an account password', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    const ref = await accountPasswordRefOf(OWNER);
    expect(await accountLogin(env, OWNER)).toBeNull();
    await state.secretPut(ref, await sealAccountPassword(env, PW, OWNER));
    expect(await accountLogin(panelEnv(state, `${STRONG}-rotated`), OWNER)).toBeNull();
    expect(await accountLogin(panelEnv(state, WEAK), OWNER)).toBeNull();
    const good = (await state.secretGet(ref))!.sealed;
    await state.secretPut(ref, `${good.slice(0, -2)}${good.endsWith('AA') ? 'BA' : 'AA'}`);
    expect(await accountLogin(env, OWNER)).toBeNull();
    const aad = `acct1:box:${await endpointsHash(E)}`;
    for (const [plain, a] of [[PW, appSecretAad(APP)], ['abc', aad], ['with\nnewline', aad]] as const) {
      await state.secretPut(ref, await sealIndependently(plain, a));
      expect(await accountLogin(env, OWNER), a).toBeNull();
    }
  });

  it('iCloud\'s panel password: its own name, the deployment\'s user name; the id icloud opens nothing else', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    const ref = await accountPasswordRefOf(ICLOUD_PANEL_LOGIN);
    expect(ref).toMatch(/^acct:icloud:[0-9a-f]{12}$/);
    await state.secretPut(ref, await sealAccountPassword(env, 'fake-fake-fake-fake', ICLOUD_PANEL_LOGIN));
    expect((await accountLogin(env, ICLOUD_PANEL_LOGIN))!.password).toBe('fake-fake-fake-fake');
    expect(await accountBasic(env, ICLOUD_PANEL_LOGIN, 'owner@icloud.com')).toBe(`Basic ${btoa('owner@icloud.com:fake-fake-fake-fake')}`);
    // The id `icloud` with other servers, and an account without a user name, are programming errors.
    for (const o of [other({}, 'icloud'), { ...ICLOUD_PANEL_LOGIN, account: 'box' }]) {
      expectInternalWithoutDetail(await err(accountPasswordRefOf(o)));
      expectInternalWithoutDetail(await err(accountLogin(env, o)));
    }
  });

  it('refuses a password outside 4..256 plain characters, a malformed owner, or no strong key, with a bare internal', async () => {
    for (const v of ['abcd', 'fake-fake-fake-fake', 'spaces in side', '\u{e4}\u{f6}\u{fc}\u{df}', 'x'.repeat(256)]) expect(ACCOUNT_PASSWORD_RE.test(v), v).toBe(true);
    const env = panelEnv(new FakeState());
    for (const v of ['abc', ' abcd', 'abcd ', 'x'.repeat(257), 'ab\tcd', 'ab\ncd', 'ab\u0000cd', 'ab\u202Ecd', 'ab\uD800cd', '']) {
      expect(ACCOUNT_PASSWORD_RE.test(v), JSON.stringify(v)).toBe(false);
      expectInternalWithoutDetail(await err(sealAccountPassword(env, v, OWNER)));
    }
    expectInternalWithoutDetail(await err(sealAccountPassword(panelEnv(new FakeState(), WEAK), PW, OWNER)));
    for (const o of [null, {}, other({}, 'Bad Id'), other({ user: '' }), other({ kind: 'other' as never }), other({ mail: null, calendar: null })]) {
      expectInternalWithoutDetail(await err(sealAccountPassword(env, PW, o as PasswordOwner)));
    }
  });

  it('accountFingerprint: what category code gets instead of the password: accountLogin\'s fingerprint, or null when there is none', async () => {
    const state = new FakeState();
    const env = panelEnv(state);
    expect(await accountFingerprint(env, OWNER)).toBeNull();
    const sealed = await sealAccountPassword(env, PW, OWNER);
    await state.secretPut(await accountPasswordRefOf(OWNER), sealed);
    expect(await accountFingerprint(env, OWNER)).toBe((await sha256Hex(`fp2:${sealed}`)).slice(0, 16));
    expect(await accountFingerprint(env, other({ user: 'you@example.org' }))).toBeNull();
    state.failNext('secretGet', 1, () => new Error(`boom ${PW}`));
    expect((await err(accountFingerprint(env, OWNER)) as BridgeError).detail).toEqual({ reason: 'state_unavailable' });
  });

  it('a state failure is internal{state_unavailable}; no error and no console line holds the password', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug', 'trace'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const state = new FakeState();
    state.failNext('secretGet', 1, () => new Error(`boom ${PW}`));
    const e = await err(accountLogin(panelEnv(state), OWNER));
    expect((e as BridgeError).detail).toEqual({ reason: 'state_unavailable' });
    expect(JSON.stringify([e, await err(sealAccountPassword(panelEnv(state), `${PW}\n`, OWNER))])).not.toContain(PW);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });
});
