// The secrets broker (GATEWAY-DESIGN §6.6, P4b): every accessor, the closed name sets, missing / empty / non-string
// secrets (each must behave exactly as the call site did before the broker), the pinned credential fingerprint, and
// that nothing a function throws or logs carries a secret value.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseConfig, setupTokenStrength } from '../../../src/core/config';
import { sha256Hex } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import {
  basicAuthorization, linkedTokenKey, loginPassword, oauthClientSecret, SECRET_NAMES, secretFingerprint, secretPresent,
  secretStrength, setupToken, type OAuthClientSecretName, type PasswordSecretName, type StrengthSecretName,
} from '../../../src/core/secrets';
import { TEST_PASSWORD, testEnv } from '../../fakes/test-deps';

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
  it('names exactly the five fixed secrets', () => {
    expect([...SECRET_NAMES]).toEqual(['APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY', 'M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET']);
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
    for (const n of ['APPLE_APP_PASSWORD', 'SETUP_TOKEN', 'LINKED_TOKEN_KEY', 'MAIL_ADDRESS', '__proto__', '']) {
      expectInternalWithoutDetail(thrown(() => oauthClientSecret(env, n as OAuthClientSecretName)));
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

describe('oauthClientSecret', () => {
  it('returns each provider\'s own secret, never the other\'s', () => {
    const env = envWith({ M365_CLIENT_SECRET: 'm-secret', GMAIL_CLIENT_SECRET: 'g-secret' });
    expect(oauthClientSecret(env, 'M365_CLIENT_SECRET')).toBe('m-secret');
    expect(oauthClientSecret(env, 'GMAIL_CLIENT_SECRET')).toBe('g-secret');
  });

  it('is null for a missing, empty or non-string secret', () => {
    for (const n of ['M365_CLIENT_SECRET', 'GMAIL_CLIENT_SECRET'] as const) {
      expect(oauthClientSecret(envWith({ [n]: '' }), n)).toBeNull();
      for (const v of NON_STRINGS) expect(oauthClientSecret(envWith({ [n]: v }), n)).toBeNull();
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
    oauthClientSecret(env, 'M365_CLIENT_SECRET');
    loginPassword(env, 'APPLE_APP_PASSWORD');
    setupToken(env);
    linkedTokenKey(env);
    for (const fn of [
      () => basicAuthorization(env, 'u', 'SETUP_TOKEN' as PasswordSecretName),
      () => oauthClientSecret(env, 'APPLE_APP_PASSWORD' as OAuthClientSecretName),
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
