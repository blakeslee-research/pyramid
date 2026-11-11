// Apple credentials (DESIGN §6.5, §9.9): per-protocol users, fail-closed 'disabled', non-reversible fingerprint.
import { describe, expect, it } from 'vitest';
import { parseConfig } from '../../../src/core/config';
import { appleCredentials, credentialFingerprint } from '../../../src/core/credentials';
import { sha256Hex } from '../../../src/core/crypto';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { TEST_PASSWORD, testEnv } from '../../fakes/test-deps';

function creds(over: Partial<Env>, svc: 'imap' | 'smtp'): ReturnType<typeof appleCredentials> {
  const env = testEnv(over);
  return appleCredentials(env, parseConfig(env), svc);
}

function expectCode(fn: () => unknown, code: string): void {
  let err: unknown;
  try { fn(); } catch (e) { err = e; }
  expect(err).toBeInstanceOf(BridgeError);
  expect((err as BridgeError).code).toBe(code);
  expect(JSON.stringify(err)).not.toContain(TEST_PASSWORD);
}

describe('appleCredentials', () => {
  it('IMAP uses IMAP_USERNAME (default MAIL_ADDRESS), SMTP uses MAIL_ADDRESS', () => {
    expect(creds({}, 'imap')).toEqual({ user: 'owner@icloud.com', password: TEST_PASSWORD });
    expect(creds({}, 'smtp')).toEqual({ user: 'owner@icloud.com', password: TEST_PASSWORD });
    expect(creds({ IMAP_USERNAME: 'owner' }, 'imap')).toEqual({ user: 'owner', password: TEST_PASSWORD });
    expect(creds({ IMAP_USERNAME: 'owner' }, 'smtp')).toEqual({ user: 'owner@icloud.com', password: TEST_PASSWORD });
  });

  it('never uses DAV_USERNAME for mail', () => {
    expect(creds({ DAV_USERNAME: 'dav@example.org' }, 'imap').user).toBe('owner@icloud.com');
  });

  it.each([
    ['no password', { APPLE_APP_PASSWORD: undefined }], ['empty password', { APPLE_APP_PASSWORD: '' }],
    ['invalid MAIL_ADDRESS', { MAIL_ADDRESS: 'bad' }], ['no MAIL_ADDRESS', { MAIL_ADDRESS: undefined }],
    ['invalid IMAP_USERNAME', { IMAP_USERNAME: 'a b' }],
  ] as const)('is disabled with %s', (_l, over) => {
    expectCode(() => creds(over as Partial<Env>, 'imap'), 'disabled');
    expectCode(() => creds(over as Partial<Env>, 'smtp'), 'disabled');
  });

  it('reads the password from env at call time, not from config', () => {
    const env = testEnv();
    const cfg = parseConfig(env);
    const env2 = { ...env, APPLE_APP_PASSWORD: undefined };
    expectCode(() => appleCredentials(env2, cfg, 'imap'), 'disabled');
  });

  it.each(['caldav', 'pop3', '__proto__', ''])('rejects service %j', (svc) => {
    expectCode(() => creds({}, svc as 'imap'), 'internal');
  });
});

describe('credentialFingerprint', () => {
  it('is 16 hex of sha256("fp1:" + password)', async () => {
    const fp = await credentialFingerprint(testEnv());
    expect(fp).toMatch(/^[0-9a-f]{16}$/);
    expect(fp).toBe((await sha256Hex(`fp1:${TEST_PASSWORD}`)).slice(0, 16));
    expect(fp).not.toContain(TEST_PASSWORD);
  });

  it('changes when the password changes and is stable otherwise', async () => {
    const a = await credentialFingerprint(testEnv());
    expect(await credentialFingerprint(testEnv({ MAIL_ADDRESS: 'x@y.zz' }))).toBe(a);
    expect(await credentialFingerprint(testEnv({ APPLE_APP_PASSWORD: `${TEST_PASSWORD}x` }))).not.toBe(a);
  });

  it('is defined (and distinct) without a password', async () => {
    const none = await credentialFingerprint(testEnv({ APPLE_APP_PASSWORD: undefined }));
    expect(none).toBe((await sha256Hex('fp1:')).slice(0, 16));
    expect(none).not.toBe(await credentialFingerprint(testEnv()));
  });
});
