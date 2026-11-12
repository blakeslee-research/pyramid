// SEC-93: the sealing constants and the account-bound additional data (GATEWAY-DESIGN §8.6; src/gateway/oauth/seal.ts).
// The pins are known-answer checks against an INDEPENDENT implementation written here from the literal constants:
// HKDF-SHA-256 over LINKED_TOKEN_KEY with salt 'icloud-mcp-bridge/linked-accounts' and info '<purpose>-v1' for the two
// purposes 'seal' (AES-256-GCM) and 'link-state' (HMAC-SHA-256); the sealed form 's1.<b64url iv>.<b64url ct+tag>';
// and the additional data 'link2:<account>:<provider>:<address>'. A change to any of them turns these tests red.
import { describe, expect, it } from 'vitest';
import { b64urlDecode, b64urlEncode } from '../../../../src/core/crypto';
import { linkMac, openToken, sealToken, type SealBinding } from '../../../../src/gateway/oauth/seal';
import { GMAIL_ADDRESS, LINK_KEY, LINKED_ENV, M365_ADDRESS } from '../../../fakes/fake-linked';
import { testEnv } from '../../../fakes/test-deps';

const SALT = 'icloud-mcp-bridge/linked-accounts';
const PURPOSES = ['seal', 'link-state'] as const;
const enc = new TextEncoder();
const env = testEnv({ ...LINKED_ENV });

const M: SealBinding = { account: 'm365', provider: 'microsoft', address: M365_ADDRESS };
const G: SealBinding = { account: 'gmail', provider: 'google', address: GMAIL_ADDRESS };

type DerivedAlg = Parameters<typeof crypto.subtle.deriveKey>[2];
type Usages = Parameters<typeof crypto.subtle.deriveKey>[4];

async function hkdf(purpose: string, alg: DerivedAlg, uses: Usages, secret = LINK_KEY): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode(SALT), info: enc.encode(`${purpose}-v1`) }, ikm, alg, false, uses);
}
const aesKey = (purpose: string, secret?: string): Promise<CryptoKey> => hkdf(purpose, { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt'], secret);

/** Independent sealing with an explicit additional data string. */
async function sealIndependently(aad: string, token: string, purpose = 'seal'): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, await aesKey(purpose), enc.encode(token));
  return `s1.${b64urlEncode(iv)}.${b64urlEncode(new Uint8Array(ct))}`;
}

/** Independent opening; null when it does not open. */
async function openIndependently(aad: string, sealed: string, purpose = 'seal'): Promise<string | null> {
  const m = /^s1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]+)$/.exec(sealed);
  if (m === null) return null;
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64urlDecode(m[1]!), additionalData: enc.encode(aad) }, await aesKey(purpose), b64urlDecode(m[2]!));
    return new TextDecoder().decode(pt);
  } catch {
    return null;
  }
}

describe('sealing constants (pinned)', () => {
  it('the salt, the seal-v1 info and the s1. form: the module seals what an independent HKDF/AES-GCM opens, and vice versa', async () => {
    const sealed = await sealToken(env, M, 'refresh-token-0001');
    expect(sealed).toMatch(/^s1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{24,}$/);
    expect(await openIndependently(`link2:m365:microsoft:${M365_ADDRESS}`, sealed)).toBe('refresh-token-0001');
    const mine = await sealIndependently(`link2:gmail:google:${GMAIL_ADDRESS}`, 'refresh-token-0002');
    expect(await openToken(env, G, mine)).toBe('refresh-token-0002');
  });

  it('the two purposes are separate keys: a value sealed under the link-state info does not open', async () => {
    expect(PURPOSES).toEqual(['seal', 'link-state']);
    const wrongPurpose = await sealIndependently(`link2:m365:microsoft:${M365_ADDRESS}`, 'refresh-token-0003', 'link-state');
    expect(await openToken(env, M, wrongPurpose)).toBeNull();
    const sealed = await sealToken(env, M, 'refresh-token-0004');
    expect(await openIndependently(`link2:m365:microsoft:${M365_ADDRESS}`, sealed, 'link-state')).toBeNull();
  });

  it('linkMac is HMAC-SHA-256 under the link-state-v1 key, base64url', async () => {
    const key = await hkdf('link-state', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign']);
    const expected = b64urlEncode(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('state.m365.nonce'))));
    expect(await linkMac(env, 'state.m365.nonce')).toBe(expected);
    expect(expected).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('only the s1. prefix opens', async () => {
    const sealed = await sealToken(env, M, 'refresh-token-0005');
    expect(await openToken(env, M, sealed)).toBe('refresh-token-0005');
    for (const prefix of ['s2.', 'S1.', 's1:', '']) expect(await openToken(env, M, prefix + sealed.slice(3)), prefix).toBeNull();
  });
});

describe('account-bound additional data (link2:)', () => {
  it('a token sealed for one account, provider or address does not open for another', async () => {
    const sealed = await sealToken(env, M, 'refresh-token-0006');
    expect(await openToken(env, M, sealed)).toBe('refresh-token-0006');
    expect(await openToken(env, { ...M, account: 'work2' }, sealed)).toBeNull();
    expect(await openToken(env, { ...M, provider: 'google' }, sealed)).toBeNull();
    expect(await openToken(env, { ...M, address: 'other@work.example' }, sealed)).toBeNull();
    expect(await openToken(env, G, sealed)).toBeNull();
  });

  it("the D3 (pre-P4b) additional data 'linked:<provider>:<address>' no longer opens: legacy tokens do not carry over", async () => {
    const legacy = await sealIndependently(`linked:m365:${M365_ADDRESS}`, 'refresh-token-0007');
    expect(await openToken(env, M, legacy)).toBeNull();
    // The exact new string, by contrast, opens.
    expect(await openToken(env, M, await sealIndependently(`link2:m365:microsoft:${M365_ADDRESS}`, 'refresh-token-0007'))).toBe('refresh-token-0007');
  });

  it('the key comes from the broker: a missing or weak LINKED_TOKEN_KEY seals nothing and opens nothing', async () => {
    const sealed = await sealToken(env, M, 'refresh-token-0008');
    for (const k of [undefined, '', 'short']) {
      const weak = testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: k });
      await expect(sealToken(weak, M, 'refresh-token-0008')).rejects.toThrow('seal: key');
      expect(await openToken(weak, M, sealed)).toBeNull();
      expect(await linkMac(weak, 'x')).toBeNull();
    }
    // Another strong key: nothing opens either.
    expect(await openToken(testEnv({ ...LINKED_ENV, LINKED_TOKEN_KEY: `${LINK_KEY}-rotated` }), M, sealed)).toBeNull();
  });
});
