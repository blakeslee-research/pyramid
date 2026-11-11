// SoftAuthenticator (DESIGN §10.1, SEC-6): a software WebAuthn authenticator producing ES256 registrations
// ('none' attestation) and assertions that @simplewebauthn/server@14.1.0 verifies. WebCrypto only; runs in workerd and Node.
//
//   const auth = new SoftAuthenticator({ origin: 'https://bridge.test' });         // rpId defaults to the origin's host
//   const reg = await auth.register(await generateRegistrationOptions({...}));      // → RegistrationResponseJSON
//   const asn = await auth.assert(await generateAuthenticationOptions({...}));      // → AuthenticationResponseJSON
// Knobs for negative tests: userVerified:false, origin/rpId overrides, a replayed challenge, tamperSignature, counter.
import type {
  AuthenticationResponseJSON, PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON, RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { b64urlDecode, b64urlEncode } from '../../src/core/crypto';

// ----- minimal CBOR encoder (definite lengths; ints, byte strings, text strings, maps) -----
type CborValue = number | string | Uint8Array | Map<CborValue, CborValue>;

function cborHead(major: number, n: number): number[] {
  const m = major << 5;
  if (n < 24) return [m | n];
  if (n < 0x100) return [m | 24, n];
  if (n < 0x10000) return [m | 25, n >> 8, n & 0xff];
  return [m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
}

export function cborEncode(v: CborValue): Uint8Array {
  const out: number[] = [];
  const enc = new TextEncoder();
  const walk = (x: CborValue): void => {
    if (typeof x === 'number') {
      if (!Number.isInteger(x)) throw new Error('cbor: integers only');
      if (x >= 0) out.push(...cborHead(0, x));
      else out.push(...cborHead(1, -1 - x));
    } else if (typeof x === 'string') {
      const b = enc.encode(x);
      out.push(...cborHead(3, b.length), ...b);
    } else if (x instanceof Uint8Array) {
      out.push(...cborHead(2, x.length), ...x);
    } else {
      out.push(...cborHead(5, x.size));
      for (const [k, val] of x) { walk(k); walk(val); }
    }
  };
  walk(v);
  return new Uint8Array(out);
}

// ----- helpers -----
const te = new TextEncoder();

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

async function sha256(d: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', concat(d)));
}

function u32(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

/** WebCrypto ECDSA gives IEEE P1363 r||s; WebAuthn wants an ASN.1 DER SEQUENCE of two INTEGERs. */
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  const int = (b: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = b.subarray(i);
    return (v[0]! & 0x80) !== 0 ? concat(new Uint8Array([0]), v) : v;
  };
  const r = int(sig.subarray(0, half));
  const s = int(sig.subarray(half));
  const body = concat(new Uint8Array([0x02, r.length]), r, new Uint8Array([0x02, s.length]), s);
  return concat(new Uint8Array([0x30, body.length]), body);
}

export interface SoftCredential {
  id: string;                  // base64url credential id
  rawId: Uint8Array;
  privateKey: CryptoKey;
  publicKeyCose: Uint8Array;   // what verifyRegistrationResponse returns as credential.publicKey
  userHandle: string | null;   // base64url user.id from the registration options
  rpId: string;
  counter: number;
}

export interface SoftAuthenticatorOptions { origin: string; rpId?: string }

export class SoftAuthenticator {
  readonly origin: string;
  readonly rpId: string;
  readonly credentials: SoftCredential[] = [];

  constructor(o: SoftAuthenticatorOptions) {
    this.origin = o.origin;
    this.rpId = o.rpId ?? new URL(o.origin).hostname;
  }

  /** navigator.credentials.create() for the given options; the new credential is kept for later assertions. */
  async register(
    options: PublicKeyCredentialCreationOptionsJSON,
    o: { userVerified?: boolean; origin?: string; rpId?: string; challenge?: string; type?: string } = {},
  ): Promise<RegistrationResponseJSON> {
    const rpId = o.rpId ?? options.rp.id ?? this.rpId;
    for (const ex of options.excludeCredentials ?? []) {
      if (this.credentials.some((c) => c.id === ex.id)) throw new Error('SoftAuthenticator: InvalidStateError (excluded credential)');
    }
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey('jwk', keys.publicKey) as JsonWebKey;
    const cose = cborEncode(new Map<CborValue, CborValue>([
      [1, 2],                              // kty: EC2
      [3, -7],                             // alg: ES256
      [-1, 1],                             // crv: P-256
      [-2, b64urlDecode(jwk.x!)],
      [-3, b64urlDecode(jwk.y!)],
    ]));
    const rawId = new Uint8Array(32);
    crypto.getRandomValues(rawId);
    const id = b64urlEncode(rawId);
    const uv = o.userVerified ?? true;
    const flags = 0x01 | (uv ? 0x04 : 0) | 0x40;   // UP | UV | AT
    const authData = concat(
      await sha256(te.encode(rpId)), new Uint8Array([flags]), u32(0),
      new Uint8Array(16),                                   // AAGUID (zeros for 'none')
      new Uint8Array([rawId.length >> 8, rawId.length & 0xff]), rawId, cose,
    );
    const clientData = te.encode(JSON.stringify({
      type: o.type ?? 'webauthn.create', challenge: o.challenge ?? options.challenge, origin: o.origin ?? this.origin, crossOrigin: false,
    }));
    const attestationObject = cborEncode(new Map<CborValue, CborValue>([
      ['fmt', 'none'], ['attStmt', new Map()], ['authData', authData],
    ]));
    this.credentials.push({ id, rawId, privateKey: keys.privateKey, publicKeyCose: cose, userHandle: options.user.id ?? null, rpId, counter: 0 });
    return {
      id, rawId: id, type: 'public-key',
      response: {
        clientDataJSON: b64urlEncode(clientData), attestationObject: b64urlEncode(attestationObject),
        transports: ['internal'], publicKeyAlgorithm: -7,
      },
      clientExtensionResults: {}, authenticatorAttachment: 'platform',
    };
  }

  /** navigator.credentials.get(). Picks `credentialId`, else the first allowed credential held, else the first held. */
  async assert(
    options: PublicKeyCredentialRequestOptionsJSON | { challenge: string; rpId?: string; allowCredentials?: { id: string }[] },
    o: {
      credentialId?: string; userVerified?: boolean; origin?: string; rpId?: string; challenge?: string; type?: string;
      counter?: number; tamperSignature?: boolean; userHandle?: string | null;
    } = {},
  ): Promise<AuthenticationResponseJSON> {
    const allowed = new Set((options.allowCredentials ?? []).map((c) => c.id));
    const cred = o.credentialId !== undefined
      ? this.credentials.find((c) => c.id === o.credentialId)
      : this.credentials.find((c) => allowed.has(c.id)) ?? (allowed.size === 0 ? this.credentials[0] : undefined);
    if (cred === undefined) throw new Error('SoftAuthenticator: NotAllowedError (no matching credential)');
    cred.counter = o.counter ?? cred.counter + 1;
    const rpId = o.rpId ?? options.rpId ?? cred.rpId;
    const uv = o.userVerified ?? true;
    const authData = concat(await sha256(te.encode(rpId)), new Uint8Array([0x01 | (uv ? 0x04 : 0)]), u32(cred.counter));
    const clientData = te.encode(JSON.stringify({
      type: o.type ?? 'webauthn.get', challenge: o.challenge ?? options.challenge, origin: o.origin ?? this.origin, crossOrigin: false,
    }));
    const signed = concat(authData, await sha256(clientData));
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cred.privateKey, signed));
    if (o.tamperSignature === true) raw[10] = raw[10]! ^ 0xff;
    const userHandle = o.userHandle === undefined ? cred.userHandle : o.userHandle;
    return {
      id: cred.id, rawId: cred.id, type: 'public-key',
      response: {
        clientDataJSON: b64urlEncode(clientData), authenticatorData: b64urlEncode(authData), signature: b64urlEncode(p1363ToDer(raw)),
        ...(userHandle !== null ? { userHandle } : {}),
      },
      clientExtensionResults: {}, authenticatorAttachment: 'platform',
    };
  }
}
