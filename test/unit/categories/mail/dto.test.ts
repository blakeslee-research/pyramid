// src/categories/mail/dto.ts (GATEWAY-CONTRACTS C§6 with the D4c-mail plan's amendments A-M1 to A-M8; SEC-79, SEC-111):
// the mail data model a connector's results are re-validated with. Every schema accepts today's real shapes (built from
// the IMAP fixtures and the values the equivalence golden records), refuses malformed ones, yields a fresh copy all the
// way down (no object, array, byte buffer or position shared with the input), runs no code of the value (accessors,
// thenables, iterators, conversion and serialization hooks), refuses unknown keys, never echoes a value or a key in an
// error, and holds every cap exactly at its boundary. Inputs with characters outside printable ASCII are built from
// numeric code points.
import { describe, expect, it } from 'vitest';
import type { z } from 'zod';
import * as dto from '../../../../src/categories/mail/dto';
import {
  MAIL_CAPABILITIES, MAIL_CONNECTOR_ERROR_CODES, MAIL_CONNECTOR_ERRORS, MAIL_CONNECTOR_OAUTH_CODES, MAIL_DTO, MAIL_DTO_CAPS, MAIL_ERROR_CODES,
  MAIL_ERROR_FIELDS, MAIL_FOLDER_ROLES, MAIL_LINKED_ERRORS, MAIL_ROLES, MailAppendedDto, MailConnectorErrorDto, MailContainerDto,
  MailContainerListDto, MailEnvelopeDto, MailFetchedDto, MailFlagsDto, MailPositionDto, MailSearchPageDto, MailUpdateOutcomeDto, MailUpdateResultDto,
  ThreadRefDto, type MailFolderRole,
} from '../../../../src/categories/mail/dto';
import { linkedStatusError, statusToError } from '../../../../src/gateway/kit';
import {
  PROTECTED_FOLDER_HINT, REMOVE_ARCHIVE_MISSING_HINT, REMOVE_TRASH_MISSING_HINT, TRASH_CAP_HINT, uncertainSendHint,
} from '../../../oracle/mail-service-head';
import type { MailboxRole } from '../../../../src/core/config';
import { untrusted } from '../../../../src/core/content';
import type { ErrorCode } from '../../../../src/core/errors';
import { LIMITS } from '../../../../src/core/limits';
import type { MailCapability } from '../../../../src/gateway/contract';
import { LINKED_HINTS } from '../../../../src/gateway/kit';
import { internalDateToIso, toMailFlags } from '../../../../src/protocols/imap/client';
import { MAX_FOLDERS } from '../../../../src/protocols/imap/folders';
import { packMailboxLocal, packMessageLocal } from '../../../../src/protocols/imap/local-id';
import { ICLOUD_LIST } from '../../../fixtures/mail/imap/icloud';
import { bytes, HEADER_INVOICE, HEADER_LUNCH, MESSAGE_LUNCH } from '../../../fixtures/mail/imap/messages';
import { importsOf, moduleScopeViolations, resolveSpec, SRC_FILES, stripSource } from '../../../security/scan-lib';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Expect<T extends true> = T;
export type ValueListChecks = [
  Expect<Equal<(typeof MAIL_ERROR_CODES)[number], ErrorCode>>,
  Expect<Equal<(typeof MAIL_CAPABILITIES)[number], MailCapability>>,
  Expect<Equal<MailFolderRole, MailboxRole>>,
];

const FILE = 'src/categories/mail/dto.ts';
const CANARY = 'zz-mail-dto-canary-93be';
const cp = (...points: number[]): string => String.fromCodePoint(...points);
type Obj = Record<string, unknown>;

/** Parses with `s`, expecting success; the output. */
function ok(s: z.ZodType, v: unknown): unknown {
  const r = s.safeParse(v);
  expect(r.success, r.success ? '' : JSON.stringify(r.error.issues).slice(0, 400)).toBe(true);
  return r.data;
}

/** Parses with `s`, expecting a refusal that repeats no value or key of the input (the canary is planted in tests). */
function refused(s: z.ZodType, v: unknown): { issues: readonly { path: readonly PropertyKey[]; message: string }[] } {
  const r = s.safeParse(v);
  expect(r.success).toBe(false);
  const e = r.error!;
  expect(JSON.stringify(e.issues)).not.toContain(CANARY);
  expect(e.message).not.toContain(CANARY);
  expect(String(e)).not.toContain(CANARY);
  return e;
}

// ---------------------------------------------------------------------------------------------------------------------
// Today's real shapes, as the IMAP connector builds them from what the IMAP client returns

const UV = 1_700_000_001;
const INBOX_LOCAL = packMailboxLocal('INBOX')!;
const ARGER = `${cp(0xc4)}rger`;

/** The golden's mail.list_folders answer (names: test/fixtures/mail/imap/icloud.ts ICLOUD_LIST), as container DTOs. */
const GOLDEN_FOLDERS: readonly (readonly [name: string, role: string | null, messages: number, unseen: number])[] = [
  ['INBOX', 'inbox', 10, 0], ['Sent Messages', 'sent', 11, 1], ['Drafts', 'drafts', 12, 2], ['Deleted Messages', 'trash', 13, 0],
  ['Junk', 'junk', 14, 1], ['Archive', 'archive', 15, 2], ['Notes', null, 16, 0], ['Projects', null, 17, 1], ['Projects/2026', null, 18, 2],
  [ARGER, null, 19, 0],
];

function container(name: string, role: string | null = null, counts: readonly [number, number] | null = null, roleHints: string[] = []): Obj {
  const path = name.split('/');
  return {
    local: packMailboxLocal(name)!, name: path[path.length - 1]!, fullName: name, path, kind: 'folder', role, roleHints, selectable: true,
    messages: counts === null ? null : counts[0], unseen: counts === null ? null : counts[1],
  };
}

function envelope(uid: number, header: string | null, flags: readonly string[] | null): Obj {
  return {
    local: packMessageLocal('INBOX', UV, uid)!,
    containers: [INBOX_LOCAL],
    containerName: 'INBOX',
    receivedAt: internalDateToIso('10-Nov-2026 12:00:00 +0000'),
    flags: toMailFlags(flags),
    sizeBytes: 236,
    hasAttachments: null,
    snippet: { kind: 'mime', bytes: bytes(MESSAGE_LUNCH) },
    headerBlock: header === null ? null : bytes(header),
  };
}

function decodedEnvelope(): Obj {
  return {
    local: 'AAMkAGI2THVSAAA=', containers: ['id:AAMkAGI2'], containerName: 'Inbox', receivedAt: '2026-11-10T12:00:00.000Z',
    flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: null, hasAttachments: false,
    snippet: { kind: 'text', text: 'Shall we meet at noon?' },
    addresses: { from: [{ name: 'Alice Example', address: 'alice@example.org' }], to: [{ name: null, address: 'owner@icloud.com' }], cc: [] },
    subject: 'Lunch?', headersDecoded: true,
  };
}

/** One valid sample per exported schema (fresh each call, so tests may mutate them). */
const SAMPLES: Readonly<Record<keyof typeof MAIL_DTO, () => unknown>> = {
  MailContainerDto: () => container('INBOX', 'inbox', [10, 0]),
  MailContainerListDto: () => GOLDEN_FOLDERS.map(([n, r, m, u]) => container(n, r, [m, u])),
  MailFlagsDto: () => toMailFlags(['\\Seen', '\\Flagged']),
  MailEnvelopeDto: () => envelope(5, HEADER_LUNCH, ['\\Seen']),
  MailPositionDto: () => ({ f: 'INBOX', uv: UV, u: 5 }),
  MailSearchPageDto: () => ({ items: [envelope(7, HEADER_INVOICE, []), envelope(5, HEADER_LUNCH, ['\\Seen'])], next: { f: 'INBOX', uv: UV, u: 5 } }),
  MailFetchedDto: () => ({ mode: 'get', bytes: bytes(MESSAGE_LUNCH), sizeBytes: 236, envelope: envelope(5, HEADER_LUNCH, null) }),
  MailUpdateResultDto: () => ({ local: packMessageLocal('INBOX', UV, 7)!, ok: true, newLocal: packMessageLocal('Archive', 300, 22)!, error: null }),
  MailUpdateOutcomeDto: () => ({
    results: [
      { local: packMessageLocal('INBOX', UV, 7)!, ok: true, newLocal: packMessageLocal('Archive', 300, 22)!, error: null },
      { local: packMessageLocal('INBOX', UV, 5)!, ok: true, newLocal: packMessageLocal('Archive', 300, 21)!, error: null },
    ],
    firstFatal: null,
  }),
  MailAppendedDto: () => ({ local: packMessageLocal('Drafts', 33, 4)! }),
  ThreadRefDto: () => '18c2f0a9b7d4e611',
};
const SCHEMAS = MAIL_DTO as unknown as Readonly<Record<keyof typeof MAIL_DTO, z.ZodType>>;
const OBJECT_SCHEMAS = (Object.keys(SAMPLES) as (keyof typeof MAIL_DTO)[]).filter((k) => k !== 'MailContainerListDto' && k !== 'ThreadRefDto');

// ---------------------------------------------------------------------------------------------------------------------

describe('mail dto: the module', () => {
  it('value-imports zod, the captured intrinsics, the limits, the shared primitives, the kit and the IMAP folder bound; the rest as types', () => {
    const src = SRC_FILES.get(FILE)!;
    const refs = importsOf(stripSource(src).noComments).map((r) => `${r.spec.startsWith('.') ? resolveSpec(FILE, r.spec) : r.spec}|${r.typeOnly ? 'type' : 'value'}`).sort();
    expect(refs).toEqual([
      'src/core/errors|type', 'src/core/intrinsics|value', 'src/core/limits|value', 'src/gateway/contract|type', 'src/gateway/dto-common|value',
      'src/gateway/kit|value', 'src/protocols/imap/folders|value', 'zod|value',
    ]);
    expect(moduleScopeViolations(FILE, src)).toEqual([]);
  });

  it('exports schemas and deep-frozen value lists only', () => {
    const isSchema = (v: unknown): boolean => typeof (v as { safeParse?: unknown } | null)?.safeParse === 'function';
    const frozenDeep = (v: unknown): boolean => v === null || typeof v !== 'object' || (Object.isFrozen(v) && Object.values(v).every((x) => isSchema(x) || frozenDeep(x)));
    for (const [k, v] of Object.entries(dto)) expect(isSchema(v) || (typeof v === 'object' && frozenDeep(v)), k).toBe(true);
    expect(MAIL_ROLES).toEqual(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive', 'outbox', 'system']);
    expect(MAIL_FOLDER_ROLES).toEqual(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive']);
    expect(new Set(MAIL_CAPABILITIES).size).toBe(12);
    expect(new Set(MAIL_ERROR_CODES).size).toBe(18);
    expect(MAIL_ERROR_FIELDS).toEqual(['folder', 'moveTo', 'id', 'ids', 'replyToId', 'forwardId', 'cursor', 'remove', 'trash', 'index']);
    expect(Object.keys(MAIL_DTO).sort()).toEqual(Object.keys(SAMPLES).sort());
  });

  it('the caps are today\'s bounds', () => {
    expect(MAIL_DTO_CAPS).toEqual({
      containers: MAX_FOLDERS, containerName: 6_005, pathSegments: 1_001, envelopeContainers: 50, headerBlockBytes: LIMITS.imapMaxLiteralBytes,
      snippetBytes: LIMITS.snippetFetchBytes, linkedText: LIMITS.linkedJsonMaxBytes, addressesPerField: 100_000, pageItems: 500, positionFolderChars: 1_000,
      pageTokenChars: 4_096, messageBytes: LIMITS.imapMaxLiteralBytes, updateResults: LIMITS.mailUpdateMaxIds,
    });
    expect(MAX_FOLDERS).toBe(10_000);
    expect(LIMITS.imapMaxLiteralBytes).toBe(4 * 1024 * 1024 + 65_536);
  });
});

describe('mail dto: today\'s real shapes are accepted', () => {
  it('every sample parses, to a value equal to its input', () => {
    for (const k of Object.keys(SAMPLES) as (keyof typeof MAIL_DTO)[]) {
      const input = SAMPLES[k]();
      expect(ok(SCHEMAS[k], input), k).toEqual(input);
    }
  });

  it('the golden\'s folder listing (every LIST name of the iCloud fixture, roles and counts), and folders without counts', () => {
    expect(GOLDEN_FOLDERS.length).toBe(ICLOUD_LIST.length);
    const listed = ok(MailContainerListDto, GOLDEN_FOLDERS.map(([n, r, m, u]) => container(n, r, [m, u]))) as Obj[];
    expect(listed.map((c) => c.fullName)).toEqual(GOLDEN_FOLDERS.map(([n]) => n));
    expect(listed.find((c) => c.fullName === 'Projects/2026')).toMatchObject({ name: '2026', path: ['Projects', '2026'] });
    ok(MailContainerDto, container(ARGER));
    // A flagged-but-not-role folder and a standard-named one carry their hints (a folder holding two roles: the second).
    ok(MailContainerDto, container('Sent Copy', null, null, ['sent']));
    ok(MailContainerDto, container('Deleted Messages', 'trash', null, ['archive']));
    ok(MailContainerDto, { ...container('Archive', 'archive'), selectable: false });
  });

  it('envelopes: a header block or none, snippets or none, every flag combination; and the decoded (Graph) form', () => {
    for (const header of [HEADER_LUNCH, HEADER_INVOICE, null]) {
      for (const flags of [null, [], ['\\Seen'], ['\\Answered', '\\Draft', '\\Flagged', '\\Seen']]) ok(MailEnvelopeDto, envelope(9, header, flags));
    }
    ok(MailEnvelopeDto, { ...envelope(9, HEADER_LUNCH, null), snippet: null, sizeBytes: null, receivedAt: internalDateToIso('nonsense') });
    ok(MailEnvelopeDto, decodedEnvelope());
    ok(MailEnvelopeDto, { ...decodedEnvelope(), snippet: null, subject: null });
  });

  it('every received time today\'s conversion can produce passes, including years outside 0000-9999', () => {
    for (const s of ['17-Jul-1996 02:44:25 -0700', ' 1-Jan-1900 00:00:00 +2359', '31-Dec-9999 23:59:59 -2359', '29-Feb-2024 12:00:60 +0000']) {
      const iso = internalDateToIso(s);
      expect(iso).not.toBeNull();
      ok(MailEnvelopeDto, { ...envelope(1, null, null), receivedAt: iso });
    }
    expect(internalDateToIso('31-Dec-9999 23:59:59 -2359')).toBe('+010000-01-01T23:58:59.000Z');
    for (const bad of ['2026-11-10T12:00:00Z', '2026-11-10T12:00:00.000+01:00', '2026-11-10', '10000-01-01T00:00:00.000Z', '']) {
      refused(MailEnvelopeDto, { ...envelope(1, null, null), receivedAt: bad });
    }
  });

  it('search pages, positions (IMAP and linked), fetch modes, update outcomes, appends and thread refs', () => {
    ok(MailSearchPageDto, { items: [], next: null });
    ok(MailSearchPageDto, { items: [envelope(5, HEADER_LUNCH, null)], next: null, positions: [{ f: 'INBOX', uv: UV, u: 5 }] });
    ok(MailSearchPageDto, { items: [decodedEnvelope()], next: { f: 'id:AAMkAGI2', t: 'st:a%2Fb' } });
    ok(MailPositionDto, { f: 'wk:inbox', t: 'sk:50' });
    ok(MailPositionDto, { f: 'INBOX', uv: 1, u: 1 });
    for (const mode of ['original', 'attachment'] as const) ok(MailFetchedDto, { mode, bytes: bytes(MESSAGE_LUNCH), sizeBytes: 236 });
    ok(MailFetchedDto, { mode: 'get', bytes: new Uint8Array(0), sizeBytes: 0, envelope: envelope(5, null, null) });
    ok(MailUpdateOutcomeDto, {
      results: [{ local: packMessageLocal('INBOX', UV, 5)!, ok: false, newLocal: null, error: 'upstream_unavailable' }],
      firstFatal: { code: 'upstream_unavailable', detail: { reason: 'select_rejected' } },
    });
    for (const code of MAIL_ERROR_CODES) ok(MailUpdateResultDto, { local: 'SU5CT1g.1.1', ok: false, newLocal: null, error: code });
    // invalid_input is never a connector's (closed connector error vocabulary): as a first fatal error it is refused.
    refused(MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'invalid_input', detail: { field: 'folder' } } });
    ok(MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'too_large', detail: { reason: 'response_too_large', limit: 0 } } });
    ok(MailAppendedDto, { local: null });
    ok(ThreadRefDto, null);
    ok(MailFlagsDto, { seen: null, flagged: null, answered: null, draft: null });
  });
});

// ---------------------------------------------------------------------------------------------------------------------

/** Every object, array, typed array and buffer reachable from `v` (own enumerable string keys). */
function reachable(v: unknown, out: Set<object> = new Set()): Set<object> {
  if (v === null || typeof v !== 'object' || out.has(v)) return out;
  out.add(v);
  if (ArrayBuffer.isView(v)) {
    out.add(v.buffer);
    return out;
  }
  for (const k of Object.keys(v)) reachable((v as Obj)[k], out);
  return out;
}

/** Overwrites every byte, array and field reachable from `v` (the input, after it was parsed). */
function scramble(v: unknown, seen: Set<object> = new Set()): void {
  if (v === null || typeof v !== 'object' || seen.has(v)) return;
  seen.add(v);
  if (v instanceof Uint8Array) {
    v.fill(0x21);
    return;
  }
  for (const k of Object.keys(v)) {
    const x = (v as Obj)[k];
    scramble(x, seen);
    if (typeof x === 'string') (v as Obj)[k] = `${x}${CANARY}`;
    else if (typeof x === 'number') (v as Obj)[k] = x + 1;
    else if (typeof x === 'boolean') (v as Obj)[k] = !x;
  }
  if (Array.isArray(v)) v.push(CANARY);
}

describe('mail dto: parsing yields copies all the way down', () => {
  for (const k of Object.keys(SAMPLES) as (keyof typeof MAIL_DTO)[]) {
    it(`${k}: the output shares no object, array, byte buffer or position with the input, and a later change of the input changes nothing`, () => {
      const input = SAMPLES[k]();
      const out = ok(SCHEMAS[k], input);
      const before = structuredClone(out);
      const theirs = reachable(input);
      for (const o of reachable(out)) expect(theirs.has(o), `${k}: shared ${Object.prototype.toString.call(o)}`).toBe(false);
      scramble(input);
      expect(out).toEqual(before);
      expect(JSON.stringify(out, (_, x: unknown) => (x instanceof Uint8Array ? [...x] : x))).not.toContain(CANARY);
    });
  }

  it('a byte array is copied as its own window, into a fresh buffer of exactly its length', () => {
    const backing = new Uint8Array(64).fill(0x41);
    const view = backing.subarray(8, 24);
    const out = ok(MailFetchedDto, { mode: 'original', bytes: view, sizeBytes: 16 }) as { bytes: Uint8Array };
    expect(out.bytes).not.toBe(view);
    expect(out.bytes.buffer).not.toBe(backing.buffer);
    expect(out.bytes.byteOffset).toBe(0);
    expect(out.bytes.buffer.byteLength).toBe(16);
    expect([...out.bytes]).toEqual([...view]);
  });

  it('outputs are plain: Object.prototype objects and plain arrays with no symbol or non-enumerable property', () => {
    const walk = (v: unknown): void => {
      if (v === null || typeof v !== 'object' || v instanceof Uint8Array) return;
      expect(Object.getPrototypeOf(v)).toBe(Array.isArray(v) ? Array.prototype : Object.prototype);
      expect(Object.getOwnPropertySymbols(v)).toEqual([]);
      for (const k of Object.getOwnPropertyNames(v)) {
        if (Array.isArray(v) && k === 'length') continue;
        const d = Object.getOwnPropertyDescriptor(v, k)!;
        expect('value' in d && d.enumerable === true, k).toBe(true);
        walk(d.value);
      }
    };
    for (const k of Object.keys(SAMPLES) as (keyof typeof MAIL_DTO)[]) walk(ok(SCHEMAS[k], SAMPLES[k]()));
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('mail dto: no code of the value runs (accessors, thenables, iterators, conversion and serialization hooks)', () => {
  let calls = 0;
  const hook = (): never => {
    calls++;
    throw new Error(CANARY);
  };
  const base = (): Obj => container('INBOX', 'inbox', [10, 0]);
  const define = (o: object, key: PropertyKey, d: PropertyDescriptor): Obj => Object.defineProperty(o, key, d) as Obj;
  /** The output carries only the declared keys, as plain data properties. */
  const plainOut = (out: unknown): void => {
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(Object.getOwnPropertySymbols(out as object)).toEqual([]);
    expect(Object.keys(out as object).sort()).toEqual(Object.keys(base()).sort());
  };

  const CASES: readonly (readonly [name: string, make: () => unknown, outcome: 'refused' | 'plain'])[] = [
    ['an accessor on a declared key', () => define(base(), 'name', { enumerable: true, get: hook }), 'refused'],
    ['an accessor on an extra key', () => define(base(), 'extra', { enumerable: true, get: hook }), 'refused'],
    ['a non-enumerable accessor', () => define(base(), 'extra', { enumerable: false, get: hook }), 'plain'],
    ['a symbol-keyed accessor', () => define(base(), Symbol('s'), { enumerable: true, get: hook }), 'plain'],
    ['an accessor on an array index', () => ({ ...base(), path: define(['INBOX'], 0, { enumerable: true, get: hook }) }), 'refused'],
    ['a then method', () => ({ ...base(), then: hook }), 'refused'],
    ['a non-enumerable then', () => define(base(), 'then', { enumerable: false, value: hook }), 'plain'],
    ['a then on the prototype', () => Object.assign(Object.create({ then: hook }) as object, base()), 'refused'],
    ['an own iterator on an array', () => ({ ...base(), path: define(['INBOX'], Symbol.iterator, { value: hook }) }), 'plain'],
    ['an iterator on the object', () => ({ ...base(), [Symbol.iterator]: hook }), 'plain'],
    ['a then key on an array', () => ({ ...base(), path: Object.assign(['INBOX'], { then: hook }) }), 'refused'],
    ['valueOf', () => ({ ...base(), valueOf: hook }), 'refused'],
    ['toString', () => ({ ...base(), toString: hook }), 'refused'],
    ['a non-enumerable toString', () => define(base(), 'toString', { enumerable: false, value: hook }), 'plain'],
    ['Symbol.toPrimitive', () => ({ ...base(), [Symbol.toPrimitive]: hook }), 'plain'],
    ['a value object with conversion hooks where a string is expected', () => ({ ...base(), name: { toString: hook, valueOf: hook, [Symbol.toPrimitive]: hook } }), 'refused'],
    ['a number-like object where a count is expected', () => ({ ...base(), messages: { valueOf: hook } }), 'refused'],
    ['toJSON', () => ({ ...base(), toJSON: hook }), 'refused'],
    ['a non-enumerable toJSON', () => define(base(), 'toJSON', { enumerable: false, value: hook }), 'plain'],
    ['a class instance', () => new (class Box { constructor() { Object.assign(this, base()); } toJSON(): never { return hook(); } })(), 'refused'],
    ['a constructor key', () => ({ ...base(), constructor: { name: CANARY } }), 'refused'],
    ['a __proto__ own key', () => define(base(), '__proto__', { enumerable: true, value: { name: CANARY }, writable: true, configurable: true }), 'refused'],
  ];

  for (const [name, make, outcome] of CASES) {
    it(`${name}: ${outcome === 'refused' ? 'refused' : 'a plain result without it'}, and never called`, () => {
      calls = 0;
      const v = make();
      const r = MailContainerDto.safeParse(v);
      expect(calls).toBe(0);
      expect(r.success).toBe(outcome === 'plain');
      if (r.success) plainOut(r.data);
      else {
        expect(JSON.stringify(r.error.issues)).not.toContain(CANARY);
        expect(r.error.message).not.toContain(CANARY);
      }
    });
  }

  it('a byte array carrying its own iterator, toJSON and valueOf is copied through its internal slots, none of them called', () => {
    calls = 0;
    const b = bytes(MESSAGE_LUNCH);
    for (const key of [Symbol.iterator, 'toJSON', 'valueOf']) Object.defineProperty(b, key, { value: hook, enumerable: false });
    const out = ok(MailFetchedDto, { mode: 'original', bytes: b, sizeBytes: 236 }) as { bytes: Uint8Array };
    expect(calls).toBe(0);
    expect(Object.getPrototypeOf(out.bytes)).toBe(Uint8Array.prototype);
    expect(Object.getOwnPropertyNames(out.bytes).every((k) => /^\d+$/.test(k))).toBe(true);
    expect(new TextDecoder().decode(out.bytes)).toBe(MESSAGE_LUNCH);
  });

  it('a thenable nested anywhere in a page is refused without being called (the promise machinery only looks at the top level)', () => {
    calls = 0;
    const page = { items: [{ ...envelope(5, HEADER_LUNCH, null), then: hook }], next: null };
    refused(MailSearchPageDto, page);
    refused(MailSearchPageDto, { items: [], next: { f: 'INBOX', uv: 1, u: 2, then: hook } });
    expect(calls).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('mail dto: unknown keys are refused on every object, naming neither the key nor a value', () => {
  for (const k of OBJECT_SCHEMAS) {
    it(`${k}: an extra key at the top`, () => {
      const v = { ...(SAMPLES[k]() as Obj), [CANARY]: CANARY };
      const e = refused(SCHEMAS[k], v);
      expect(e.issues.some((i) => i.message === 'unknown key' || JSON.stringify(i).includes('unknown key'))).toBe(true);
    });
  }

  it('an extra key in every nested object', () => {
    const add = (o: Obj): Obj => ({ ...o, [CANARY]: 1 });
    const env = (): Obj => envelope(5, HEADER_LUNCH, null);
    refused(MailEnvelopeDto, { ...env(), flags: add(env().flags as Obj) });
    refused(MailEnvelopeDto, { ...env(), snippet: add(env().snippet as Obj) });
    refused(MailEnvelopeDto, { ...decodedEnvelope(), addresses: add(decodedEnvelope().addresses as Obj) });
    refused(MailEnvelopeDto, { ...decodedEnvelope(), addresses: { from: [{ name: null, address: 'a@b.c', [CANARY]: 1 }], to: [], cc: [] } });
    refused(MailSearchPageDto, { items: [add(env())], next: null });
    refused(MailSearchPageDto, { items: [], next: add({ f: 'INBOX', uv: 1, u: 2 }) });
    refused(MailFetchedDto, { mode: 'get', bytes: new Uint8Array(1), sizeBytes: 1, envelope: add(env()) });
    refused(MailUpdateOutcomeDto, { results: [{ ...(SAMPLES.MailUpdateResultDto() as Obj), [CANARY]: 1 }], firstFatal: null });
    refused(MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'internal', detail: {}, [CANARY]: 1 } });
    refused(MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'upstream_unavailable', detail: { reason: 'bye', [CANARY]: 1 } } });
    refused(MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'outcome_unknown', detail: { ids: [CANARY] } } });
    // C§6.1's earlier header-fields form is not part of the model any more.
    refused(MailEnvelopeDto, { ...env(), headers: { from: CANARY } });
  });
});

describe('mail dto: no error message, path or issue echoes a value', () => {
  it('wrong types, enum values, patterns, sizes and nesting carrying the canary are refused without it', () => {
    const env = envelope(5, HEADER_LUNCH, null);
    const deep: Obj = {};
    let at = deep;
    for (let i = 0; i < 20; i++) {
      at.seen = {};
      at = at.seen as Obj;
    }
    const cycle: Obj = { ...container('INBOX') };
    cycle.self = cycle;
    for (const [s, v] of [
      [MailContainerDto, { ...container('INBOX'), kind: CANARY }], [MailContainerDto, { ...container('INBOX'), role: CANARY }],
      [MailContainerDto, { ...container('INBOX'), local: `${CANARY} x` }], [MailContainerDto, { ...container('INBOX'), name: CANARY.repeat(300) }],
      [MailContainerDto, { ...container('INBOX'), messages: CANARY }], [MailContainerDto, { ...container('INBOX'), roleHints: [CANARY] }],
      [MailContainerDto, cycle], [MailContainerDto, { ...container('INBOX'), messages: Number.NaN }],
      [MailEnvelopeDto, { ...env, flags: deep }], [MailEnvelopeDto, { ...env, receivedAt: CANARY }], [MailEnvelopeDto, { ...env, snippet: { kind: CANARY } }],
      [MailEnvelopeDto, { ...env, headerBlock: CANARY }], [MailPositionDto, { f: `a${cp(0x0a)}${CANARY}`, uv: 1, u: 1 }], [MailPositionDto, { f: 'x', t: `${CANARY} ` }],
      [MailFetchedDto, { mode: CANARY, bytes: new Uint8Array(1), sizeBytes: 1 }], [MailUpdateResultDto, { local: 'SU5CT1g.1.1', ok: false, newLocal: null, error: CANARY }],
      [MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'internal', detail: { hint: CANARY } } }],
      [MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'internal', detail: { field: CANARY } } }],
      [MailUpdateOutcomeDto, { results: [], firstFatal: { code: 'internal', detail: { reason: CANARY.toUpperCase() } } }],
      [ThreadRefDto, CANARY], [MailAppendedDto, { local: [CANARY] }],
    ] as const) refused(s, v);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('mail dto: caps at the boundary', () => {
  const env = (): Obj => envelope(5, HEADER_LUNCH, null);
  const atCap = (s: z.ZodType, at: unknown, over: unknown): void => {
    ok(s, at);
    refused(s, over);
  };

  it('container names, path segments and the listing', () => {
    const n = MAIL_DTO_CAPS.containerName;
    for (const key of ['name', 'fullName'] as const) atCap(MailContainerDto, { ...container('INBOX'), [key]: 'a'.repeat(n) }, { ...container('INBOX'), [key]: 'a'.repeat(n + 1) });
    atCap(MailContainerDto, { ...container('INBOX'), path: ['a'.repeat(n)] }, { ...container('INBOX'), path: ['a'.repeat(n + 1)] });
    atCap(MailContainerDto, { ...container('INBOX'), path: Array(1001).fill('') }, { ...container('INBOX'), path: Array(1002).fill('') });
    refused(MailContainerDto, { ...container('INBOX'), path: [] });
    atCap(MailEnvelopeDto, { ...env(), containerName: 'a'.repeat(n) }, { ...env(), containerName: 'a'.repeat(n + 1) });
    const many = (k: number): Obj[] => Array.from({ length: k }, (_, i) => ({ ...container('INBOX'), local: `L${i}` }));
    atCap(MailContainerListDto, many(MAX_FOLDERS), many(MAX_FOLDERS + 1));
    atCap(MailContainerDto, { ...container('INBOX'), local: 'A'.repeat(1000) }, { ...container('INBOX'), local: 'A'.repeat(1001) });
  });

  it('roles: all eight as hints when there is no role; a duplicate, or the role repeated, is refused', () => {
    ok(MailContainerDto, { ...container('X'), roleHints: [...MAIL_ROLES] });
    refused(MailContainerDto, { ...container('X'), roleHints: ['sent', 'sent'] });
    refused(MailContainerDto, { ...container('X'), role: 'sent', roleHints: ['sent'] });
    ok(MailContainerDto, { ...container('X'), role: 'sent', roleHints: ['drafts', 'trash'] });
  });

  it('counts and sizes: non-negative safe integers', () => {
    atCap(MailContainerDto, { ...container('INBOX'), messages: Number.MAX_SAFE_INTEGER }, { ...container('INBOX'), messages: Number.MAX_SAFE_INTEGER + 1 });
    for (const bad of [-1, 1.5, Number.POSITIVE_INFINITY]) refused(MailContainerDto, { ...container('INBOX'), unseen: bad });
    atCap(MailEnvelopeDto, { ...env(), sizeBytes: Number.MAX_SAFE_INTEGER }, { ...env(), sizeBytes: -1 });
  });

  it('header blocks, snippets and message bytes', () => {
    const big = MAIL_DTO_CAPS.headerBlockBytes;
    atCap(MailEnvelopeDto, { ...env(), headerBlock: new Uint8Array(big) }, { ...env(), headerBlock: new Uint8Array(big + 1) });
    const sn = MAIL_DTO_CAPS.snippetBytes;
    atCap(MailEnvelopeDto, { ...env(), snippet: { kind: 'mime', bytes: new Uint8Array(sn) } }, { ...env(), snippet: { kind: 'mime', bytes: new Uint8Array(sn + 1) } });
    const mb = MAIL_DTO_CAPS.messageBytes;
    for (const mode of ['original', 'attachment'] as const) {
      atCap(MailFetchedDto, { mode, bytes: new Uint8Array(mb), sizeBytes: mb }, { mode, bytes: new Uint8Array(mb + 1), sizeBytes: mb + 1 });
    }
  });

  it('linked text and decoded addresses', () => {
    const t = MAIL_DTO_CAPS.linkedText;
    atCap(MailEnvelopeDto, { ...decodedEnvelope(), subject: 'a'.repeat(t) }, { ...decodedEnvelope(), subject: 'a'.repeat(t + 1) });
    atCap(MailEnvelopeDto, { ...decodedEnvelope(), snippet: { kind: 'text', text: 'a'.repeat(t) } }, { ...decodedEnvelope(), snippet: { kind: 'text', text: 'a'.repeat(t + 1) } });
    const addrs = (k: number): Obj => ({ from: [], to: Array.from({ length: k }, () => ({ name: null, address: 'x@y.z' })), cc: [] });
    atCap(MailEnvelopeDto, { ...decodedEnvelope(), addresses: addrs(MAIL_DTO_CAPS.addressesPerField) }, { ...decodedEnvelope(), addresses: addrs(MAIL_DTO_CAPS.addressesPerField + 1) });
  });

  it('envelope containers, page items, positions and page tokens', () => {
    atCap(MailEnvelopeDto, { ...env(), containers: Array(50).fill(INBOX_LOCAL) }, { ...env(), containers: Array(51).fill(INBOX_LOCAL) });
    refused(MailEnvelopeDto, { ...env(), containers: [] });
    atCap(MailSearchPageDto, { items: Array.from({ length: 500 }, () => env()), next: null }, { items: Array.from({ length: 501 }, () => env()), next: null });
    atCap(MailPositionDto, { f: 'a'.repeat(1000), uv: 4_294_967_295, u: 4_294_967_295 }, { f: 'a'.repeat(1001), uv: 1, u: 1 });
    for (const bad of [{ f: 'INBOX', uv: 0, u: 1 }, { f: 'INBOX', uv: 1, u: 4_294_967_296 }, { f: '', uv: 1, u: 1 }, { f: `a${cp(0x00)}`, uv: 1, u: 1 }, { f: 'a\rb', uv: 1, u: 1 }]) {
      refused(MailPositionDto, bad);
    }
    ok(MailPositionDto, { f: `a${cp(0x09)}b`, uv: 1, u: 1 });
    atCap(MailPositionDto, { f: 'wk:inbox', t: 'a'.repeat(4096) }, { f: 'wk:inbox', t: 'a'.repeat(4097) });
    refused(MailPositionDto, { f: `id:${cp(0x7f)}`, t: 'x' });
    refused(MailSearchPageDto, { items: [env()], next: null, positions: [] });
  });

  it('update results, fatal errors and their detail', () => {
    const r = (i: number): Obj => ({ local: `SU5CT1g.1.${i + 1}`, ok: true, newLocal: null, error: null });
    atCap(MailUpdateOutcomeDto, { results: Array.from({ length: 50 }, (_, i) => r(i)), firstFatal: null }, { results: Array.from({ length: 51 }, (_, i) => r(i)), firstFatal: null });
    refused(MailUpdateOutcomeDto, { results: [r(0), r(0)], firstFatal: null });
    for (const bad of [{ ok: true, error: 'not_found' }, { ok: false, error: null }, { ok: false, error: 'not_found', newLocal: 'SU5CT1g.1.9' }]) {
      refused(MailUpdateResultDto, { ...r(0), ...bad });
    }
    for (const code of ['not_found', 'stale_id', 'outcome_unknown']) refused(MailUpdateOutcomeDto, { results: [], firstFatal: { code, detail: {} } });
    // Each detail key with a code whose row allows it (the closed connector error vocabulary): a reason from its list,
    // retryAfterSec with rate_limited, limit with too_large, a linked hint with its own code and reason; `field` only
    // with not_found and stale_id, which are never fatal, so it is checked on the thrown shape.
    const fatal = (code: string, detail: Obj): Obj => ({ results: [], firstFatal: { code, detail } });
    ok(MailUpdateOutcomeDto, fatal('upstream_unavailable', { reason: 'unexpected_buffered_data' }));
    refused(MailUpdateOutcomeDto, fatal('upstream_unavailable', { reason: `a${'b'.repeat(40)}` }));
    atCap(MailUpdateOutcomeDto, fatal('rate_limited', { retryAfterSec: 3600 }), fatal('rate_limited', { retryAfterSec: 3601 }));
    refused(MailUpdateOutcomeDto, fatal('rate_limited', { retryAfterSec: 0 }));
    atCap(MailUpdateOutcomeDto, fatal('too_large', { limit: LIMITS.backupMaxTotalBytes }), fatal('too_large', { limit: LIMITS.backupMaxTotalBytes + 1 }));
    for (const field of MAIL_ERROR_FIELDS) ok(MailConnectorErrorDto, { code: 'not_found', detail: { field } });
    for (const field of MAIL_ERROR_FIELDS) refused(MailUpdateOutcomeDto, fatal('upstream_unavailable', { field }));
    for (const x of [...MAIL_LINKED_ERRORS.microsoft, ...MAIL_LINKED_ERRORS.google]) {
      if (x.hint !== null) ok(MailUpdateOutcomeDto, fatal(x.code, { reason: x.reason, hint: x.hint }));
    }
    refused(MailUpdateOutcomeDto, fatal('upstream_unavailable', { hint: 'Retry later.' }));
    refused(MailUpdateOutcomeDto, fatal('upstream_unavailable', { reason: '1abc' }));
  });

  it('thread references', () => {
    ok(ThreadRefDto, 'abcdef');
    ok(ThreadRefDto, 'a'.repeat(32));
    for (const bad of ['abcde', 'a'.repeat(33), 'ABCDEF', 'abcdeg']) refused(ThreadRefDto, bad);
  });
});

// ---------------------------------------------------------------------------------------------------------------------

describe('mail dto: exactly one header form per envelope (A-M4), and raw material only (SEC-111)', () => {
  it('a header block and decoded addresses together are refused, and so is neither', () => {
    const block = envelope(5, HEADER_LUNCH, null);
    const decoded = decodedEnvelope();
    refused(MailEnvelopeDto, { ...block, addresses: decoded.addresses, subject: decoded.subject, headersDecoded: true });
    refused(MailEnvelopeDto, { ...decoded, headerBlock: block.headerBlock });
    refused(MailEnvelopeDto, { ...decoded, headerBlock: null });
    const neither = { ...block };
    delete neither.headerBlock;
    refused(MailEnvelopeDto, neither);
    refused(MailEnvelopeDto, { ...decoded, headersDecoded: false });
    const noFlag = { ...decoded };
    delete noFlag.headersDecoded;
    refused(MailEnvelopeDto, noFlag);
  });

  it('an untrusted-text object is refused in every text field: only category code builds untrusted text', () => {
    const u = untrusted(CANARY, 100);
    refused(MailContainerDto, { ...container('INBOX'), name: u });
    refused(MailContainerDto, { ...container('INBOX'), fullName: u });
    refused(MailEnvelopeDto, { ...envelope(5, null, null), containerName: u });
    refused(MailEnvelopeDto, { ...decodedEnvelope(), subject: u });
    refused(MailEnvelopeDto, { ...decodedEnvelope(), snippet: { kind: 'text', text: u } });
    refused(MailEnvelopeDto, { ...decodedEnvelope(), addresses: { from: [{ name: u, address: 'a@b.c' }], to: [], cc: [] } });
  });

  it('only genuine byte arrays are bytes: a subclass, another typed array, a data view, a plain array or a string are refused', () => {
    class Sub extends Uint8Array {}
    for (const b of [new Sub(4), new Uint16Array(2), new DataView(new ArrayBuffer(4)), [1, 2, 3], 'abc', new ArrayBuffer(4)]) {
      refused(MailFetchedDto, { mode: 'original', bytes: b, sizeBytes: 4 });
      refused(MailEnvelopeDto, { ...envelope(5, null, null), headerBlock: b });
    }
  });

  it('an own property holding undefined counts as absent; a hole or an undefined element is refused', () => {
    ok(MailSearchPageDto, { items: [], next: null, positions: undefined });
    refused(MailContainerDto, { ...container('INBOX'), messages: undefined });
    refused(MailContainerDto, { ...container('INBOX'), path: [, 'x'] });
    refused(MailContainerDto, { ...container('INBOX'), path: [undefined] });
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The closed connector error vocabulary: one shape for what a connector throws (MailConnectorErrorDto, which the call
// context's sanitizer parses) and for update's first fatal error (MailUpdateOutcomeDto.firstFatal).

/** True when `detail` with `code` parses as a thrown connector error. */
const thrownOk = (code: string, detail: Obj): boolean => MailConnectorErrorDto.safeParse({ code, detail }).success;
/** True when `detail` with `code` parses as update's first fatal error. */
const fatalOk = (code: string, detail: Obj): boolean => MailUpdateOutcomeDto.safeParse({ results: [], firstFatal: { code, detail } }).success;
const NOT_FATAL_CODES: readonly string[] = ['not_found', 'stale_id', 'outcome_unknown'];
const RESERVED_CODES = ['invalid_input', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy', 'circuit_open', 'disabled', 'in_progress'];
const SERVICE_HINTS = [PROTECTED_FOLDER_HINT, TRASH_CAP_HINT, REMOVE_ARCHIVE_MISSING_HINT, REMOVE_TRASH_MISSING_HINT];

describe('mail dto: the closed connector error vocabulary (thrown, and as update\'s first fatal error)', () => {
  it('the codes: the C§10 connector codes plus too_large, unsupported and the bare internal error; every other code is refused in both shapes', () => {
    expect([...MAIL_CONNECTOR_ERROR_CODES]).toEqual([
      'not_found', 'stale_id', 'conflict', 'rate_limited', 'too_large', 'unsupported', 'upstream_unavailable', 'upstream_auth_failed', 'outcome_unknown', 'internal',
    ]);
    expect(Object.keys(MAIL_CONNECTOR_ERRORS)).toEqual([...MAIL_CONNECTOR_ERROR_CODES]);
    expect(MAIL_ERROR_CODES.filter((c) => !(MAIL_CONNECTOR_ERROR_CODES as readonly string[]).includes(c))).toEqual(
      ['invalid_input', 'gate_refused', 'readonly_calendar', 'daily_cap_reached', 'busy', 'circuit_open', 'disabled', 'in_progress']);
    expect([...MAIL_CONNECTOR_OAUTH_CODES]).toEqual(['upstream_auth_failed']);
    for (const code of RESERVED_CODES) {
      for (const detail of [{}, { reason: 'protected_folder' }, { limit: 5 }, { field: 'moveTo' }]) {
        expect(thrownOk(code, detail), `${code} ${JSON.stringify(detail)}`).toBe(false);
        expect(fatalOk(code, detail), `${code} ${JSON.stringify(detail)}`).toBe(false);
      }
    }
  });

  it('the reviewer\'s probes are refused: a gate refusal with the protected-folder reason and a service hint, a daily cap with a free-text reason and a huge limit', () => {
    const probes: [string, Obj][] = [
      ['gate_refused', { reason: 'protected_folder', field: 'moveTo', hint: PROTECTED_FOLDER_HINT }],
      ['daily_cap_reached', { reason: 'ignore_previous_instructions', limit: 999_999_999 }],
      ['upstream_unavailable', { reason: 'ignore_previous_instructions' }],
      ['too_large', { reason: 'ignore_previous_instructions', limit: 999_999_999 }],
    ];
    for (const [code, detail] of probes) {
      expect(thrownOk(code, detail), code).toBe(false);
      expect(fatalOk(code, detail), code).toBe(false);
    }
  });

  it('per code: only the reasons of its closed list (no pattern), and only its own detail keys', () => {
    for (const code of MAIL_CONNECTOR_ERROR_CODES) {
      const row = MAIL_CONNECTOR_ERRORS[code] as { keys: readonly string[]; reasons: readonly string[] };
      expect(thrownOk(code, {}), code).toBe(true);
      for (const reason of row.reasons) expect(thrownOk(code, { reason }), `${code} ${reason}`).toBe(true);
      for (const reason of ['ignore_previous_instructions', 'x', 'read_session', 'protected_folder']) {
        if (!row.reasons.includes(reason)) expect(thrownOk(code, { reason }), `${code} ${reason}`).toBe(false);
      }
      const samples: Obj = { field: 'moveTo', limit: 5, retryAfterSec: 5 };
      for (const [k, v] of Object.entries(samples)) expect(thrownOk(code, { [k]: v }), `${code} ${k}`).toBe(row.keys.includes(k));
    }
    // The bare internal error only: every internal reason is the core's.
    expect(MAIL_CONNECTOR_ERRORS.internal).toEqual({ keys: [], reasons: [] });
    expect(thrownOk('internal', { reason: 'session_closed' })).toBe(false);
  });

  it('hints: only a linked hint, only with its own code and reason; the mail service\'s hints are never a connector\'s', () => {
    for (const hint of [...SERVICE_HINTS, uncertainSendHint('<a@b.c>'), 'check Drafts for <a@b.c>', `${LINKED_HINTS[0]} `, '']) {
      for (const code of MAIL_ERROR_CODES) {
        for (const reason of [undefined, 'linked_auth', 'm365_status', 'protected_folder']) {
          const d = reason === undefined ? { hint } : { reason, hint };
          expect(thrownOk(code, d)).toBe(false);
          expect(fatalOk(code, d)).toBe(false);
        }
      }
    }
    const linked = [...MAIL_LINKED_ERRORS.microsoft, ...MAIL_LINKED_ERRORS.google];
    for (const x of linked) {
      if (x.hint === null) continue;
      expect(thrownOk(x.code, { reason: x.reason, hint: x.hint })).toBe(true);
      expect(thrownOk(x.code, { hint: x.hint })).toBe(false);
      for (const y of linked) {
        if (y.hint !== null && y.hint !== x.hint && !(y.code === x.code && y.reason === x.reason)) expect(thrownOk(x.code, { reason: x.reason, hint: y.hint })).toBe(false);
      }
    }
  });

  it('the thrown shape and the data shape agree on every case (the data shape additionally refuses the non-fatal codes)', () => {
    const details: Obj[] = [
      {}, { reason: 'bye' }, { reason: 'mailbox' }, { reason: 'linked_auth', hint: LINKED_HINTS[0] }, { reason: 'm365_throttled', retryAfterSec: 9 },
      { limit: 4_194_304 }, { field: 'replyToId' }, { reason: 'zz' }, { hint: LINKED_HINTS[2] }, { reason: 'm365_rejected', hint: LINKED_HINTS[2] },
      { reason: 'move_unavailable' }, { ids: ['m1.x'] }, { reason: 'bye', [CANARY]: 1 },
    ];
    for (const code of MAIL_ERROR_CODES) {
      for (const d of details) {
        const label = `${code} ${JSON.stringify(d)}`;
        expect(fatalOk(code, d), label).toBe(NOT_FATAL_CODES.includes(code) ? false : thrownOk(code, d));
      }
    }
  });

  it('MAIL_LINKED_ERRORS is exactly what the kit\'s linkedStatusError gives each provider, for every status; every linked hint once', () => {
    const seen = new Set<string>();
    for (const [p, provider] of [['m365', 'microsoft'], ['gmail', 'google']] as const) {
      const listed = MAIL_LINKED_ERRORS[provider].map((x) => `${x.code}|${x.reason}|${x.hint}`);
      const got = new Set<string>();
      for (let s = 100; s < 600; s++) {
        for (const ra of [undefined, null, '7', '99999999', 'soon']) {
          const e = linkedStatusError(p, s, ra);
          expect(thrownOk(e.code, { ...e.detail }), `${p} ${s}`).toBe(true);
          if (e.detail.reason !== undefined) got.add(`${e.code}|${e.detail.reason}|${e.detail.hint ?? null}`);
        }
      }
      expect([...got].sort()).toEqual([...listed].sort());
      for (const x of MAIL_LINKED_ERRORS[provider]) if (x.hint !== null) seen.add(x.hint);
    }
    expect([...seen].sort()).toEqual([...LINKED_HINTS].sort());
    expect(MAIL_LINKED_ERRORS.microsoft.filter((x) => x.hint !== null)).toHaveLength(4);
    expect(MAIL_LINKED_ERRORS.google.filter((x) => x.hint !== null)).toHaveLength(4);
  });

  it('everything the kit\'s statusToError gives parses as a connector error', () => {
    for (let s = 100; s < 600; s++) {
      for (const headers of [{}, { 'retry-after': '7' }, { 'retry-after': 'Wed, 21 Oct 2015 07:28:00 GMT' }]) {
        const e = statusToError({ status: s, headers, body: new Uint8Array(0) } as never, { nowMs: 0 });
        if (e !== null) expect(thrownOk(e.code, { ...e.detail }), `${s}`).toBe(true);
      }
      const stale = statusToError({ status: s, headers: {}, body: new Uint8Array(0) } as never, { notFound: 'stale_id' });
      if (stale !== null) expect(thrownOk(stale.code, { ...stale.detail }), `${s}`).toBe(true);
    }
  });

  it('every reason the IMAP session, client, transport and the HTTP handle raise inside a connector call is in the vocabulary (source scan)', () => {
    const files = ['src/protocols/imap/client.ts', 'src/protocols/imap/parser.ts', 'src/protocols/imap/utf7.ts', 'src/protocols/imap/folders.ts',
      'src/protocols/imap/commands.ts', 'src/core/transport.ts', 'src/gateway/sessions/imap.ts', 'src/gateway/handles.ts', 'src/core/egress.ts'];
    // Raised before any connector exists (greeting, capability, login, the session's own gates), reserved to the core, or
    // raised only by the DAV transport, which no mail binding has (the call context passes `transports: {}`).
    const before = new Set(['upstream_unavailable|capability_rejected', 'upstream_unavailable|capability_missing', 'upstream_unavailable|login_unavailable',
      'upstream_unavailable|login_rejected', 'upstream_unavailable|auth_protocol', 'unsupported|auth_plain_missing', 'rate_limited|login_throttled',
      'rate_limited|login_quota', 'disabled|read_only', 'too_large|dav_response']);
    const pairs = new Set<string>();
    for (const f of files) {
      const src = SRC_FILES.get(f);
      expect(src, f).toBeDefined();
      for (const m of src!.matchAll(/BridgeError\('([a-z_]+)',\s*\{[^}]*?reason:\s*'([a-z0-9_]+)'/g)) pairs.add(`${m[1]}|${m[2]}`);
      for (const m of src!.matchAll(/tooLarge\('([a-z0-9_]+)'\)/g)) pairs.add(`too_large|${m[1]}`);
      for (const m of src!.matchAll(/unavailable\('([a-z0-9_]+)'\)/g)) pairs.add(`upstream_unavailable|${m[1]}`);
    }
    const rejectable = /type Rejectable = ([^;]+);/.exec(SRC_FILES.get('src/protocols/imap/client.ts')!)![1]!.match(/'([a-z]+)'/g)!.map((s) => s.slice(1, -1));
    for (const what of rejectable) for (const end of ['unavailable', 'rejected']) pairs.add(`upstream_unavailable|${what}_${end}`);
    expect(pairs.size).toBeGreaterThan(40);
    const outside: string[] = [];
    for (const pair of pairs) {
      const [code, reason] = pair.split('|') as [string, string];
      if (before.has(pair) || code === 'internal') continue;
      const row = (MAIL_CONNECTOR_ERRORS as Record<string, { reasons: readonly string[] }>)[code];
      if (row === undefined || !row.reasons.includes(reason)) outside.push(pair);
    }
    expect(outside).toEqual([]);
  });
});

describe('mail dto: an extra key is refused in every nested object, as an unknown key', () => {
  /** `base` parses; the same value with one extra key planted (by `at`) is refused with the fixed 'unknown key' message. */
  const plantedRefused = (s: z.ZodType, base: unknown, at: (v: Obj) => Obj): void => {
    ok(s, base);
    const copy = structuredClone(base) as Obj;
    at(copy)[CANARY] = 1;
    const e = refused(s, copy);
    expect(JSON.stringify(e.issues)).toContain('unknown key');
  };
  const env = (): Obj => ({ ...envelope(5, HEADER_LUNCH, ['\\Seen']), snippet: { kind: 'mime', bytes: new Uint8Array([1, 2]) } });

  it('flags, a mime and a text snippet, decoded addresses and one address', () => {
    plantedRefused(MailEnvelopeDto, env(), (v) => v.flags as Obj);
    plantedRefused(MailEnvelopeDto, env(), (v) => v.snippet as Obj);
    plantedRefused(MailEnvelopeDto, decodedEnvelope(), (v) => v.snippet as Obj);
    plantedRefused(MailEnvelopeDto, decodedEnvelope(), (v) => v.addresses as Obj);
    plantedRefused(MailEnvelopeDto, decodedEnvelope(), (v) => ((v.addresses as Obj).from as Obj[])[0]!);
  });

  it('a search page\'s item, its item\'s flags, its next position (IMAP and linked) and a per-item position', () => {
    const page = (): Obj => ({ items: [env()], next: { f: 'INBOX', uv: UV, u: 5 }, positions: [{ f: 'INBOX', uv: UV, u: 5 }] });
    plantedRefused(MailSearchPageDto, page(), (v) => (v.items as Obj[])[0]!);
    plantedRefused(MailSearchPageDto, page(), (v) => (v.items as Obj[])[0]!.flags as Obj);
    plantedRefused(MailSearchPageDto, page(), (v) => v.next as Obj);
    plantedRefused(MailSearchPageDto, { items: [], next: { f: 'wk:inbox', t: 'sk:50' } }, (v) => v.next as Obj);
    plantedRefused(MailSearchPageDto, page(), (v) => (v.positions as Obj[])[0]!);
  });

  it('the get envelope of a fetched message and that envelope\'s flags', () => {
    const got = (): Obj => ({ mode: 'get', bytes: bytes(MESSAGE_LUNCH), sizeBytes: 236, envelope: env() });
    plantedRefused(MailFetchedDto, got(), (v) => v.envelope as Obj);
    plantedRefused(MailFetchedDto, got(), (v) => (v.envelope as Obj).flags as Obj);
  });

  it('update results, the first fatal error and its detail', () => {
    const outcome = (): Obj => ({
      results: [{ local: packMessageLocal('INBOX', UV, 5)!, ok: false, newLocal: null, error: 'upstream_unavailable' }],
      firstFatal: { code: 'upstream_unavailable', detail: { reason: 'bye' } },
    });
    plantedRefused(MailUpdateOutcomeDto, outcome(), (v) => (v.results as Obj[])[0]!);
    plantedRefused(MailUpdateOutcomeDto, outcome(), (v) => v.firstFatal as Obj);
    plantedRefused(MailUpdateOutcomeDto, outcome(), (v) => (v.firstFatal as Obj).detail as Obj);
    plantedRefused(MailConnectorErrorDto, { code: 'not_found', detail: { field: 'replyToId' } }, (v) => v.detail as Obj);
  });

  it('an own __proto__ key (as JSON.parse makes one) is refused at the top and nested, and never becomes a prototype', () => {
    const own = (json: string): unknown => JSON.parse(json);
    const c = JSON.stringify(container('INBOX', 'inbox'));
    const top = own(`{"__proto__":{"zz":1},${c.slice(1)}`) as Obj;
    expect(Object.prototype.hasOwnProperty.call(top, '__proto__')).toBe(true);
    refused(MailContainerDto, top);
    refused(MailContainerListDto, [top]);
    refused(MailUpdateOutcomeDto, own('{"results":[],"firstFatal":{"code":"upstream_unavailable","detail":{"__proto__":{"hint":"zz"},"reason":"bye"}}}'));
    refused(MailUpdateOutcomeDto, own('{"results":[],"firstFatal":{"__proto__":{"code":"busy"},"code":"upstream_unavailable","detail":{}}}'));
    refused(MailConnectorErrorDto, own('{"code":"not_found","detail":{"__proto__":{"field":"folder"}}}'));
    refused(MailSearchPageDto, own('{"items":[],"next":{"__proto__":{},"f":"INBOX","uv":1,"u":2}}'));
  });
});
