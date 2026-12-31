// The request checker's OPT-IN legacy DAV spellings (src/gateway/routes.ts `CheckOptions.davLegacySpellings`; GATEWAY-CONTRACTS
// C§23.7, live-shape findings R2, R4, R5; settled under decision 41 and the step's no-change rule, with no separate owner
// decision). Today's CalDAV code can send three spellings the
// checker refuses: an escaped unreserved character or a byte sequence that is not UTF-8 in a server-supplied path (R2), a
// literal percent sign (`%25`) in a path (R4), and Latin-1 characters in the entity tag it echoes in If-Match (R5). The
// calendar and contacts calls (the only setters of the option, through src/gateway/dav-call.ts) accept them exactly as
// today, behind guards, and nothing else changes (F: the CardDAV routes, judged exactly as the CalDAV ones):
//  A. WITHOUT the option the checker is the committed one, byte for byte: a corpus of requests (the recorded equivalence
//     traffic, and every spelling and guard probe below on every route of five declarations) gives outcomes whose digest
//     was pinned from the checker BEFORE the option existed.
//  B. WITH the option, on basic (DAV) endpoints only, each spelling is accepted and every guard holds (the encodings of
//     '/', '\', '.' and '%' in both letter cases, single and double encoded, alone and inside overlong UTF-8 forms, at
//     segment starts and ends, with path parameters, in item and owner captures; and a literal '%' followed by `u` or `U`,
//     such as the `%25u002e` a server honouring `%u` escapes would read as '.'; a literal '%' followed by anything else
//     that is not an escape, such as the `100%25.ics` the old client serves, is accepted; a literal '%' whose followers,
//     decoded once more, begin an escape, such as `%25%2532F`, which a third decoding reads as '/', and a segment that a
//     server decoding twice reads as a dot or an empty segment, such as `%2520..`, are refused, and so is a path in which
//     a stray byte, after the second decoding, swallows a '/' and leaves a dot segment, such as `%F1%2541/a..%3Bx`; every
//     path the option accepts reads the same after any number of decodings beyond the first).
//  C. Decoded captures stay exact: two different raw captures never decode to the same value, and a capture that is not
//     UTF-8 never decodes to the value of one that is.
//  D. The entity tag: only `if-match`, only U+00A0 to U+00FF beyond today's set, never a control character or a line break.
//  E. Nothing else moves: bearer endpoints ignore the option (their encoded-slash and sibling-route rules unchanged), and
//     the observe decorator (which never passes it) still reports these spellings as today.
import { describe, expect, it } from 'vitest';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { bindSettings, type BoundChecker, type CheckResult, checkRequest, compileManifest } from '../../../src/gateway/routes';
import { isWellFormed } from '../../../src/core/intrinsics';
import { caldav } from '../../../src/connectors/caldav/manifest';
import { caldav as caldavS4 } from '../../fixtures/frozen/caldav-manifest-s4';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { gmailMail as gmailMailS1a } from '../../fixtures/frozen/gmail-mail-manifest-s1a';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { graphMail as graphMailS1a } from '../../fixtures/frozen/graph-mail-manifest-s1a';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { icloudContacts } from '../../../src/connectors/icloud-contacts/manifest';
import { recordedRequests } from './recording';

const PUBLIC = 'bridge.test';
const XML = 'application/xml; charset=utf-8';
/** One character by its code point, so that this file stays ASCII (no raw invisible character can hide in it). */
const C = (cp: number): string => String.fromCodePoint(cp);

interface RouteLike { readonly name: string; readonly method: string; readonly headers?: readonly string[]; readonly maxBodyBytes?: number }
interface Bed {
  readonly id: string;
  readonly checker: BoundChecker;
  readonly endpoints: readonly { readonly name: string; readonly routes: readonly RouteLike[] }[];
}

function bed(decl: ConnectorManifestDecl, settings: unknown = {}): Bed {
  const c = compileManifest(decl, PUBLIC);
  if (!c.ok) throw new Error(`${decl.id} does not compile`);
  const b = bindSettings(c.manifest, settings);
  if (!b.ok) throw new Error(`${decl.id} does not bind`);
  const http = (decl.egress.http ?? []) as readonly { readonly name: string; readonly routes: readonly RouteLike[] }[];
  return { id: decl.id, checker: b.checker, endpoints: http.map((e) => ({ name: e.name, routes: e.routes })) };
}

const BEDS = {
  calendar: bed(icloudCalendar as ConnectorManifestDecl),
  caldav: bed(caldav as ConnectorManifestDecl, { root: 'caldav.example.com' }),
  contacts: bed(icloudContacts as ConnectorManifestDecl),
  graph: bed(graphMail as ConnectorManifestDecl),
  gmail: bed(gmailMail as ConnectorManifestDecl),
} as const;

/**
 * The five declarations as they were at the committed S1a checker (6ed6358): the Graph and Gmail declarations are the frozen
 * copies (test/fixtures/frozen), since step S2 gave the live ones write routes, which changed the corpus (not the checker's
 * answers on the old requests). The generic CalDAV declaration is the frozen copy too (unchanged from S1a to S4), since step
 * S5a gave the live one wide routes; iCloud's two are the live ones, whose routes must answer exactly as before. The pinned
 * digest below is of THIS corpus.
 */
const BEDS_S1A = { ...BEDS, caldav: bed(caldavS4 as ConnectorManifestDecl, { root: 'caldav.example.com' }),
  graph: bed(graphMailS1a as ConnectorManifestDecl), gmail: bed(gmailMailS1a as ConnectorManifestDecl) } as const;

/** The request a well-behaved connector would make on route `r` for `path`: today's header values, a body when allowed. */
function requestFor(r: RouteLike, path: string, headers?: Record<string, string>): Record<string, unknown> {
  const h: Record<string, string> = {};
  for (const name of r.headers ?? []) {
    if (name === 'depth') h.depth = '1';
    else if (name === 'content-type') h['content-type'] = r.method === 'PUT' ? 'text/calendar; charset=utf-8' : XML;
    else if (name === 'if-match') h['if-match'] = '"e1"';
    else if (name === 'if-none-match') h['if-none-match'] = '*';
  }
  const sent = headers ?? h;
  const body = (r.maxBodyBytes ?? 0) > 0 ? '<x/>' : null;
  return { route: r.name, method: r.method, path, ...(Object.keys(sent).length > 0 ? { headers: sent } : {}), ...(body !== null ? { body } : {}) };
}

const hex = (b: Uint8Array | null): string | null => (b === null ? null : Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(''));

/** Every field of a check's outcome, as one line (a refusal: its reason, rule and route). */
function outcome(r: CheckResult): string {
  if (!r.ok) return JSON.stringify({ ok: false, reason: r.reason, rule: r.rule, route: r.route });
  return JSON.stringify({
    ok: true, endpoint: r.endpoint, route: r.route, method: r.method, class: r.class, auth: r.auth, host: r.host, target: r.target,
    url: r.url, pathname: r.pathname, query: r.query, captures: r.captures, item: r.item, owner: r.owner, headers: r.headers,
    body: hex(r.body), maxBodyBytes: r.maxBodyBytes, maxResponseBytes: r.maxResponseBytes, inspect: r.inspect, snapshot: r.snapshot,
    requiresSnapshot: r.requiresSnapshot, overwrites: r.overwrites, conditional: r.conditional,
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// The corpus (fixed: its digest is pinned below; changing a line here needs the committed checker to recompute it)

/** Raw path segments: canonical spellings, every legacy spelling, every guard probe, and malformed text. */
const SEGMENTS: readonly string[] = [
  // plain
  'home', 'a', 'A1-b_c~d', 'x@y.z', 'a+b=c,d:e', '0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D', 'calendars', '123',
  // escapes that are canonical today
  'a%40b', 'a%3a1', 'a%3A1', 'caf%C3%A9', 'caf%c3%a9', '%E2%82%AC', 'a%20b', 'a%2Bb', 'a%3Bb', 'a%26b', 'a%21b', 'a%24b',
  'a%27b', 'a%28b', 'a%29b', 'a%2Ab', 'a%2Cb', 'a%3Db',
  // R2: escaped unreserved characters
  '%7Euser', '%7euser', 'a%2Db', 'a%2db', 'a%5Fb', 'a%5fb', '%41BC', '%61bc', '%30', '%39', 'a%7E', '%5A', '%7A',
  // R2: byte sequences that are not UTF-8
  'caf%E9', 'caf%e9', '%FF', '%ff', '%80', '%BF', '%C3%28', '%C3', '%E9%E9', '%ED%A0%80', '%F4%90%80%80', '%C2', '%E0%A0',
  '%F0%90%80',
  // overlong and out-of-range forms (a lenient decoder could read some as '/', '.', '\' or another ASCII character)
  '%C0%AF', '%c0%af', '%C0%AE', '%c0%ae', '%C0%80', '%C1%9C', '%c1%9c', '%C1%81', '%E0%80%AF', '%e0%80%af', '%E0%80%AE',
  '%E0%81%9C', '%E0%9F%BF', '%F0%80%80%AF', '%f0%80%80%af', '%F0%80%80%AE', '%F0%8F%BF%BF', '%F8%80%80%80%AF',
  '%FC%80%80%80%80%AF', '%F5%80%80%80', '%FE', '%FE%FF', 'a%C0', 'a%C0.', '%C0%AE%C0%AE', '%E0%80%AE%E0%80%AE',
  // valid UTF-8 at the boundaries of the guarded ranges
  '%E0%A0%80', '%F0%90%80%80', '%EF%BF%BF', '%F4%8F%BF%BF', '%C2%80',
  // R4: literal percent signs
  'abc%2540google.com', '%25', 'a%25', 'a%25b', '%25a', '%252F', '%252f', '%252E', '%252e', '%255C', '%255c', '%2525',
  '%25252F', '%25%32%46', '%25%32%66', '%25%32%45', '%25%32%65', '%25%35%43', '%25%35%63', '%25%32%35', '%25%32F',
  '%252%46', '%25%32f', '%2%35', '%25%E9', '%25%C0%AF', '%2540', '%2541',
  // separators and dots
  '%2F', '%2f', 'a%2Fb', 'a%2fb', '%5C', '%5c', 'a%5Cb', '%2E', '%2e', '%2E%2E', '%2e%2e', '.%2E', '%2E.', '.', '..', '...',
  'a.', '.a', '..a', '..;x', '.;x', 'a;x', ';x', ';', '%2E%2E;x', '..%3Bx', 'x;%2F', 'x;..', '%EF%BC%8E',
  '%EF%BC%8E%EF%BC%8E', '%E2%80%A4', '%E2%80%A5', '%E3%80%82', '%EF%BD%A1', '%2E%7E', '%7E%2E',
  // controls and malformed text
  '%00', '%0A', '%0D', '%7F', '%09', '%1F', '%C2%85', '%C2%A0', 'a b', 'a\\b', 'a#b', 'a?b', '%G0', '%', '%2', 'a%',
  'é', 'a\u0000b', '', 'a/b', '%%', '%%32F', '%u002F',
];

const SHAPES: Readonly<Record<keyof typeof BEDS, (s: string) => readonly string[]>> = {
  calendar: (s) => [`/123/calendars/${s}/`, `/123/calendars/${s}/x.ics`, `/123/calendars/home/${s}.ics`, `/123/calendars/home/${s}`,
    `/123/calendars/home/x${s}.ics`, `/${s}/principal/`],
  caldav: (s) => [`/123/calendars/${s}/x.ics`, `/123/calendars/home/${s}.ics`],
  contacts: (s) => [`/123/carddavhome/${s}/`, `/123/carddavhome/${s}/x.vcf`, `/123/carddavhome/card/${s}.vcf`],
  graph: (s) => [`/v1.0/me/messages/${s}`, `/v1.0/me/mailFolders/${s}/messages`, `/v1.0/me/messages/${s}?$select=id`],
  gmail: (s) => [`/gmail/v1/users/me/messages/${s}`, `/gmail/v1/users/me/labels/${s}`],
};

/** Entity-tag spellings, sent in `if-match` (and once in `if-none-match` and `content-type`) on the routes that list it. */
const ETAGS: readonly string[] = [
  '"e1"', 'W/"e1"', 'e1', '*', ' * ', '\t*', `"caf${C(0xe9)}-1"`, `W/"caf${C(0xe9)}"`, `"${C(0xff)}"`, `"${C(0xa0)}x"`, `"x${C(0xa0)}"`, `${C(0xa0)}"x"`,
  '"\u0080"', '"\u0085"', '"\u009f"', `"${C(0x100)}"`, `"${C(0x20ac)}"`, `"a${C(0x2028)}b"`, `"a${C(0x2029)}b"`, '"a\rb"', '"a\nb"', '"a\r\nb"',
  '"a\u0000b"', '"a\tb"', '\t"a"', '"a"\t', '', '"x" ', ' "x"', '"é', `"${'x'.repeat(1022)}"`, `"${'é'.repeat(1022)}"`,
  `"${'é'.repeat(1023)}"`, '"\ud800"', '"\udce9"', '"é\u0001"',
];

/** The corpus: every check the equivalence pin covers, in a fixed order, as `<label>\t<outcome>` lines. */
function corpus(check: (checker: BoundChecker, endpoint: string, req: unknown) => CheckResult, beds: typeof BEDS = BEDS_S1A): string[] {
  const out: string[] = [];
  for (const [name, b] of Object.entries(beds) as [keyof typeof BEDS, Bed][]) {
    for (const s of SEGMENTS) {
      for (const path of SHAPES[name](s)) {
        for (const ep of b.endpoints) {
          for (const r of ep.routes) out.push(`${b.id} ${r.name} ${JSON.stringify(path)}\t${outcome(check(b.checker, ep.name, requestFor(r, path)))}`);
        }
      }
    }
  }
  const tagged: [Bed, string, string][] = [
    [BEDS.calendar, 'event-put', '/123/calendars/home/x.ics'], [BEDS.calendar, 'event-delete', '/123/calendars/home/x.ics'],
    [BEDS.calendar, 'event-create', '/123/calendars/home/x.ics'], [BEDS.calendar, 'calendar-probe', '/123/calendars/home/'],
    [BEDS.contacts, 'card-put', '/123/carddavhome/card/x.vcf'], [BEDS.contacts, 'card-delete', '/123/carddavhome/card/x.vcf'],
    [beds.caldav, 'event-put', '/123/calendars/home/x.ics'],
  ];
  for (const [b, route, path] of tagged) {
    const ep = b.endpoints.find((e) => e.routes.some((r) => r.name === route))!;
    const r = ep.routes.find((x) => x.name === route)!;
    const base = requestFor(r, path).headers as Record<string, string> | undefined;
    for (const tag of ETAGS) {
      for (const header of ['if-match', 'if-none-match', 'content-type']) {
        const headers = { ...(base ?? {}), [header]: tag };
        out.push(`${b.id} ${route} ${header}=${JSON.stringify(tag)}\t${outcome(check(b.checker, ep.name, requestFor(r, path, headers)))}`);
      }
    }
  }
  const hosts = ['caldav.icloud.com', 'p42-caldav.icloud.com', 'P42-caldav.icloud.com', 'p42-contacts.icloud.com', 'evil.example', 'p1234-caldav.icloud.com'];
  for (const host of hosts) {
    for (const s of ['a%40b', 'caf%E9', '%7Euser', 'abc%2540google.com']) {
      const r = BEDS.calendar.endpoints[0]!.routes.find((x) => x.name === 'event-get')!;
      const req = { ...requestFor(r, `/123/calendars/home/${s}.ics`), host };
      out.push(`host ${host} ${s}\t${outcome(check(BEDS.calendar.checker, 'caldav', req))}`);
    }
  }
  const ENDPOINT: Readonly<Record<string, [Bed, string] | undefined>> = {
    'icloud-calendar': [BEDS.calendar, 'caldav'], 'icloud-contacts': [BEDS.contacts, 'carddav'], 'graph-mail': [beds.graph, 'graph'],
    'gmail-mail': [beds.gmail, 'gmail'],
  };
  for (const q of recordedRequests()) {
    const at = ENDPOINT[q.decl];
    if (at === undefined) continue;
    const [b, endpoint] = at;
    const lower = Object.fromEntries(Object.entries(q.rawHeaders).map(([k, v]) => [k.toLowerCase(), v]));
    for (const r of b.endpoints.flatMap((e) => e.routes).filter((x) => x.method === q.method)) {
      const req = {
        route: r.name, method: q.method, path: q.target, host: q.rawHost, ...(q.kind === 'dav' ? { headers: lower } : {}),
        ...(q.bodyText !== null ? { body: q.bodyText } : {}),
      };
      out.push(`recorded ${q.scenario}#${q.index} ${r.name}\t${outcome(check(b.checker, endpoint, req))}`);
    }
  }
  return out;
}

async function digest(lines: readonly string[]): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(lines.join('\n')));
  return Array.from(new Uint8Array(buf), (x) => x.toString(16).padStart(2, '0')).join('');
}

/** Pinned from the committed checker (src/gateway/routes.ts at git HEAD, blob sha256 2f40df6c…a5691, before the option
 *  existed), by running this corpus against it. */
const PINNED = { checks: 25_799, accepted: 1_862, digest: 'aa23afb4a43d13b22f4097b295fbe6d3fb7c0e2f45aab07edc221732392d6163' };
/** Pinned at S2 from the S2 checker over the live declarations (see the test that uses it). */
// Re-pinned in the S2 fix pass (finding C-4): folder-get no longer accepts a lowercase word, so the 8 recorded
// well-known reads are no longer accepted under folder-get (was accepted 1,899, digest b778c9aa…6a6e).
// Re-pinned at S5a: the generic CalDAV declaration (the `caldav` bed) now takes any server's paths and asks /.well-known, so
// it accepts more and is asked more; PINNED, built over the frozen S4 copy of it, did not move (was 28,715 checks, 1,891
// accepted, digest 6d403abc…28b3).
const PINNED_LIVE = { checks: 29_057, accepted: 2_065, digest: 'e98782279636376d02fa745eca5088e5e0f1707f91c0a60b72357784c41ea643' };

// =====================================================================================================================
describe('A. without the option the checker answers exactly as the committed one', () => {
  it('the corpus digest without the option is the one pinned from the committed checker', async () => {
    const lines = corpus((c, e, r) => checkRequest(c, e, r));
    const accepted = lines.filter((l) => l.includes('\t{"ok":true')).length;
    expect({ checks: lines.length, accepted, digest: await digest(lines) }).toEqual(PINNED);
  });

  // Pinned at S2 from THIS checker (not from a committed one: the S1a checker cannot compile the live write routes). It guards
  // the live declarations from here on; the test above is what ties the checker to the committed one.
  it('the corpus over the live declarations (with the S2 write routes) is stable', async () => {
    const lines = corpus((c, e, r) => checkRequest(c, e, r), BEDS);
    const accepted = lines.filter((l) => l.includes('\t{"ok":true')).length;
    expect({ checks: lines.length, accepted, digest: await digest(lines) }).toEqual(PINNED_LIVE);
  });
});

// =====================================================================================================================
const LEGACY = { davLegacySpellings: true } as const;
const route = (b: Bed, name: string): RouteLike => b.endpoints.flatMap((e) => e.routes).find((r) => r.name === name)!;
const endpointOf = (b: Bed, name: string): string => b.endpoints.find((e) => e.routes.some((r) => r.name === name))!.name;
/** One request on a named route of the calendar bed, with today's headers (overridable) and optionally the option. */
function check(name: string, path: string, o: { legacy?: boolean; headers?: Record<string, string>; b?: Bed } = {}): CheckResult {
  const b = o.b ?? BEDS.calendar;
  const r = route(b, name);
  const base = requestFor(r, path).headers as Record<string, string> | undefined;
  const req = requestFor(r, path, o.headers === undefined ? base : { ...(base ?? {}), ...o.headers });
  return checkRequest(b.checker, endpointOf(b, name), req, {}, o.legacy === true ? LEGACY : undefined);
}
const ruleOf = (r: CheckResult): string => (r.ok ? 'accepted' : r.rule);

describe('B. with the option, on the calendar routes: the three spellings are accepted exactly as written', () => {
  it.each([
    ['R2: an escaped unreserved character', '/123/calendars/home/%7Euser-1.ics', '~user-1.ics', 'path_noncanonical_escape'],
    ['R2: an escaped letter', '/123/calendars/home/%41BC.ics', 'ABC.ics', 'path_noncanonical_escape'],
    ['R2: a Latin-1 byte (not UTF-8)', '/123/calendars/home/caf%E9.ics', 'caf\udce9.ics', 'path_percent_invalid'],
    ['R2: lower-case hex of the same byte', '/123/calendars/home/caf%e9.ics', 'caf\udce9.ics', 'path_percent_invalid'],
    ['R4: an escaped percent sign', '/123/calendars/home/abc%2540google.com.ics', 'abc%40google.com.ics', 'path_double_encoding'],
    ['R4 then R2', '/123/calendars/home/a%25%34%31.ics', 'a%41.ics', 'path_double_encoding'],
  ] as const)('%s', (_label, path, item, without) => {
    expect(ruleOf(check('event-get', path))).toBe(without);
    const r = check('event-get', path, { legacy: true });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.url).toBe(`https://caldav.icloud.com${path}`);
    expect(r.pathname).toBe(path);
    expect(r.item).toBe(item);
    expect(r.captures.item!.raw).toBe(path.split('/').at(-1));
    for (const name of ['event-put', 'event-delete', 'event-etag']) expect(ruleOf(check(name, path, { legacy: true })), name).toBe('accepted');
  });

  it('R2 and R4 in the owner capture too: the owner decodes the same way, the raw path is unchanged', () => {
    const r = check('event-put', '/123/calendars/caf%E9%7E%2540/x.ics', { legacy: true });
    expect(r.ok && [r.owner, r.captures.owner!.raw]).toEqual(['caf\udce9~%40', 'caf%E9%7E%2540']);
    expect(ruleOf(check('calendar-probe', '/123/calendars/caf%E9%7E%2540/', { legacy: true }))).toBe('accepted');
  });

  it('R5: a Latin-1 entity tag in if-match (U+00A0 to U+00FF) is accepted, exactly as written', () => {
    for (const tag of [`"caf${C(0xe9)}-1"`, `W/"${C(0xff)}"`, `"${C(0xa0)}x"`, `"x${C(0xa0)}"`, `"${C(0xe9)}"`]) {
      expect(ruleOf(check('event-put', '/123/calendars/home/x.ics', { headers: { 'if-match': tag } })), tag).toBe('header_value_non_ascii');
      const r = check('event-put', '/123/calendars/home/x.ics', { legacy: true, headers: { 'if-match': tag } });
      expect(r.ok && r.headers['if-match'], tag).toBe(tag);
    }
  });

  it('the option only ever ADDS acceptance: every request accepted without it has exactly the same outcome with it', () => {
    const without = corpus((c, e, r) => checkRequest(c, e, r));
    const withOption = corpus((c, e, r) => checkRequest(c, e, r, {}, LEGACY));
    expect(withOption).toHaveLength(without.length);
    let accepted = 0;
    let added = 0;
    for (let i = 0; i < without.length; i++) {
      if (without[i]!.includes('\t{"ok":true')) {
        accepted++;
        expect(withOption[i], without[i]).toBe(without[i]);
      } else if (withOption[i]!.includes('\t{"ok":true')) {
        added++;
      }
    }
    expect(accepted).toBe(PINNED.accepted);
    expect(added).toBeGreaterThan(100);
  });
});

// =====================================================================================================================
describe('B. with the option, the guards hold (an attacker\'s spellings of "/", "\\", "." and "%")', () => {
  // Every probe sits in the item capture and in the owner capture, at a segment's start and end, and with a path parameter.
  const positions = (s: string): readonly [string, string][] => [
    [`item start ${s}`, `/123/calendars/home/${s}x.ics`], [`item end ${s}`, `/123/calendars/home/x${s}.ics`],
    [`owner start ${s}`, `/123/calendars/${s}home/x.ics`], [`owner end ${s}`, `/123/calendars/home${s}/x.ics`],
    [`owner alone ${s}`, `/123/calendars/${s}/x.ics`], [`with a parameter ${s}`, `/123/calendars/home/x${s};p=1.ics`],
  ];
  const REFUSED: readonly (readonly [string, string])[] = [
    ['%2F', 'path_encoded_separator'], ['%2f', 'path_encoded_separator'], ['%5C', 'path_encoded_separator'], ['%5c', 'path_encoded_separator'],
    ['%2E', 'path_encoded_dot'], ['%2e', 'path_encoded_dot'],
    ['%252F', 'path_double_encoding'], ['%252f', 'path_double_encoding'], ['%255C', 'path_double_encoding'], ['%255c', 'path_double_encoding'],
    ['%252E', 'path_double_encoding'], ['%252e', 'path_double_encoding'], ['%2525', 'path_double_encoding'], ['%25252F', 'path_double_encoding'],
    ['%25%32%46', 'path_double_encoding'], ['%25%32%66', 'path_double_encoding'], ['%25%35%43', 'path_double_encoding'], ['%25%35%63', 'path_double_encoding'],
    ['%25%32%45', 'path_double_encoding'], ['%25%32%65', 'path_double_encoding'], ['%25%32%35', 'path_double_encoding'], ['%25%32F', 'path_double_encoding'],
    ['%252%46', 'path_double_encoding'], ['%250D', 'path_double_encoding'], ['%2500', 'path_double_encoding'], ['%257F', 'path_double_encoding'],
    ['%25C0%25AF', 'path_double_encoding'], ['%25E9', 'path_double_encoding'], ['%25%43%30%25%41%46', 'path_double_encoding'],
    ['%C0%AF', 'path_percent_invalid'], ['%c0%af', 'path_percent_invalid'], ['%C0%AE', 'path_percent_invalid'], ['%C0%80', 'path_percent_invalid'],
    ['%C1%9C', 'path_percent_invalid'], ['%C1%81', 'path_percent_invalid'], ['%E0%80%AF', 'path_percent_invalid'], ['%e0%80%ae', 'path_percent_invalid'],
    ['%E0%81%9C', 'path_percent_invalid'], ['%E0%9F%BF', 'path_percent_invalid'], ['%F0%80%80%AF', 'path_percent_invalid'], ['%F0%80%80%AE', 'path_percent_invalid'],
    ['%F0%8F%BF%BF', 'path_percent_invalid'], ['%F8%80%80%80%AF', 'path_percent_invalid'], ['%FC%80%80%80%80%AF', 'path_percent_invalid'],
    ['%F5%80%80%80', 'path_percent_invalid'], ['%FE', 'path_percent_invalid'], ['%FF', 'path_percent_invalid'], ['%C0', 'path_percent_invalid'],
    ['%00', 'path_encoded_control'], ['%0A', 'path_encoded_control'], ['%0d', 'path_encoded_control'], ['%7F', 'path_encoded_control'],
  ];
  it.each(REFUSED)('%s is refused wherever it stands (rule %s)', (s, rule) => {
    for (const [label, path] of positions(s)) {
      for (const name of ['event-get', 'event-put', 'event-delete']) expect(ruleOf(check(name, path, { legacy: true })), `${label} ${name}`).toBe(rule);
    }
  });

  // Lone continuation bytes (80 to BF announce no sequence), so only the stripping rule can refuse these.
  it.each([
    ['..%80', 'two dots once the stray byte is dropped'], ['.%80.', 'two dots'], ['%BF..', 'two dots'], ['.%80', 'one dot'], ['...%A0', 'three dots'],
    ['..%80;x', 'two dots before a parameter'], ['%80', 'nothing at all'], ['%80%BF', 'nothing at all'], ['%80;x', 'nothing before a parameter'],
    ['%20%80', 'a space only'], ['%EF%BC%8E%80', 'a fullwidth dot'], ['%E2%80%A4%80', 'a one-dot leader'], ['%E3%80%82%80', 'an ideographic full stop'],
  ] as const)('a segment that a server dropping invalid bytes would read as empty or dot-like is refused: %s (%s)', (seg, _why) => {
    expect(ruleOf(check('event-get', `/123/calendars/${seg}/x.ics`, { legacy: true }))).toBe('path_percent_invalid');
    expect(ruleOf(check('calendar-probe', `/123/calendars/${seg}/`, { legacy: true }))).toBe('path_percent_invalid');
    expect(ruleOf(check('event-get', `/123/calendars/${seg}/x.ics`))).toBe('path_percent_invalid');
  });

  it('the same with a lead byte (refused for what the segment is once the stray byte is dropped, not for standing before a separator)', () => {
    for (const seg of ['..%E9', '.%E9', '%E9', '..%E9;x', '%E9;x', '.%E9.']) {
      expect(ruleOf(check('event-get', `/123/calendars/${seg}/x.ics`, { legacy: true })), seg).toBe('path_percent_invalid');
    }
  });

  it.each([
    ['caf%E9', 'caf\udce9'], ['a%C3', 'a\udcc3'], ['a%E0%A0', 'a\udce0\udca0'], ['a%F0%90%80', 'a\udcf0\udc90\udc80'], ['a%F4%8F', 'a\udcf4\udc8f'],
  ] as const)('a stray lead byte right before a "/" is accepted (the announced length may reach the separator): %s/', (owner, value) => {
    for (const [name, path] of [['event-get', `/123/calendars/${owner}/x.ics`], ['calendar-probe', `/123/calendars/${owner}/`]] as const) {
      expect(ruleOf(check(name, path)), `${name} without the option`).toBe('path_percent_invalid');
      const r = check(name, path, { legacy: true });
      // Compared as JSON (lone surrogates escaped), so that a failure report can be sent from the test worker.
      expect(JSON.stringify(r.ok && [r.owner, r.captures.owner!.raw]), name).toBe(JSON.stringify([value, owner]));
    }
  });

  // The shapes the comparison of the old calendar service with the new one found: Latin-1 names whose accented letter is
  // within two characters of the end of a segment. Each is accepted with the option, and the decoded captures map every
  // stray byte xx to U+DCxx (legacyCaptureValue).
  it.each([
    ['calendar-probe', '/123/calendars/caf%E9/', 'caf\udce9', null],
    ['calendar-probe', '/123/calendars/caf%E91/', 'caf\udce91', null],
    ['calendar-probe', '/123/calendars/caf%E9s/', 'caf\udce9s', null],
    ['event-get', '/123/calendars/caf%E9/x.ics', 'caf\udce9', 'x.ics'],
    ['event-get', '/123/calendars/caf%E91/x.ics', 'caf\udce91', 'x.ics'],
    ['event-get', '/123/calendars/Jos%E9/x.ics', 'Jos\udce9', 'x.ics'],
    ['event-get', '/123/calendars/home/Jos%E9.ics', 'home', 'Jos\udce9.ics'],
    ['calendar-probe', '/123/calendars/caf%E9%E9/', 'caf\udce9\udce9', null],
    ['event-get', '/123/calendars/caf%E9%E8/x.ics', 'caf\udce9\udce8', 'x.ics'],
    ['event-get', '/123/calendars/caf%E9/caf%E9%E8.ics', 'caf\udce9', 'caf\udce9\udce8.ics'],
  ] as const)('a Latin-1 name the old client sends is accepted: %s %s', (name, path, owner, item) => {
    expect(ruleOf(check(name, path))).toBe('path_percent_invalid');
    const r = check(name, path, { legacy: true });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(JSON.stringify([r.pathname, r.owner])).toBe(JSON.stringify([path, owner]));
    if (item !== null) {
      expect(JSON.stringify(r.item)).toBe(JSON.stringify(item));
      for (const other of ['event-put', 'event-delete', 'event-etag']) expect(ruleOf(check(other, path, { legacy: true })), other).toBe('accepted');
    } else {
      expect(ruleOf(check('events-query', path, { legacy: true }))).toBe('accepted');
    }
  });

  it('a stray byte as the very last byte of the path passes the guards (no calendar route ends so, so it is unmatched)', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    for (const path of ['/123/calendars/caf%E9', '/123/calendars/caf%E9%E9', '/123/calendars/home/x%F0%90']) {
      expect(parseTarget(path, LEGACY).ok, path).toBe(true);
      expect(parseTarget(path).ok, path).toBe(false);
      expect(ruleOf(check('calendar-probe', path, { legacy: true })), path).toBe('path_unmatched');
    }
  });

  it('deliberately accepted: a segment that only a decoder dropping the announced bytes too would read as empty (`%E9t%E9`, `%C7a`)', () => {
    for (const [owner, value] of [['%E9t%E9', '\udce9t\udce9'], ['%C7a', '\udcc7a'], ['%E9ab', '\udce9ab']] as const) {
      const r = check('calendar-probe', `/123/calendars/${owner}/`, { legacy: true });
      expect(JSON.stringify(r.ok && r.owner), owner).toBe(JSON.stringify(value));
    }
  });

  // A decoder that drops a stray lead byte together with the bytes it announces reads these segments as dot segments
  // (`%C2a..%E9/x.ics`: only when it reads segment by segment, since across the '/' it reads `...ics`).
  it.each(['%C2a..', '%C2@.', '%E9ab..', '%E9ab.', '%E9a%80..', '%E9%E9%E9..', '%F4abc..', '%F4abc.', '%C2a.%20', '%C2a..%E9'])(
    'a segment a decoder dropping the announced bytes would read as dot-like is refused: %s',
    (owner) => {
      for (const [name, path] of [['event-get', `/123/calendars/${owner}/x.ics`], ['calendar-probe', `/123/calendars/${owner}/`]] as const) {
        expect(ruleOf(check(name, path, { legacy: true })), name).toBe('path_percent_invalid');
        expect(ruleOf(check(name, path)), `${name} without the option`).toBe('path_percent_invalid');
      }
    },
  );

  it('the same across a "/": a lead byte that swallows the separator may not join a dot segment either', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    // `%E9ab%F0/xy..`: the first segment reads as empty, then F0 swallows '/', 'x', 'y' and leaves `..`.
    expect(parseTarget('/123/calendars/%E9ab%F0/xy../', LEGACY)).toEqual({ ok: false, rule: 'path_percent_invalid' });
    expect(parseTarget('/123/calendars/%E9ab%F0/xyz../', LEGACY).ok).toBe(true);
    expect(parseTarget('/123/calendars/%E9ab%C2/x../', LEGACY).ok).toBe(true);
    expect(parseTarget('/123/calendars/%E9ab%C2/../', LEGACY)).toEqual({ ok: false, rule: 'path_dot_segment' });
  });

  // A decoder that trusts the announced length and takes the low bits of the bytes that follow, whatever they are: for
  // every lead byte and every following sequence an accepted path can hold, the combinations it reads as '.', '/' or
  // '\' are computed here independently of the checker, compared with the list the guard documents, and each refused.
  it('exhaustive: the stray lead bytes a length-trusting decoder reads as ".", "/" or "\\" are exactly the refused ones', () => {
    const CAN: number[] = [];
    for (let b = 0x20; b <= 0x7e; b++) if (b !== 0x5c) CAN.push(b);
    for (let b = 0x80; b <= 0xff; b++) CAN.push(b);
    const hx2 = (b: number): string => b.toString(16).toUpperCase().padStart(2, '0');
    const refusedAlready = (lead: number, f: readonly number[]): boolean => f.some((b) => b === 0xc0 || b === 0xc1 || b >= 0xf5)
      || (lead === 0xe0 && f[0]! >= 0x80 && f[0]! <= 0x9f) || (lead === 0xf0 && f[0]! >= 0x80 && f[0]! <= 0x8f);
    const utf8 = (bs: readonly number[]): boolean => {
      try {
        new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(new Uint8Array(bs));
        return true;
      } catch {
        return false;
      }
    };
    const found: string[] = [];
    let controls = 0;
    const consider = (lead: number, f: readonly number[], cp: number): void => {
      const dangerous = cp === 0x2e || cp === 0x2f || cp === 0x5c;
      const control = cp < 0x20 || cp === 0x7f;
      if ((!dangerous && !control) || refusedAlready(lead, f) || utf8([lead, ...f])) return;
      if (dangerous) found.push([lead, ...f].map(hx2).join(' '));
      else controls++;
    };
    for (let lead = 0xc2; lead <= 0xf4; lead++) {
      if (lead <= 0xdf) {
        for (const a of CAN) { const cp = ((lead & 0x1f) << 6) | (a & 0x3f); if (cp < 0x80) consider(lead, [a], cp); }
      } else if (lead <= 0xef) {
        for (const a of CAN) for (const b of CAN) { const cp = ((lead & 0x0f) << 12) | ((a & 0x3f) << 6) | (b & 0x3f); if (cp < 0x80) consider(lead, [a, b], cp); }
      } else {
        for (const a of CAN) {
          for (const b of CAN) {
            const hi = ((lead & 0x07) << 18) | ((a & 0x3f) << 12) | ((b & 0x3f) << 6);
            for (const c of CAN) { const cp = hi | (c & 0x3f); if (cp < 0x80) consider(lead, [a, b, c], cp); }
          }
        }
      }
    }
    const DOT_OR_SLASH = ['2E', '2F', '6E', '6F', 'AE', 'AF', 'EE', 'EF'];
    const BACKSLASH = ['9C', 'DC'];
    const DOCUMENTED = [
      ...DOT_OR_SLASH.map((d) => `E0 40 ${d}`), ...BACKSLASH.map((d) => `E0 41 ${d}`),
      ...['40', '80'].flatMap((x) => DOT_OR_SLASH.map((d) => `F0 40 ${x} ${d}`)), ...['41', '81'].flatMap((x) => BACKSLASH.map((d) => `F0 40 ${x} ${d}`)),
    ];
    expect([...found].sort()).toEqual([...DOCUMENTED].sort());
    expect(found).toHaveLength(30);
    expect(controls).toBe(285);   // computed, not refused: a control character is no separator or dot (see the guard's comment)

    const enc = (bs: readonly number[]): string => bs.map((b) => (b === 0x2e ? '.' : b === 0x2f ? '/' : `%${hx2(b)}`)).join('');
    const pathsFor = (bs: readonly number[]): readonly (readonly [string, string])[] => (bs.at(-1) === 0x2f
      ? [['event-get', `/123/calendars/a${enc(bs.slice(0, -1))}/x.ics`], ['calendar-probe', `/123/calendars/a${enc(bs.slice(0, -1))}/`]]
      : [['event-get', `/123/calendars/home/a${enc(bs)}z.ics`], ['event-get', `/123/calendars/a${enc(bs)}z/x.ics`]]);
    const listed = new Set(DOCUMENTED);
    let accepted = 0;
    // Every documented combination is refused; its neighbours (the same lead and prefix, any last byte) are refused only
    // when the last byte is C0, C1 or F5 to FF (a last byte of '%' (25) is a literal percent sign followed by the 'z'
    // that ends the name, which R4 accepts: it is neither `%u` nor an escape).
    const prefixes: number[][] = [[0xe0, 0x40], [0xe0, 0x41], [0xf0, 0x40, 0x40], [0xf0, 0x40, 0x41], [0xf0, 0x40, 0x80], [0xf0, 0x40, 0x81]];
    for (const pre of prefixes) {
      for (const y of CAN) {
        const bs = [...pre, y];
        const refused = listed.has(bs.map(hx2).join(' ')) || y === 0xc0 || y === 0xc1 || y >= 0xf5;
        for (const [name, path] of pathsFor(bs)) {
          const rule = ruleOf(check(name, path, { legacy: true }));
          expect(rule, path).toBe(refused ? 'path_percent_invalid' : 'accepted');
          if (!refused) accepted++;
        }
      }
    }
    expect(accepted).toBeGreaterThan(2_000);
  });

  // Each lead byte C2 to F4 at the start, in the middle and at the end of short owner and item names, before and after
  // '/', '.', '..', '@', spaces and escapes; for every path the option accepts, each lenient reading a server might apply.
  it('enumeration: no lenient reading of an accepted path finds a "/" or "\\" not written, or a dot segment', () => {
    const hx = (b: number): string => `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    const bytesOfPath = (p: string): number[] => {
      const o: number[] = [];
      for (let i = 0; i < p.length; i++) {
        if (p[i] === '%') { o.push(parseInt(p.slice(i + 1, i + 3), 16)); i += 2; } else o.push(p.charCodeAt(i));
      }
      return o;
    };
    /** The length of the valid UTF-8 sequence at `b[i]` (RFC 3629 table 3-7), or 0. */
    const validLen = (b: readonly number[], i: number): number => {
      const b0 = b[i]!;
      if (b0 < 0x80) return 1;
      const n = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
      if (n === 0 || i + n > b.length) return 0;
      const lo = b0 === 0xe0 ? 0xa0 : b0 === 0xf0 ? 0x90 : 0x80;
      const hi = b0 === 0xed ? 0x9f : b0 === 0xf4 ? 0x8f : 0xbf;
      if (b[i + 1]! < lo || b[i + 1]! > hi) return 0;
      for (let k = 2; k < n; k++) if (b[i + k]! < 0x80 || b[i + k]! > 0xbf) return 0;
      return n;
    };
    const charAt = (b: readonly number[], i: number, n: number): string => {
      let cp = n === 1 ? b[i]! : n === 2 ? b[i]! & 0x1f : n === 3 ? b[i]! & 0x0f : b[i]! & 0x07;
      for (let k = 1; k < n; k++) cp = cp * 64 + (b[i + k]! & 0x3f);
      return C(cp);
    };
    const announced = (x: number): number => (x >= 0xf0 && x <= 0xf4 ? 4 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xc2 && x <= 0xdf ? 2 : 1);
    type Reading = 'strip' | 'replace' | 'dropAnnounced' | 'replaceAnnounced' | 'lowBits';
    /** How a server reading `b` that way decodes it; `perSegment`: split on '/' first, so nothing is swallowed across it. */
    const read = (b: readonly number[], how: Reading): string => {
      let out = '';
      for (let i = 0; i < b.length;) {
        const n = validLen(b, i);
        if (n > 0) { out += charAt(b, i, n); i += n; continue; }
        const x = b[i]!;
        if (how === 'strip') { i++; continue; }
        if (how === 'replace') { out += C(0xfffd); i++; continue; }
        const take = Math.min(announced(x), b.length - i);
        if (how === 'dropAnnounced') { i += take; continue; }
        if (how === 'lowBits' && take === announced(x) && take > 1) {
          let cp = take === 2 ? x & 0x1f : take === 3 ? x & 0x0f : x & 0x07;
          for (let k = 1; k < take; k++) cp = cp * 64 + (b[i + k]! & 0x3f);
          out += cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff) ? C(cp) : C(0xfffd);
        } else {
          out += C(0xfffd);
        }
        i += take;
      }
      return out;
    };
    const readPerSegment = (b: readonly number[], how: Reading): string => {
      const parts: number[][] = [[]];
      for (const x of b) { if (x === 0x2f) parts.push([]); else parts.at(-1)!.push(x); }
      return parts.map((p) => read(p, how)).join('/');
    };
    const DOTS = new Set([0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61]);
    const dotLike = (s: string): boolean => {
      let d = 0;
      for (const ch of s) { const c = ch.codePointAt(0)!; if (c === 0x3b) break; if (DOTS.has(c)) d++; else if (c !== 0x20) return false; }
      return d > 0;
    };
    const PRE = ['', 'a', 'ab', 'caf', '%80', '%20', '%E9', '%C3%A9'];
    const POST = ['', 'a', 'ab', 'abc', 'abcd', '.', '..', '...', 'a..', 'ab..', 'abc..', '@', '@n', '@o', '@n@n', '@.', 'A%9C', '%80', '%80%80',
      '%20', '%20%20', '%E9', '%E9%E9', '%E9a', '%E0@n', ':', '..;x', '@%80n', '@@n', '%C2a.'];
    let accepted = 0;
    let merged = 0;
    let emptied = 0;
    const failures: string[] = [];
    for (let lead = 0xc2; lead <= 0xf4; lead++) {
      for (const pre of PRE) {
        for (const post of POST) {
          const s = `${pre}${hx(lead)}${post}`;
          const shapes: [string, string, boolean][] = [
            ['event-get', `/123/calendars/${s}/x.ics`, true], ['calendar-probe', `/123/calendars/${s}/`, false],
            ['event-get', `/123/calendars/home/${s}.ics`, true], ['event-get', `/123/calendars/${s}/${post}x.ics`, true],
            ['event-get', `/123/calendars/${pre}${hx(lead)}/${post}.ics`, true],
          ];
          for (const [name, path, isItem] of shapes) {
            if (!check(name, path, { legacy: true }).ok) continue;
            accepted++;
            const b = bytesOfPath(path);
            const slashes = path.split('/').length;
            for (const how of ['strip', 'replace', 'dropAnnounced', 'replaceAnnounced', 'lowBits'] as const) {
              for (const reading of [read(b, how), readPerSegment(b, how)]) {
                const segs = reading.split('/');
                const fail = (why: string): void => { failures.push(`${path} ${how} -> ${JSON.stringify(reading)}: ${why}`); };
                if (reading.includes('\\')) fail('a backslash');
                if (segs.length > slashes) fail('a "/" not written');
                if (segs.some(dotLike)) fail('a dot segment');
                if ((how === 'strip' || how === 'replace') && (segs.length !== slashes || segs.slice(1, -1).includes(''))) fail('other segments');
                if (segs.length < slashes) {
                  // A swallowed real '/': the reading stays in the same calendar home, and an item keeps its final 's'.
                  merged++;
                  if (segs[1] !== '123' || segs[2] !== 'calendars') fail('outside the calendar home');
                  if (isItem && !(segs.length === 4 && segs[3]!.endsWith('s'))) fail('an item not ending in its final "s"');
                } else if (segs.slice(1, -1).includes('')) {
                  emptied++;
                  if (how !== 'dropAnnounced') fail('an empty segment');
                }
              }
            }
          }
        }
      }
    }
    expect(failures.slice(0, 20)).toEqual([]);
    expect(accepted).toBeGreaterThan(30_000);
    expect(merged).toBeGreaterThan(0);    // deliberately not guarded: the ordinary shape of a Latin-1 name
    expect(emptied).toBeGreaterThan(0);   // deliberately not guarded: `%E9t%E9`
  });

  it('a stray byte that keeps its segment non-empty and not dot-like is accepted (the Latin-1 names R2 is for)', () => {
    for (const seg of ['caf%E9.ics', 'x%E9.ics', '%E9x.ics', 'a%E9%E9b.ics', 'a%80.ics', 'x%3B%E9.ics', 'a%ED%A0%80.ics', 'a%C3%28.ics']) {
      expect(ruleOf(check('event-get', `/123/calendars/home/${seg}`, { legacy: true })), seg).toBe('accepted');
    }
  });

  it('escapes in the literal parts of a route never match (a decoding server cannot be shown another route): /%63alendars/, /%31%32%33/', () => {
    for (const path of ['/123/%63alendars/home/x.ics', '/%31%32%33/calendars/home/x.ics', '/123/calendars/home/x.%69cs', '/123/calendar%73/home/']) {
      const name = path.endsWith('/') ? 'calendar-probe' : 'event-get';
      expect(ruleOf(check(name, path, { legacy: true })), path).toBe('path_unmatched');
    }
  });

  it('dot segments and the rules that do not concern escapes are unchanged under the option', () => {
    for (const [path, rule] of [
      ['/123/calendars/./x.ics', 'path_dot_segment'], ['/123/calendars/../x.ics', 'path_dot_segment'], ['/123/calendars//x.ics', 'path_empty_segment'],
      ['/123/calendars/home/xé.ics', 'path_non_ascii'], ['/123/calendars/home/x y.ics', 'path_char'], ['/123/calendars/home/x#.ics', 'path_fragment'],
      ['/123/calendars/home/x%zz.ics', 'path_percent_invalid'], ['/123/calendars/home/x%.ics', 'path_percent_invalid'], ['/123/calendars/home/x.ics?a=1', 'query_key_unknown'],
    ] as const) expect(ruleOf(check('event-get', path, { legacy: true })), path).toBe(rule);
  });

  // R4 on the bytes decoded once: a '%' there followed by `u` or `U` is refused. A server that decodes twice and also
  // honours `%u` escapes would read each `%25u002e` below as '.', and each `%25u002f` as '/': `../../999/calendars/work`.
  it.each([
    ['`%u` escapes', '%25u002e%25u002e%25u002f%25u002e%25u002e%25u002f999%25u002fcalendars%25u002fwork'],
    ['`%u` escapes with the u itself escaped', '%25%75002e%25%75002e%25%75002f%25%75002e%25%75002e%25%75002f999%25%75002fcalendars%25%75002fwork'],
    ['`%U` escapes in upper case', '%25U002E%25U002E%25U002F%25U002E%25U002E%25U002F999%25U002Fcalendars%25U002Fwork'],
    ['one `%u` escape', '%25u002e'], ['one `%U` escape', '%25U002E'], ['the u escaped', '%25%75002e'], ['the U escaped', '%25%55002E'],
    ['`%u` at the end of a name', 'abc%25u'], ['`%U` at the end of a name', 'abc%25U'], ['`%u` alone', '%25u'],
    ['`%u` followed by a letter that is no digit', 'a%25uzzzz'],
  ] as const)('a percent sign followed by u or U is refused on every route that carries it: %s', (_label, owner) => {
    for (const [name, path] of [
      ['event-get', `/123/calendars/${owner}/x.ics`], ['event-put', `/123/calendars/${owner}/x.ics`], ['event-delete', `/123/calendars/${owner}/x.ics`],
      ['calendar-probe', `/123/calendars/${owner}/`], ['event-get', `/123/calendars/home/${owner}.ics`],
    ] as const) {
      expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('path_double_encoding');
      expect(ruleOf(check(name, path)), `${name} ${path} without the option`).toBe('path_double_encoding');
    }
  });

  // What the old client served: a literal percent sign that no decoding reads as an escape (hand-written values: the
  // owner and item are the bytes decoded once).
  it.each([
    ['before a dot', '100%25', '100%'], ['before a letter that is not hexadecimal', '50%25off', '50%off'], ['before a hyphen', 'pct%25-3', 'pct%-3'],
    ['before one hexadecimal digit only', '100%257', '100%7'], ['before one hexadecimal digit and a letter that is not', 'a%25bz', 'a%bz'],
    ['at the start of a name', '%25a', '%a'], ['at the end of a name', 'abc%25', 'abc%'], ['twice in a row', '%25%25', '%%'],
    ['twice in a row inside a name', 'a%25%25b', 'a%%b'], ['before a character that is not ASCII (valid UTF-8)', 'a%25%C3%A9', 'a%é'],
    ['before a plus sign', 'a%25+b', 'a%+b'], ['before a comma and a colon', 'a%25,:b', 'a%,:b'], ['before an escaped space', 'a%25%20b', 'a% b'],
  ] as const)('a literal percent sign that is no escape is accepted with the option, and refused without it: %s', (_label, s, value) => {
    for (const name of ['event-get', 'event-put', 'event-delete']) {
      const r = check(name, `/123/calendars/home/${s}.ics`, { legacy: true });
      expect(r.ok && r.item, name).toBe(`${value}.ics`);
      const o = check(name, `/123/calendars/${s}/x.ics`, { legacy: true });
      expect(o.ok && o.owner, `${name} owner`).toBe(value);
      expect(ruleOf(check(name, `/123/calendars/home/${s}.ics`)), `${name} without the option`).toBe('path_double_encoding');
    }
    expect(ruleOf(check('calendar-probe', `/123/calendars/${s}/`, { legacy: true }))).toBe('accepted');
    expect(ruleOf(check('calendar-probe', `/123/calendars/${s}/`)), 'without the option').toBe('path_double_encoding');
  });

  it('the shapes the old client served accept with the option in the same path position the old client used', () => {
    for (const [name, path, owner, item] of [
      ['event-get', '/123/calendars/home/100%25.ics', 'home', '100%.ics'],
      ['event-put', '/123/calendars/home/50%25off.ics', 'home', '50%off.ics'],
      ['event-delete', '/123/calendars/home/pct%25-3.ics', 'home', 'pct%-3.ics'],
      ['event-get', '/123/calendars/100%257/x.ics', '100%7', 'x.ics'],
      ['event-get', '/123/calendars/%25a/x.ics', '%a', 'x.ics'],
      ['event-get', '/123/calendars/home/abc%2540google.com.ics', 'home', 'abc%40google.com.ics'],
    ] as const) {
      const r = check(name, path, { legacy: true });
      expect(r.ok && [r.owner, r.item], path).toEqual([owner, item]);
      expect(ruleOf(check(name, path)), `${path} without the option`).toBe('path_double_encoding');
    }
  });

  // A '%' followed by a stray byte (R2): a server that strips invalid bytes, or drops them with the bytes they announce, and
  // then decodes a second time would read `%25%E92F` as `%2F`. Refused; the same name with a valid UTF-8 character is not.
  it.each([
    ['a stray byte right after the percent sign', 'a%25%E92F'], ['the same with a continuation byte', 'a%25%802F'],
    ['one hexadecimal digit, then a stray byte', 'a%252%E9F'], ['a stray byte alone after it', 'a%25%E9'], ['a lead byte after it', 'a%25%F0'],
    ['a stray byte at the end of the name', 'x%25%80'],
  ] as const)('a literal percent sign followed (or, after one hexadecimal digit, followed in two) by a stray byte is refused: %s', (_label, s) => {
    for (const [name, path] of [
      ['event-get', `/123/calendars/home/${s}.ics`], ['event-put', `/123/calendars/home/${s}.ics`], ['event-delete', `/123/calendars/home/${s}.ics`],
      ['calendar-probe', `/123/calendars/${s}/`], ['event-get', `/123/calendars/${s}/x.ics`],
    ] as const) expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('path_double_encoding');
  });

  it('a percent sign next to a stray byte that does not follow it directly is accepted (the stray byte cannot join it to anything)', () => {
    for (const s of ['caf%E9%25', 'caf%E9a%25b', '%25gz%E9', '%E9%25g']) {
      expect(ruleOf(check('event-get', `/123/calendars/home/${s}.ics`, { legacy: true })), s).toBe('accepted');
    }
  });

  it.each([
    ['an escaped at sign (the old client\'s case)', 'abc%2540google.com', 'abc%40google.com'], ['an escaped letter', 'a%2541', 'a%41'],
    ['an escaped tilde', 'a%257E', 'a%7E'], ['an escaped tilde in lower-case hex', 'a%257e', 'a%7e'], ['an escaped space', 'a%2520b', 'a%20b'],
    ['the hexadecimal digits themselves escaped', 'a%25%34%31', 'a%41'],
  ] as const)('a literal percent sign followed by two hexadecimal digits naming a printable character stays accepted: %s', (_label, s, value) => {
    for (const name of ['event-get', 'event-put', 'event-delete']) {
      const r = check(name, `/123/calendars/home/${s}.ics`, { legacy: true });
      expect(r.ok && r.item, name).toBe(`${value}.ics`);
      const o = check(name, `/123/calendars/${s}/x.ics`, { legacy: true });
      expect(o.ok && o.owner, `${name} owner`).toBe(value);
    }
    expect(ruleOf(check('calendar-probe', `/123/calendars/${s}/`, { legacy: true }))).toBe('accepted');
    expect(ruleOf(check('event-get', `/123/calendars/home/${s}.ics`)), 'without the option').toBe('path_double_encoding');
  });
});

// =====================================================================================================================
describe('B. with the option, a server that decodes the path twice or more reads nothing the guard did not judge', () => {
  /** A whole owner segment on every route that carries one. */
  const asOwner = (seg: string): readonly (readonly [string, string])[] => [
    ['event-get', `/123/calendars/${seg}/E1.ics`], ['event-put', `/123/calendars/${seg}/E1.ics`], ['event-delete', `/123/calendars/${seg}/E1.ics`],
    ['calendar-probe', `/123/calendars/${seg}/`],
  ];

  it.each([
    ['%2520..', 'a space, then two dots'], ['%2520.%253B', 'a space, a dot and a parameter mark'], ['%2520%2520.', 'two spaces and a dot'],
    ['..%2520', 'two dots and a space'], ['.%2520.', 'a dot, a space, a dot'], ['%2520..;x', 'before a parameter'],
    ['..;%2541', 'two dots before a parameter that holds the escape'], ['%E9%2520..', 'after a stray byte that a stripping server drops'],
  ] as const)('a segment that a server decoding twice reads as a dot segment is refused: %s (%s)', (seg, _why) => {
    for (const [name, path] of asOwner(seg)) {
      expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('path_double_encoding');
      expect(ruleOf(check(name, path)), `${name} ${path} without the option`).not.toBe('accepted');
    }
  });

  it.each([
    ['%2520', 'a space'], ['%2520%2520', 'two spaces'], ['%2520;x', 'a space before a parameter'], [';%2541', 'nothing before a parameter that holds the escape'],
  ] as const)('a segment that a server decoding twice reads as empty or spaces only before any parameter is refused: %s (%s)', (seg, _why) => {
    for (const [name, path] of asOwner(seg)) expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('path_double_encoding');
  });

  it('a segment with a space or a parameter mark that no reading turns into a dot or an empty segment stays accepted', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    for (const seg of ['a%2520b', '%2520a', 'x%2520..', 'x..%2520', 'a.%2520.', 'a%2520;x', '%2520a;..', 'a.%253Bb']) {
      for (const path of [`/123/calendars/${seg}/E1.ics`, `/123/calendars/${seg}/`]) expect(parseTarget(path, LEGACY).ok, path).toBe(true);
    }
    // On the calendar routes, where an owner capture takes the name (one with a literal ';' takes none).
    for (const seg of ['a%2520b', '%2520a', 'x%2520..', 'x..%2520', 'a.%2520.']) {
      for (const [name, path] of asOwner(seg)) expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('accepted');
    }
  });

  it.each([
    ['home%25%2532F..%25%2532Fother', '`home%2F..%2Fother` after the second decoding, `home/../other` after the third'],
    ['home%252%2546..%252%2546other', 'the same with the first hexadecimal digit written literally'],
    ['x%25%2541%2542', '`%AB` after the second decoding'], ['x%25%2541b', '`%Ab`'], ['x%254%2542', '`%4B`'], ['x%25%25%2532F', '`%%2F`'],
    ['x%25%2575002e', '`%u002e`, a `%u` escape after the second decoding'], ['x%25%2555002E', '`%U002E`'],
  ] as const)('a literal percent sign whose followers, decoded once more, begin an escape is refused: %s (%s)', (seg, _why) => {
    for (const [name, path] of [...asOwner(seg), ['event-get', `/123/calendars/home/${seg}.ics`], ['event-put', `/123/calendars/home/${seg}.ics`]] as const) {
      expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('path_double_encoding');
      expect(ruleOf(check(name, path)), `${name} ${path} without the option`).toBe('path_double_encoding');
    }
  });

  it.each([
    ['x%25%2541', '`%A` after the second decoding: one hexadecimal digit, then no other'], ['x%25%2541z', '`%Az`'], ['x%25%2547', '`%G`'],
    ['x%25%2520', '`% `'], ['x%25%25', '`%%`'], ['100%25', 'the old client\'s'], ['50%25off', 'the old client\'s'], ['abc%2540google.com', 'the old client\'s'],
  ] as const)('a literal percent sign whose followers, decoded once more, begin no escape stays accepted: %s (%s)', (seg, _why) => {
    for (const [name, path] of [...asOwner(seg), ['event-get', `/123/calendars/home/${seg}.ics`], ['event-put', `/123/calendars/home/${seg}.ics`]] as const) {
      expect(ruleOf(check(name, path, { legacy: true })), `${name} ${path}`).toBe('accepted');
    }
  });

  // A literal '%' followed by every sequence of up to four bytes (as decoded once) from an alphabet that can assemble an
  // escape ('%', the digits 0, 2, 3, 5 and 7, 'F', 'u') or a dot or empty segment (a dot, ';', a space), with '/' and a
  // stray byte, as a whole owner segment and inside an item: every path the option accepts reads the same after two, three
  // or four decodings (standard, or also honouring `%u`), and none of those readings, with stray bytes stripped or
  // dropped with the bytes they announce, finds a '\', a '/' or a control character not written, or (in a segment that
  // holds an escaped '%') a dot-like or empty segment.
  it('enumeration: what the option accepts reads the same after any number of decodings beyond the first, and finds nothing the guard did not judge', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    const ALPHABET = [0x25, 0x30, 0x32, 0x33, 0x35, 0x37, 0x46, 0x75, 0x2e, 0x3b, 0x20, 0x2f, 0xe9];
    const spell = (b: number): string => (b === 0x25 ? '%25' : b === 0x20 ? '%20' : b >= 0x80 ? `%${b.toString(16).toUpperCase()}` : String.fromCharCode(b));
    const isHex = (c: number | undefined): boolean => c !== undefined && ((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66));
    /** One decoding of `b`: each `%` and two hexadecimal digits becomes that byte (with `u`: also `%u` and four, as UTF-8). */
    const decode = (b: readonly number[], u: boolean): number[] => {
      const o: number[] = [];
      for (let i = 0; i < b.length; i++) {
        if (b[i] === 0x25 && u && (b[i + 1] === 0x75 || b[i + 1] === 0x55) && [2, 3, 4, 5].every((k) => isHex(b[i + k]))) {
          o.push(...new TextEncoder().encode(String.fromCharCode(parseInt(String.fromCharCode(...b.slice(i + 2, i + 6)), 16))));
          i += 5;
        } else if (b[i] === 0x25 && isHex(b[i + 1]) && isHex(b[i + 2])) {
          o.push(parseInt(String.fromCharCode(b[i + 1]!, b[i + 2]!), 16));
          i += 2;
        } else {
          o.push(b[i]!);
        }
      }
      return o;
    };
    const validLen = (b: readonly number[], i: number): number => {
      const b0 = b[i]!;
      if (b0 < 0x80) return 1;
      const n = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
      if (n === 0 || i + n > b.length) return 0;
      if (b[i + 1]! < (b0 === 0xe0 ? 0xa0 : b0 === 0xf0 ? 0x90 : 0x80) || b[i + 1]! > (b0 === 0xed ? 0x9f : b0 === 0xf4 ? 0x8f : 0xbf)) return 0;
      for (let k = 2; k < n; k++) if (b[i + k]! < 0x80 || b[i + k]! > 0xbf) return 0;
      return n;
    };
    const announced = (x: number): number => (x >= 0xf0 && x <= 0xf4 ? 4 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xc2 && x <= 0xdf ? 2 : 1);
    /** A segment's bytes as text, each stray byte dropped alone ('strip') or with the bytes it announces. */
    const read = (b: readonly number[], how: 'strip' | 'dropAnnounced'): string => {
      let out = '';
      for (let i = 0; i < b.length;) {
        const n = validLen(b, i);
        if (n > 0) {
          out += new TextDecoder().decode(new Uint8Array(b.slice(i, i + n)));
          i += n;
        } else {
          i += how === 'strip' ? 1 : Math.min(announced(b[i]!), b.length - i);
        }
      }
      return out;
    };
    const DOTS = new Set([0x2e, 0xff0e, 0xfe52, 0x2024, 0x2025, 0x2026, 0x3002, 0xff61]);
    const head = (s: string): string => s.split(';')[0]!;
    const dotLike = (s: string): boolean => [...head(s)].every((c) => c === ' ' || DOTS.has(c.codePointAt(0)!)) && [...head(s)].some((c) => DOTS.has(c.codePointAt(0)!));
    const counts: Record<string, number> = {};
    const failures: string[] = [];
    const visit = (followers: number[]): void => {
      for (const path of [`/123/calendars/%25${followers.map(spell).join('')}/E1.ics`, `/123/calendars/home/x%25${followers.map(spell).join('')}.ics`]) {
        const t = parseTarget(path, LEGACY);
        const key = t.ok ? 'accepted' : t.rule;
        counts[key] = (counts[key] ?? 0) + 1;
        if (!t.ok) continue;
        const raw = [...path].map((c) => c.charCodeAt(0));
        const once = decode(raw, false);
        const rawSegments = path.split('/');
        for (const u of [false, true]) {
          const second = decode(once, u);
          for (const more of [decode(second, u), decode(decode(second, u), u)]) {
            if (more.join(',') !== second.join(',')) failures.push(`${path}: another decoding changes it (u ${u})`);
          }
          const segments: number[][] = [[]];
          for (const x of second) {
            if (x === 0x2f) segments.push([]);
            else segments.at(-1)!.push(x);
          }
          if (segments.length !== rawSegments.length) failures.push(`${path}: a '/' not written`);
          segments.forEach((seg, k) => {
            for (const how of ['strip', 'dropAnnounced'] as const) {
              const s = read(seg, how);
              if (s.includes('\\') || [...s].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)) failures.push(`${path}: ${how} reads ${JSON.stringify(s)}`);
              if (!rawSegments[k]!.includes('%25')) continue;
              if (dotLike(s) || (how === 'strip' && head(s).split(' ').join('') === '')) failures.push(`${path}: ${how} reads segment ${JSON.stringify(s)}`);
            }
          });
          // The whole path, where a stray byte can swallow a '/': read with the bytes it announces dropped, no dot-like
          // segment (a stray byte with an escaped '%' in the path; legacyPathRule R4 e).
          if (once.some((x) => x >= 0x80) && read(second, 'dropAnnounced').split('/').some(dotLike)) failures.push(`${path}: the whole path reads a dot segment`);
        }
      }
    };
    const walk = (followers: number[]): void => {
      visit(followers);
      if (followers.length < 4) for (const b of ALPHABET) walk([...followers, b]);
    };
    walk([]);
    expect(failures.slice(0, 10)).toEqual([]);
    expect(counts).toEqual(ENUMERATION_PIN);
  }, 60_000); // CPU-bound (~3.5 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default

  // A stray lead byte that, after the second decoding, swallows the bytes it announces across a '/': `%F1%2541/a..%3Bx`
  // is F1 41 2F 61 2E 2E 3B 78 after it, and a decoder that drops F1 with the three bytes it announces reads the segment
  // `..;x` (`..` once a server strips the ';' parameter). Its once-decoded twin `%F1%41/a..%3Bx` was refused by R2 e.
  it.each([
    ['%F1%2541/a..%3Bx.ics', 'the reviewed path'], ['%F1%2541/a.%3Bx.ics', 'one dot before a parameter'],
    ['%f1%2541/a..%3bx.ics', 'lower-case hexadecimal'], ['%F4%2541/a..%3Bx.ics', 'another four-byte lead'],
  ] as const)('a stray byte that swallows a "/" after the second decoding may not leave a dot segment: /123/calendars/%s (%s)', (tail, _why) => {
    const path = `/123/calendars/${tail}`;
    for (const name of ['event-get', 'event-put', 'event-delete']) expect(ruleOf(check(name, path, { legacy: true })), name).toBe('path_double_encoding');
    expect(ruleOf(check('event-get', path)), 'without the option').toBe('path_double_encoding');
  });

  it('its once-decoded twin is refused by R2 e; ordinary names and what the whole-path reading only empties stay accepted', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    expect(ruleOf(check('event-get', '/123/calendars/%F1%41/a..%3Bx.ics', { legacy: true }))).toBe('path_percent_invalid');
    for (const s of ['100%25.ics', '50%25off.ics', 'pct%25-3.ics', '100%257', '%25a', 'abc%25', '%25%25', 'abc%2540google.com.ics', 'a%2541', 'a%257E', 'a%2520b']) {
      for (const path of [`/123/calendars/home/${s}`, `/123/calendars/${s}/`, `/123/calendars/${s}/E1.ics`, `/123/calendars/caf%E9/${s}`, `/123/calendars/caf%E9/${s}/`]) {
        expect(parseTarget(path, LEGACY).ok, path).toBe(true);
      }
    }
    // Deliberately accepted: a literal dot-like segment where no stray byte is in the path (judged as without the
    // option); a swallow that leaves a name (`x..;x`); segments that the whole-path reading only empties or leaves
    // spaces only (as R2 allows).
    for (const path of ['/123/calendars/a%2540/..%3Bx.ics', '/123/calendars/x%F1%2541/a..%3Bx.ics', '/123/calendars/%E9ab/%2541/E1.ics', '/123/calendars/%F1%2541/a%2520/E1.ics']) {
      expect(parseTarget(path, LEGACY).ok, path).toBe(true);
    }
  });

  // Every four-byte, three-byte and two-byte lead, then nothing, a literal '%' or escaped letters or a letter, then '/' and
  // an item of up to four pieces from 'a', '.', ';', 'x' and an escaped space: what the option accepts holds no dot-like
  // segment when the whole path, decoded twice, is read with each stray byte and the bytes it announces dropped.
  it('enumeration: a stray lead byte before a "/", a literal percent sign and a short item', async () => {
    const { parseTarget } = await import('../../../src/gateway/routes');
    const hexValue = (c: number | undefined): number => (c === undefined ? -1 : c >= 0x30 && c <= 0x39 ? c - 0x30 : c >= 0x41 && c <= 0x46 ? c - 0x37 : c >= 0x61 && c <= 0x66 ? c - 0x57 : -1);
    const decodeOnce = (b: readonly number[]): number[] => {
      const o: number[] = [];
      for (let i = 0; i < b.length; i++) {
        if (b[i] === 0x25 && hexValue(b[i + 1]) >= 0 && hexValue(b[i + 2]) >= 0) {
          o.push(hexValue(b[i + 1]) * 16 + hexValue(b[i + 2]));
          i += 2;
        } else {
          o.push(b[i]!);
        }
      }
      return o;
    };
    const validLen = (b: readonly number[], i: number): number => {
      const b0 = b[i]!;
      if (b0 < 0x80) return 1;
      const n = b0 >= 0xc2 && b0 <= 0xdf ? 2 : b0 >= 0xe0 && b0 <= 0xef ? 3 : b0 >= 0xf0 && b0 <= 0xf4 ? 4 : 0;
      if (n === 0 || i + n > b.length) return 0;
      if (b[i + 1]! < (b0 === 0xe0 ? 0xa0 : b0 === 0xf0 ? 0x90 : 0x80) || b[i + 1]! > (b0 === 0xed ? 0x9f : b0 === 0xf4 ? 0x8f : 0xbf)) return 0;
      for (let k = 2; k < n; k++) if (b[i + k]! < 0x80 || b[i + k]! > 0xbf) return 0;
      return n;
    };
    const announced = (x: number): number => (x >= 0xf0 && x <= 0xf4 ? 4 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xc2 && x <= 0xdf ? 2 : 1);
    const dropAnnounced = (b: readonly number[]): string => {
      let out = '';
      for (let i = 0; i < b.length;) {
        const n = validLen(b, i);
        if (n > 0) {
          out += new TextDecoder().decode(new Uint8Array(b.slice(i, i + n)));
          i += n;
        } else {
          i += Math.min(announced(b[i]!), b.length - i);
        }
      }
      return out;
    };
    const dotLike = (s: string): boolean => {
      const h = s.split(';')[0]!;
      return [...h].every((c) => c === ' ' || c === '.') && h.includes('.');
    };
    const items: string[] = [];
    const grow = (s: string, depth: number): void => {
      if (depth > 0) items.push(s);
      if (depth < 4) for (const piece of ['a', '.', '%3B', 'x', '%2520']) grow(s + piece, depth + 1);
    };
    grow('', 0);
    const counts: Record<string, number> = {};
    const failures: string[] = [];
    for (const lead of ['%C2', '%E9', '%F1', '%F4']) {
      for (const middle of ['', '%2541', '%2541%2542', 'a', 'a%2541', '%25']) {
        for (const item of items) {
          const path = `/123/calendars/${lead}${middle}/${item}.ics`;
          const t = parseTarget(path, LEGACY);
          const key = t.ok ? 'accepted' : t.rule;
          counts[key] = (counts[key] ?? 0) + 1;
          if (!t.ok || !path.includes('%25')) continue;
          const twice = decodeOnce(decodeOnce([...path].map((c) => c.charCodeAt(0))));
          if (dropAnnounced(twice).split('/').some(dotLike)) failures.push(path);
        }
      }
    }
    expect(failures.slice(0, 10)).toEqual([]);
    // Computed. Before the whole-path reading of R4 e the guard accepted 64 more of these 18,720 paths (12,304), each
    // one this judge fails (`%F1%2541/a..%3B.ics`, `%F1%2541/a.%3Bx.ics`, ...), refused now with path_double_encoding.
    expect(counts).toEqual({ accepted: 12_240, path_double_encoding: 2_640, path_percent_invalid: 3_840 });
  });
});

/** The outcomes of the enumeration above (computed; a change here is a change of the guard or of the enumeration). The
 *  guard before d and e accepted 285 more of these 61,882 paths (38,900), each refused now with path_double_encoding,
 *  and the enumeration's judge finds 710 failures among them (480 paths another decoding changes, 230 dot or empty
 *  segments). */
const ENUMERATION_PIN: Readonly<Record<string, number>> = {
  accepted: 38_615, path_double_encoding: 19_411, path_empty_segment: 3_183, path_dot_segment: 235, path_percent_invalid: 438,
};

// =====================================================================================================================
describe('C. decoded captures stay exact under the option', () => {
  /** Every byte 80..FF alone and after an ASCII letter, a sample of pairs and triples, and valid sequences of each length. */
  function captures(): string[] {
    const hex = (b: number): string => `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    const out = new Set<string>();
    for (let b = 0x80; b <= 0xff; b++) { out.add(`${hex(b)}x`); out.add(`a${hex(b)}x`); out.add(`a${hex(b).toLowerCase()}x`); }
    const sample = [0x80, 0x9f, 0xa0, 0xbf, 0xc2, 0xc3, 0xdf, 0xe0, 0xe1, 0xed, 0xef, 0xf0, 0xf1, 0xf4];
    for (const a of sample) for (const b of sample) { out.add(`x${hex(a)}${hex(b)}x`); for (const c of [0x80, 0xa0, 0xbf]) out.add(`x${hex(a)}${hex(b)}${hex(c)}x`); }
    for (const v of ['%C3%A9', '%E2%82%AC', '%F0%9F%98%80', '%ED%9F%BF', '%EE%80%80', '%F4%8F%BF%BF', '%7E', '~', 'A', '%41', '%2540']) out.add(`x${v}x`);
    return [...out];
  }
  const bytesOf = (raw: string): string => {
    const out: number[] = [];
    for (let i = 0; i < raw.length; i++) {
      if (raw[i] === '%') { out.push(parseInt(raw.slice(i + 1, i + 3), 16)); i += 2; } else out.push(raw.charCodeAt(i));
    }
    return out.join(',');
  };
  /** The inverse of the decoding: each lone surrogate U+DCxx is the byte xx, every other character its UTF-8 bytes. */
  const encodeBack = (s: string): string => {
    const out: number[] = [];
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xdc80 && c <= 0xdcff) out.push(c - 0xdc00);
      else {
        const cp = s.codePointAt(i)!;
        if (cp > 0xffff) i++;
        out.push(...new TextEncoder().encode(String.fromCodePoint(cp)));
      }
    }
    return out.join(',');
  };

  it('two raw captures decode to one value only when they name the same bytes; a capture that is not UTF-8 never decodes like one that is', () => {
    const byValue = new Map<string, Set<string>>();
    let notUtf8 = 0;
    let utf8 = 0;
    for (const raw of captures()) {
      const r = check('event-get', `/123/calendars/home/${raw}.ics`, { legacy: true });
      if (!r.ok) continue;
      const value = r.item!.slice(0, -'.ics'.length);
      expect(encodeBack(value), raw).toBe(bytesOf(raw));
      const valid = isWellFormed(value);
      if (valid) utf8++; else notUtf8++;
      const isUtf8 = ((): boolean => {
        try {
          new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(new Uint8Array(bytesOf(raw).split(',').map(Number)));
          return true;
        } catch {
          return false;
        }
      })();
      expect(valid, raw).toBe(isUtf8);
      const set = byValue.get(value) ?? new Set<string>();
      set.add(bytesOf(raw));
      byValue.set(value, set);
    }
    for (const [value, bytes] of byValue) expect(bytes.size, JSON.stringify(value)).toBe(1);
    expect(notUtf8).toBeGreaterThan(300);
    expect(utf8).toBeGreaterThan(5);
  });

  it('the lone-surrogate value survives the checker\'s copy, and decoding never throws or produces a replacement character', () => {
    const r = check('event-put', '/123/calendars/caf%E9/caf%E9%E8.ics', { legacy: true });
    // `caf%E9/`: a stray byte right before a separator (compared as JSON, so that a failure report can leave the worker)
    expect(JSON.stringify(r.ok && [r.owner, r.item])).toBe(JSON.stringify(['caf\udce9', 'caf\udce9\udce8.ics']));
    const s = check('event-put', '/123/calendars/caf%E9xy/caf%E9%E8.ics', { legacy: true });
    expect(s.ok && [s.owner, s.item]).toEqual(['caf\udce9xy', 'caf\udce9\udce8.ics']);
    // `caf%E9x/`: E9 announces three bytes, and the second of them is the separator; accepted all the same.
    const x = check('event-put', '/123/calendars/caf%E9x/caf.ics', { legacy: true });
    expect(JSON.stringify(x.ok && [x.owner, x.item])).toBe(JSON.stringify(['caf\udce9x', 'caf.ics']));
    expect(r.ok && `${r.owner}${r.item}${x.ok ? x.owner : ''}`.includes(C(0xfffd))).toBe(false);
    expect(s.ok && Object.isFrozen(s.captures.item)).toBe(true);
    expect(s.ok && `${s.owner}${s.item}`.includes(C(0xfffd))).toBe(false);
  });
});

// =====================================================================================================================
describe('D. the entity tag (R5): only if-match, only U+00A0 to U+00FF beyond today\'s characters', () => {
  it.each([
    ['"\u0080"', 'header_value_control'], ['"\u0085"', 'header_value_control'], ['"\u009f"', 'header_value_control'], [`"${C(0x100)}"`, 'header_value_non_ascii'],
    [`"${C(0x20ac)}"`, 'header_value_non_ascii'], [`"a${C(0x2028)}b"`, 'header_value_non_ascii'], ['"a\rb"', 'header_value_crlf'], ['"a\nb"', 'header_value_crlf'],
    ['"a\u0000b"', 'header_value_control'], ['"a\u001fb"', 'header_value_control'], ['"a\u007fb"', 'header_value_control'], [` "${C(0xe9)}"`, 'header_value_whitespace'],
    [`"${C(0xe9)}" `, 'header_value_whitespace'], ['', 'header_value_empty'], [`"${C(0xe9).repeat(1023)}"`, 'header_value_too_long'], ['"\ud800"', 'header_value_non_ascii'],
  ] as const)('if-match %j is still refused (%s)', (tag, rule) => {
    expect(ruleOf(check('event-put', '/123/calendars/home/x.ics', { legacy: true, headers: { 'if-match': tag } }))).toBe(rule);
  });

  it('every other header keeps today\'s ASCII rule under the option', () => {
    expect(ruleOf(check('event-create', '/123/calendars/home/x.ics', { legacy: true, headers: { 'if-none-match': 'é' } }))).toBe('header_value_non_ascii');
    expect(ruleOf(check('event-put', '/123/calendars/home/x.ics', { legacy: true, headers: { 'content-type': 'text/calendar; x=é' } }))).toBe('header_value_non_ascii');
    expect(ruleOf(check('home-list', '/123/calendars/', { legacy: true, headers: { depth: 'é' } }))).toBe('header_value_non_ascii');
  });
});

// =====================================================================================================================
describe('E. nothing else moves', () => {
  it('bearer declarations ignore the option entirely (encoded slashes, sibling routes and dot-like ids included)', () => {
    // The LIVE declarations (with the S2 write routes), not the frozen S1a ones.
    const lines = (legacy: boolean): string[] => corpus((c, e, r) => checkRequest(c, e, r, {}, legacy ? LEGACY : undefined), BEDS)
      .filter((l) => l.startsWith('graph-mail ') || l.startsWith('gmail-mail '));
    const off = lines(false);
    expect(off.length).toBeGreaterThan(2_000);
    expect(lines(true)).toEqual(off);
    for (const path of ['/v1.0/me/messages/%EF%BC%8E', '/v1.0/me/messages/a%2Fchildfolders', '/v1.0/me/messages/%7Eabc', '/v1.0/me/messages/caf%E9']) {
      const r = route(BEDS.graph, 'message-meta');
      const a = checkRequest(BEDS.graph.checker, 'graph', requestFor(r, path), {});
      const b = checkRequest(BEDS.graph.checker, 'graph', requestFor(r, path), {}, LEGACY);
      expect(outcome(b), path).toBe(outcome(a));
    }
  });

  it('the option is read only as an own data property exactly `true` (a getter is never run; anything else is no option)', () => {
    let reads = 0;
    const path = '/123/calendars/home/%7Euser.ics';
    const r = route(BEDS.calendar, 'event-get');
    for (const o of [{ davLegacySpellings: 1 }, { davLegacySpellings: 'true' }, Object.create({ davLegacySpellings: true }) as object,
      { get davLegacySpellings() { reads++; return true; } }, null, 'yes']) {
      expect(ruleOf(checkRequest(BEDS.calendar.checker, 'caldav', requestFor(r, path), {}, o as never))).toBe('path_noncanonical_escape');
    }
    expect(reads).toBe(0);
  });

  it('the observe decorator never passes the option: it reports R2, R4 and R5 exactly as today', async () => {
    const { checkedEgress } = await import('../../../src/gateway/checked-egress');
    const { CONNECTOR_DECLS } = await import('../../../src/gateway/registry');
    const { captureLogger } = await import('../../fakes/test-deps');
    const { checkHost } = await import('../../../src/gateway/routes');
    const cap = captureLogger();
    const egress = { openTcp: () => { throw new Error('no'); }, linkedFetch: () => { throw new Error('no'); },
      davFetch: async (q: { url: string }) => ({ status: 207, headers: new Headers(), body: '', finalUrl: q.url }) };
    const source = { decls: CONNECTOR_DECLS, compileManifest, bindSettings, checkRequest, checkHost };
    const e = checkedEgress(egress as never, { log: cap.log, publicHostname: PUBLIC, source });
    const dav = (path: string, o: Record<string, unknown> = {}) => ({ service: 'caldav', method: 'GET', url: `https://p42-caldav.icloud.com${path}`, headers: {}, timeoutMs: 20_000, maxResponseBytes: 8_388_608, ...o });
    await e.davFetch(dav('/123/calendars/home/%7Euser-1.ics') as never);
    await e.davFetch(dav('/123/calendars/home/caf%E9.ics') as never);
    await e.davFetch(dav('/123/calendars/home/abc%2540google.com.ics', { method: 'DELETE', headers: { 'If-Match': '"e1"' } }) as never);
    await e.davFetch(dav('/123/calendars/home/PLAIN-2.ics', { method: 'PUT', headers: { 'Content-Type': 'text/calendar; charset=utf-8', 'If-Match': '"café-1"' }, body: 'BEGIN:VCALENDAR' }) as never);
    expect(cap.records().map((l) => l.code)).toEqual(['path_noncanonical_escape', 'path_percent_invalid', 'path_double_encoding', 'header_value_non_ascii']);
  });
});

// =====================================================================================================================
// F. CardDAV (D4c-contacts). The contacts call sets the option too. legacyPathRule did not change: its rules are per byte,
// per segment and per whole path and never read the extension or a fixed segment, and the card routes have the calendar
// routes' shape (`/<digits>/carddavhome/<book>/` for `/<digits>/calendars/<calendar>/`, a `.vcf` item for an `.ics` one,
// with the same capture classes). These pins re-check the derivations on card paths (routes.ts, the CardDAV paragraph of
// legacyPathRule's comment).
describe('F. the CardDAV routes: the option and its guards act on card paths exactly as on calendar paths', () => {
  const card = (name: string, path: string, o: { legacy?: boolean; headers?: Record<string, string> } = {}): CheckResult => check(name, path, { ...o, b: BEDS.contacts });
  const ITEM_ROUTES = ['card-get', 'card-etag', 'card-create', 'card-put', 'card-delete'] as const;
  const BOOK_ROUTES = ['book-list', 'multiget'] as const;

  it.each([
    ['R2: an escaped unreserved character', '/123/carddavhome/card/%7Euser-1.vcf', '~user-1.vcf', 'path_noncanonical_escape'],
    ['R2: an escaped letter', '/123/carddavhome/card/%41BC.vcf', 'ABC.vcf', 'path_noncanonical_escape'],
    ['R2: a Latin-1 byte (not UTF-8)', '/123/carddavhome/card/caf%E9.vcf', 'caf\udce9.vcf', 'path_percent_invalid'],
    ['R2: lower-case hex of the same byte', '/123/carddavhome/card/caf%e9.VCF', 'caf\udce9.VCF', 'path_percent_invalid'],
    ['R4: an escaped percent sign', '/123/carddavhome/card/abc%2540google.com.vcf', 'abc%40google.com.vcf', 'path_double_encoding'],
    ['R4 then R2', '/123/carddavhome/card/a%25%34%31.vcf', 'a%41.vcf', 'path_double_encoding'],
  ] as const)('%s', (_label, path, item, without) => {
    expect(ruleOf(card('card-get', path))).toBe(without);
    const r = card('card-get', path, { legacy: true });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.url).toBe(`https://contacts.icloud.com${path}`);
    expect(r.pathname).toBe(path);
    expect(r.item).toBe(item);
    expect(r.captures.item!.raw).toBe(path.split('/').at(-1));
    for (const name of ITEM_ROUTES) expect(ruleOf(card(name, path, { legacy: true })), name).toBe('accepted');
  });

  it('R2 and R4 in the book capture: the book decodes the same way on the book and item routes, the raw path unchanged', () => {
    const r = card('card-put', '/123/carddavhome/caf%E9%7E%2540/x.vcf', { legacy: true });
    expect(r.ok && [r.owner, r.captures.owner!.raw]).toEqual(['caf\udce9~%40', 'caf%E9%7E%2540']);
    for (const name of BOOK_ROUTES) expect(ruleOf(card(name, '/123/carddavhome/caf%E9%7E%2540/', { legacy: true })), name).toBe('accepted');
  });

  it('R5: a Latin-1 entity tag in if-match on card-put and card-delete', () => {
    for (const name of ['card-put', 'card-delete']) {
      for (const tag of [`"caf${C(0xe9)}-1"`, `W/"${C(0xff)}"`, `"${C(0xa0)}x"`]) {
        expect(ruleOf(card(name, '/123/carddavhome/card/x.vcf', { headers: { 'if-match': tag } })), tag).toBe('header_value_non_ascii');
        const r = card(name, '/123/carddavhome/card/x.vcf', { legacy: true, headers: { 'if-match': tag } });
        expect(r.ok && r.headers['if-match'], tag).toBe(tag);
      }
    }
  });

  it('parity: every corpus segment, in the item, at its end, in the book, and as the book alone, has the same rule on the card routes as on the calendar routes, with and without the option', () => {
    const pairs = (s: string): readonly (readonly [string, string, string, string])[] => [
      ['event-get', `/123/calendars/home/${s}.ics`, 'card-get', `/123/carddavhome/card/${s}.vcf`],
      ['event-get', `/123/calendars/home/x${s}.ics`, 'card-get', `/123/carddavhome/card/x${s}.vcf`],
      ['event-put', `/123/calendars/${s}/x.ics`, 'card-put', `/123/carddavhome/${s}/x.vcf`],
      ['event-delete', `/123/calendars/home/${s}x.ics`, 'card-delete', `/123/carddavhome/card/${s}x.vcf`],
      ['calendar-probe', `/123/calendars/${s}/`, 'book-list', `/123/carddavhome/${s}/`],
      ['calendar-probe', `/123/calendars/${s}/`, 'multiget', `/123/carddavhome/${s}/`],
    ];
    let compared = 0;
    let added = 0;
    for (const s of SEGMENTS) {
      for (const [calRoute, calPath, cardRoute, cardPath] of pairs(s)) {
        for (const legacy of [false, true]) {
          const cal = ruleOf(check(calRoute, calPath, { legacy }));
          const got = ruleOf(card(cardRoute, cardPath, { legacy }));
          expect(got, `${cardRoute} ${cardPath} legacy=${String(legacy)}`).toBe(cal);
          compared++;
          if (legacy && got === 'accepted' && ruleOf(card(cardRoute, cardPath)) !== 'accepted') added++;
        }
      }
    }
    expect(compared).toBe(SEGMENTS.length * 12);
    expect(added).toBeGreaterThan(100);
  });

  it("the guards' probes are refused as the whole book segment, with the rule the calendar segment gets (spellings of '/', '\\\\', '.', '%' and the dot segments a lenient server could read); in the item each has the calendar item's rule", () => {
    const probes: readonly (readonly [string, string])[] = [
      ['%C0%AF', 'path_percent_invalid'], ['%E0%80%AE', 'path_percent_invalid'], ['%F0%80%80%AF', 'path_percent_invalid'], ['%C1%9C', 'path_percent_invalid'],
      ['a%E0@.', 'path_percent_invalid'], ['..%E9', 'path_percent_invalid'], ['%C2a..', 'path_percent_invalid'], ['%E9', 'path_percent_invalid'],
      ['%252F', 'path_double_encoding'], ['%252E', 'path_double_encoding'], ['%255C', 'path_double_encoding'], ['%25u002e', 'path_double_encoding'],
      ['%25%2532F', 'path_double_encoding'], ['%2520..', 'path_double_encoding'], ['%25%E92F', 'path_double_encoding'],
    ];
    for (const [s, rule] of probes) {
      for (const name of BOOK_ROUTES) expect(ruleOf(card(name, `/123/carddavhome/${s}/`, { legacy: true })), `${name} ${s}`).toBe(rule);
      expect(ruleOf(check('calendar-probe', `/123/calendars/${s}/`, { legacy: true })), `calendar ${s}`).toBe(rule);
      for (const name of ITEM_ROUTES) {
        expect(ruleOf(card(name, `/123/carddavhome/card/${s}.vcf`, { legacy: true })), `${name} ${s}`)
          .toBe(ruleOf(check('event-get', `/123/calendars/home/${s}.ics`, { legacy: true })));
      }
    }
  });

  it('enumeration: a stray lead byte in the item or at the end of the book; read with each stray byte and the bytes it announces dropped, an accepted card path still ends in the item\'s final "f", directly in the CardDAV home, and holds no dot segment', () => {
    const dropAnnounced = (bytes: readonly number[]): string => {
      let out = '';
      for (let i = 0; i < bytes.length;) {
        const b = bytes[i]!;
        if (b < 0x80) { out += String.fromCharCode(b); i++; continue; }
        const n = b >= 0xf0 && b <= 0xf4 ? 4 : b >= 0xe0 && b <= 0xef ? 3 : b >= 0xc2 && b <= 0xdf ? 2 : 1;
        // Every stray byte here is a lead byte followed by ASCII, so it begins no valid sequence: drop it and what it announces.
        i += n;
      }
      return out;
    };
    const bytesOf = (p: string): number[] => {
      const out: number[] = [];
      for (let i = 0; i < p.length; i++) {
        if (p[i] === '%') { out.push(parseInt(p.slice(i + 1, i + 3), 16)); i += 2; } else out.push(p.charCodeAt(i));
      }
      return out;
    };
    const dotLike = (seg: string): boolean => /^\.{1,3}(;.*)?$/.test(seg.trim());
    const leads = ['C2', 'DF', 'E1', 'EF', 'F1', 'F4', 'E9', 'C3'];
    let accepted = 0;
    for (const lead of leads) {
      for (const shape of [
        (l: string) => `/123/carddavhome/card/x%${l}.vcf`, (l: string) => `/123/carddavhome/card/xy%${l}z.vcf`, (l: string) => `/123/carddavhome/card/%${l}ab.vcf`,
        (l: string) => `/123/carddavhome/caf%${l}/x.vcf`, (l: string) => `/123/carddavhome/caf%${l}/abcdef.vcf`, (l: string) => `/123/carddavhome/b%${l}/A.vcf`,
      ]) {
        const path = shape(lead);
        if (ruleOf(card('card-get', path, { legacy: true })) !== 'accepted') continue;
        accepted++;
        const read = dropAnnounced(bytesOf(path));
        expect(read.endsWith('f'), `${path} reads ${read}`).toBe(true);
        expect(read.startsWith('/123/carddavhome/'), path).toBe(true);
        expect(read.slice('/123/carddavhome/'.length).split('/').length, `${path} reads ${read}`).toBeLessThanOrEqual(2);
        expect(read.split('/').some((seg) => seg !== '' && dotLike(seg)), `${path} reads ${read}`).toBe(false);
      }
    }
    expect(accepted).toBe(leads.length * 6);
  });
});
