// Pins the four frozen copies of the old calendar code (test/oracle/calendar-service-head.ts, calendar-caldav-head.ts,
// dav-client-head.ts and dav-discovery-head.ts) to the bytes of src/calendar/service.ts, src/calendar/caldav.ts,
// src/protocols/dav/client.ts and src/protocols/dav/discovery.ts at commit e06082c, the base of D4c-calendar. The calendar
// comparison tests use the copies as 'today'; they are only as good as the copies are exact. So, for each copy: strip its
// header, undo its relative import specifier change, and the sha256 of what is left must be the one written below
// (computed from `git show e06082c:<path>` when the copies were frozen). Any edit of a copy's body fails this file.
// Nothing here reads the tree's files that the copies stand for: their paths are used only to restore the copies' import
// specifiers, and src/calendar/caldav.ts no longer exists in the tree (the copy is pinned to its blob at the base).
// Also pinned here:
//  - the change is limited to import specifiers, each re-rooted from the source's directory to test/oracle/, with the
//    three frozen modules (the CalDAV module, the DAV client, the DAV discovery) mapped to their copies: the copies import
//    each other, never the tree's originals, and everything else they import is the tree's;
//  - no file under src/ imports anything under test/ (the copies are test code, never product code);
//  - CALENDAR_SHARED_MODULES, the modules of src/ the copies still share with the tree (exactly their value-import
//    closure, computed with the scan library's own function), each with its sha256 at the base: an edit of shared code
//    turns this file red instead of silently changing both sides of the comparison, so the step making it must first
//    vendor a frozen copy of what it edits (or re-pin here with a written reason);
//  - the old etag-forms assertion (test/unit/calendar/etag-forms.test.ts spied DavClient.prototype.put and .delete to show
//    that the service hands the READ's entity tag to the DAV client, not the client's), kept running against the frozen
//    service and the frozen client.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DavClient as TreeDavClient } from '../../../src/protocols/dav/client';
import { APPLE_INVITATION, PLAIN, WEEKLY_DST } from '../../fixtures/ical/events';
import { CAL, calendarBed } from '../../fixtures/dav/calendar/setup';
import type { FakeEtagStyle } from '../../fakes/fake-dav';
import * as caldavHead from '../../oracle/calendar-caldav-head';
import * as serviceHead from '../../oracle/calendar-service-head';
import * as clientHead from '../../oracle/dav-client-head';
import * as discoveryHead from '../../oracle/dav-discovery-head';
import { moduleRefsOf, relativeSpec, resolveSpec, SRC_FILES, stripSource, valueImportClosure } from '../../security/scan-lib';

const BASE = 'e06082c';
const first = (g: Record<string, string>): string => Object.values(g)[0] as string;
const RAW_SERVICE = first(import.meta.glob('/test/oracle/calendar-service-head.ts', { query: '?raw', import: 'default', eager: true }));
const RAW_CALDAV = first(import.meta.glob('/test/oracle/calendar-caldav-head.ts', { query: '?raw', import: 'default', eager: true }));
const RAW_CLIENT = first(import.meta.glob('/test/oracle/dav-client-head.ts', { query: '?raw', import: 'default', eager: true }));
const RAW_DISCOVERY = first(import.meta.glob('/test/oracle/dav-discovery-head.ts', { query: '?raw', import: 'default', eager: true }));

interface Copy {
  /** The copy's path. */
  readonly copy: string;
  /** The file it copies, at BASE. */
  readonly source: string;
  /** `git rev-parse e06082c:<source>`. */
  readonly blob: string;
  /** sha256 of `git show e06082c:<source>`. */
  readonly sha256: string;
  readonly bytes: number;
  readonly lines: number;
  /** Relative import specifiers in the source (every one is rewritten). */
  readonly specifiers: number;
  /** The source module's runtime exports. */
  readonly exports: readonly string[];
  readonly raw: string;
  readonly module: Readonly<Record<string, unknown>>;
}

const COPIES: readonly Copy[] = [
  {
    copy: 'test/oracle/calendar-service-head.ts', source: 'src/calendar/service.ts', blob: '4097e39dcc0d9f4dae2eef79301371c6d6a7eb05',
    sha256: '1c2a27ce66eb601051d0d775af7bf4e3f71979a9697aae11fa068e671f8110e2', bytes: 21_419, lines: 393, specifiers: 19,
    exports: ['__setIcsMutatorForTest', 'createCalendarService'], raw: RAW_SERVICE, module: serviceHead,
  },
  {
    copy: 'test/oracle/calendar-caldav-head.ts', source: 'src/calendar/caldav.ts', blob: '1aad0688b290cb76e6ddeea07f002699e933d25b',
    sha256: '9bed2fc1fb8efa887acb8ed0f6ce4505cb1d6814d78a542e53ec95bd1765d135', bytes: 15_846, lines: 322, specifiers: 9,
    exports: ['CALENDAR_CONTENT_TYPE', 'CALENDAR_PROPFIND_BODY', 'CalDav', 'SHARING_PROPS_TRUSTED', 'caldavUtc', 'calendarQueryBody', 'parentCollection',
      'toCalendarEntry', 'toCalendarInfos'],
    raw: RAW_CALDAV, module: caldavHead,
  },
  {
    copy: 'test/oracle/dav-client-head.ts', source: 'src/protocols/dav/client.ts', blob: 'f907a4f3e4779adb0ce0acbf67012b15f2c49cf3',
    sha256: 'c9ca3657f92c718cfa8c5ba346a244cb485209d224a6655a0924fe3348393fee', bytes: 14_894, lines: 288, specifiers: 10,
    exports: ['DavClient'], raw: RAW_CLIENT, module: clientHead,
  },
  {
    copy: 'test/oracle/dav-discovery-head.ts', source: 'src/protocols/dav/discovery.ts', blob: '688158eb0d81c482e6520bcb69b29e03a539041d',
    sha256: '527fef3bb5de382ce26f74ec1f484fc42b6bd44db81ed0cfdf15ab083a18004f', bytes: 8_317, lines: 164, specifiers: 7,
    exports: ['DISCOVERY_BODIES', 'discoverHome', 'invalidateHome', 'withHome'], raw: RAW_DISCOVERY, module: discoveryHead,
  },
];

const noExt = (p: string): string => p.replace(/\.ts$/, '');
/** Copy module → the source module it stands for, and back (paths without `.ts`). */
const SOURCE_OF: ReadonlyMap<string, string> = new Map(COPIES.map((c) => [noExt(c.copy), noExt(c.source)]));
const COPY_OF: ReadonlyMap<string, string> = new Map(COPIES.map((c) => [noExt(c.source), noExt(c.copy)]));

const marker = (c: Copy): string =>
  `// ===== end of the oracle header; below: ${c.source} at ${BASE}, byte for byte except relative import specifiers =====\n`;

/** A copy without its header: everything after the one end-of-header marker line. */
function body(c: Copy, raw: string = c.raw): string {
  const m = marker(c);
  const at = raw.indexOf(m);
  expect(at).toBeGreaterThan(0);
  expect(raw.indexOf(m, at + 1)).toBe(-1);
  return raw.slice(at + m.length);
}

/** An import statement's line that ends in a relative specifier (a one-line import, or a multi-line one's last line). */
const SPEC_LINE = /^((?:import\b.*|\}) from ')(\.{1,2}\/[^']*)(';)$/;

/** Undoes the specifier change: each relative specifier resolved from the copy's place, a copy mapped back to the module
 *  it stands for, and the result made relative to the source's place (scan-lib's resolveSpec and relativeSpec). */
function restore(c: Copy, b: string): string {
  return b.split('\n').map((line) => {
    const m = SPEC_LINE.exec(line);
    if (m === null) return line;
    const target = resolveSpec(c.copy, m[2]!);
    return `${m[1]}${relativeSpec(c.source, SOURCE_OF.get(target) ?? target)}${m[3]}`;
  }).join('\n');
}

async function sha256Hex(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

describe.each(COPIES)('the frozen copy $copy', (c) => {
  it(`is ${c.source} at ${BASE} (blob ${c.blob.slice(0, 7)}), byte for byte, once its header is stripped and its specifiers restored`, async () => {
    expect(typeof c.raw).toBe('string');
    const restored = restore(c, body(c));
    expect(new TextEncoder().encode(restored).byteLength).toBe(c.bytes);
    expect(restored.split('\n').length - 1).toBe(c.lines);
    expect(await sha256Hex(restored)).toBe(c.sha256);
  });

  it(`differs from that file only in its ${c.specifiers} relative import specifiers, re-rooted to test/oracle/ with the frozen modules mapped to their copies`, () => {
    const now = body(c).split('\n');
    const then = restore(c, body(c)).split('\n');
    expect(now.length).toBe(then.length);
    const changed: string[] = [];
    for (let i = 0; i < now.length; i++) {
      const a = now[i]!;
      const b = then[i]!;
      if (a === b) continue;
      // Only the specifier of an import statement changed.
      expect(a, a).toMatch(SPEC_LINE);
      expect(b, b).toMatch(SPEC_LINE);
      expect(a.replace(/from '[^']*';$/, '')).toBe(b.replace(/from '[^']*';$/, ''));
      const sa = SPEC_LINE.exec(a)![2]!;
      const sb = SPEC_LINE.exec(b)![2]!;
      // The rule the copy was made with: the original's target, a frozen module replaced by its copy, relative to test/oracle/.
      const target = resolveSpec(c.source, sb);
      expect(sa).toBe(relativeSpec(c.copy, COPY_OF.get(target) ?? target));
      changed.push(sb);
    }
    const relative = restore(c, body(c)).split('\n').map((l) => SPEC_LINE.exec(l)?.[2]).filter((s): s is string => s !== undefined);
    expect(changed).toEqual(relative);
    expect(changed.length).toBe(c.specifiers);
  });

  it('names its source path, commit and blob in its header', () => {
    const header = c.raw.slice(0, c.raw.indexOf(marker(c)));
    expect(header.startsWith('// FROZEN ORACLE - NEVER EDIT THIS FILE.\n')).toBe(true);
    expect(header).toContain(`a byte copy of ${c.source} as it was at commit ${BASE}`);
    expect(header.replace(/\n\/\/ /g, ' ')).toContain(c.blob);
    expect(header.split('\n').every((l) => l === '' || l.startsWith('//'))).toBe(true);
  });

  it('fails on any edit of its body (the pin is not vacuous)', async () => {
    const b = body(c);
    const edits = [
      b.replace("import { BridgeError } from '../../src/core/errors';", "import { BridgeError } from '../../src/core/errors'; "),
      b.replace(/\bthrow new BridgeError\('internal'\)/, "throw new BridgeError('internal', {})"),
      b.replace('await ', 'await  '),
      `${b} `,
      b.replace('\n', '\r\n'),
    ];
    for (const edited of edits) {
      expect(edited).not.toBe(b);
      expect(await sha256Hex(restore(c, edited))).not.toBe(c.sha256);
    }
  });

  it('exports its source module\'s runtime names', () => {
    expect(Object.keys(c.module).sort()).toEqual([...c.exports].sort());
  });
});

describe('the copies import each other, never the tree\'s originals', () => {
  /** Every relative module reference of a copy (value and type), resolved: `<target>|<value or type>`. */
  const refsOf = (c: Copy): string[] => moduleRefsOf(stripSource(c.raw))
    .filter((r) => r.spec !== null && r.spec.startsWith('.'))
    .map((r) => `${resolveSpec(c.copy, r.spec!)}|${r.typeOnly ? 'type' : 'value'}`);
  const at = (copy: string): Copy => COPIES.find((c) => c.copy === copy)!;

  it('the service copy value-imports the CalDAV, client and discovery copies', () => {
    const refs = refsOf(at('test/oracle/calendar-service-head.ts'));
    for (const r of ['test/oracle/calendar-caldav-head|value', 'test/oracle/dav-client-head|value', 'test/oracle/dav-discovery-head|value']) {
      expect(refs, r).toContain(r);
    }
  });

  it('the CalDAV and discovery copies take the client (and the CalDAV copy the discovery) types from the copies', () => {
    expect(refsOf(at('test/oracle/calendar-caldav-head.ts'))).toEqual(expect.arrayContaining(['test/oracle/dav-client-head|type', 'test/oracle/dav-discovery-head|type']));
    expect(refsOf(at('test/oracle/dav-discovery-head.ts'))).toContain('test/oracle/dav-client-head|type');
  });

  it('no copy references a tree module it stands for (or a P4a shim of one); every other reference is the tree\'s src/', () => {
    const originals = new Set([...COPY_OF.keys(), 'src/dav/client', 'src/dav/discovery', 'src/dav/href', 'src/dav/multistatus', 'src/dav/xml']);
    for (const c of COPIES) {
      for (const r of refsOf(c)) {
        const target = r.slice(0, r.indexOf('|'));
        expect(originals.has(target), `${c.copy} -> ${target}`).toBe(false);
        expect(target.startsWith('src/') || SOURCE_OF.has(target), `${c.copy} -> ${target}`).toBe(true);
      }
    }
  });

  it('at run time the frozen service uses the frozen client, not the tree\'s (the class objects differ)', () => {
    expect(clientHead.DavClient).not.toBe(TreeDavClient);
    expect(caldavHead.CalDav).not.toBe(undefined);
  });
});

describe('the copies are test code', () => {
  it('no file under src/ imports anything under test/', () => {
    const into = (file: string, src: string): string[] => moduleRefsOf(stripSource(src))
      .filter((r) => r.spec !== null && r.spec.startsWith('.') && resolveSpec(file, r.spec).startsWith('test/'))
      .map((r) => `${file} -> ${r.spec!}`);
    // The check sees such an import (not vacuous) ...
    expect(into('src/calendar/service.ts', "import { createCalendarService } from '../../test/oracle/calendar-service-head';")).toHaveLength(1);
    expect(into('src/categories/calendar/x.ts', "export { DavClient } from '../../../test/oracle/dav-client-head';")).toHaveLength(1);
    expect(into('src/gateway/x.ts', "const m = await import('../../test/oracle/dav-discovery-head');")).toHaveLength(1);
    // ... and no file under src/ has one.
    const found: string[] = [];
    for (const [file, src] of SRC_FILES) found.push(...into(file, src));
    expect(SRC_FILES.size).toBeGreaterThan(100);
    expect(found).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The shared-module pin

/**
 * The modules of src/ the frozen copies share with the tree (exactly their value-import closure), with the sha256 of each
 * at commit e06082c. The comparison cannot see a change to one of these, because both sides would change together: so a
 * change turns this pin red, and the step making it vendors a frozen copy of the module first (or re-pins it here with a
 * written reason). The modules the copies reach only through `import type` are not shared code (nothing of them runs);
 * see SHARED_EXCEPTIONS for the two the comparison's world supplies.
 */
const CALENDAR_SHARED_MODULES: Readonly<Record<string, string>> = Object.freeze({
  // D6b: requireBindingPolicy gains an optional `account` (default `icloud`); the copies call it without one, same answers.
  // S2: binding-policy.ts changed in comments only; load.ts gains the panel layer (accounts and apps from the stored settings, overlaid
  // after the environment's), schema.ts the panel app and account shapes, config.ts the optional legacy ceilings, the panel view and
  // withSettings, ids.ts the mail account kinds list, secrets.ts the panel app secrets: all additions, the copies call none of them and
  // every environment-only answer they use is unchanged (the calendar and contacts comparison suites run on the same tree and pass).
  'src/config/binding-policy.ts': '2bdee0e8d3da1d828eadb97b7359d6f2d34e51b605ae1de5b4083d5bf8840553',
  // S5a (2026-12-31): one optional settings key of `carddav` (book); the copies bind no generic connector.
  'src/config/connectors.ts': '61c93b1d098477954309ce0a3c4ab6e7f081a9a2d35f0791ee967750128f4c83',
  // S4 (2026-12-31): the owner-host rule (checkOwnerHost, checkOwnerUrl) moved verbatim to src/core/owner-host.ts, which load.ts
  // imports and re-exports (web tools use the rule too); no behaviour the copies call changed.
  // S5a (2026-12-31): the overlay of accounts at other providers, and getGatewayConfigFor reads a scoped Config's model (an unscoped
  // Config, as the copies hold, is itself); without stored providers the model is built as before.
  'src/config/load.ts': '1812c3bc0fea7dcb961cea94ca846f7fbdd8fc0b335b42e35b9a878d4ba6eb6c',
  'src/config/pyramid.config.ts': '34e9eeb3b98f8ffbf4d047e6c3cd362c1a815878152400be61e31c93ce24882b',
  'src/config/schema.ts': 'b4e60f7e830969d35623c084a2b04457bd89d736d92af3239416630ba73225aa',
  'src/core/address.ts': 'a6d9c4dd952c4395fc52692422b5115b09a53e344c862fc51e5668ad37873cea',
  // S2 fix pass (A-3): a CALENDAR_WRITE_SHARED that is present but blank is now a legacy ceiling of nobody (legacyCeilings only);
  // calendarWriteShared, which the copies' world reads, is built exactly as before.
  // F1: changed in one comment only (what PANEL_SETTINGS=off keeps); every line of code is the same.
  // S5a (2026-12-31): three more families (off without a stored `providers` section), two new fields (null from parseConfig) and the
  // per-account scoped Config, which the copies never ask for; every value they read is built as before.
  // S5b (2026-12-31): two new Config members (icloudIdentity null from parseConfig, switchVars), applyBasics, fileBasicsOf,
  // icloudUserOf and configVarsOf; parseConfig's identity and effective derivation moved into two helpers it shares with
  // applyBasics. Every value the copies read is built as before (config equivalence and the equivalence golden).
  'src/core/config.ts': '1ebe6a238a309b5bffbde52f1394842209fa432cfcdc9e79a72085363e584d2c',
  'src/core/content.ts': 'c520ced6e58ec853a64882e0b9d27789a21104f03d295d103a53677703b1ede7',
  'src/core/crypto.ts': '2938e15652e87d3a89756388fab42aa4574144f18676cf2eaf68a46198699224',
  'src/core/errors.ts': '2f0f5a04c72e78cb5e5ccd08af27d1594b1dceebb42e60bbf580271484cc3388',
  'src/core/etag.ts': 'a4bc56e3fb5132be2f7004493dc08475d6d27b54e4a812a82065159e03ef3a00',
  'src/core/gate.ts': 'b66598c72b10a69348fa4fe991ad38f5ef32356a3d5075e014e29e5ac3465857',
  // D6a: the id decoders use the captured built-ins (src/core/intrinsics.ts, which joins the closure), same answers.
  // D6b: canonicalJson (queryHash) reads the captured built-ins (isArray, keys, jsonStringify); the same output for every input.
  'src/core/ids.ts': '1417cd0f58bbcb0c7a099d65a5d5842b85b9f4d03d8d2dcfb400782263180bf1',
  'src/core/intrinsics.ts': 'eeeae89224b3f81eeed8a0a41e3f3390606d15450e17d5ac9188f1b0e5d255b7',
  'src/core/limits.ts': 'd952165218db3b536fa348b480ecc38a3ad517c3f3e2d3e1872253f1b1854d6b',
  'src/core/link-render.ts': '1f98b6a83e824cdd914e92bfae6a79480c897fe1702965c69aaf021cfc0da716',
  // S4: new in the closure (through load.ts): the moved owner-host rule, plus the web tools' own host and header checks, which
  // the copies never call.
  // S5a (2026-12-31): the provider host and address rules added at the end; git diff showed only additions.
  // S5a review fixes (2026-12-31): inside the S5a additions only (git diff against HEAD still shows only additions here).
  'src/core/owner-host.ts': '3ac3b7c2ba1ac09e4de2d69a9fe8eadb0a7d83180cacc29e6743b3294dd5471e',
  'src/core/policy.ts': '36b96758868593cc2579bf98cea60de15fa3e5acc61961a0c5a539cb3c16c972',
  // S5a: new in the closure (through config.ts and secrets.ts): the types and pure rules of an account's servers; no I/O.
  'src/core/provider-endpoints.ts': '27f09d4c90376d29a536eed52a59da6b480c099b9a7c223e518cf603982198b3',
  'src/core/retry.ts': '99da63362201bbab36fdc2e0685d6cbd3bc8e39e369bdcba21b349b7965c9c73',
  // S4: the web tool key functions (webKeyRefOf, sealWebToolKey, webToolKey) added at the end; git diff showed only additions.
  // S5a (2026-12-31): the account password functions added at the end; git diff showed only additions.
  // S5a review fixes (2026-12-31): inside the S5a additions only (git diff against HEAD still shows only additions here).
  // S5b (2026-12-31): settingsFileMark added at the end; git diff shows only additions.
  'src/core/secrets.ts': 'f344e1053bdad4d268a1247122496d114d8d1033417c38446f4bb1942d3b3708',
  // D6a: the two new cursor method types on the state interface (cursorPut, cursorTake); nothing the copies call changed.
  // D6b: the two grant-view method types on the state interface (grantViewGet, grantViewPut; no caller); nothing the copies call changed.
  // S1a: the ten schema-v6 method types and their result types on the state interface, and accountQuotaKeys / accountCachePrefix in
  // state-keys (purely additive; no caller); nothing the copies call changed.
  // S2 fix pass (B-2): noteAuthFor's outcome gains 'app_rejected' and AccountHealth.lastErrorCode the string
  // 'app_credentials_rejected' (a widened union and comments; no schema change); nothing the copies call changed.
  // S3 (2026-11-18): src/core/state.ts gains the BridgeStateApi.auditQuery declaration (a new method type, no caller among the copies) and the
  // widened quota key types (web-calls@g, web-calls@w:<id>, web-minute@w:<id> added to ScopedDailyQuotaKey and ScopedQuotaKey); src/state/state-keys.ts
  // gains WEB_CALLS, WEB_MINUTE, isWebToolId and the web forms in isQuotaKey and isDailyQuotaKey (every key the copies use is accepted and refused
  // exactly as before): purely additive for what the copies call. Re-pinned 2026-11-19 by the S3 integrator to the final files, after git diff
  // against S2 showed no line of either file changed apart from these additions (the auditQuery result type also carries scannedToAt).
  // S3 fix pass (S-b; re-pinned by the S3 verifier): both files gain the mail-filter key forms (mf-classify@g, mf-test@g,
  // mf-classify@m:<account>, mf-withheld@m:<account>; UTC day only) in ScopedDailyQuotaKey, isQuotaKey and isDailyQuotaKey, OR-ed after the
  // existing forms, and auditQuery's comment now says it reads its window once; git diff showed only additions, so every key the copies use
  // is accepted and refused exactly as before.
  // S4: one comment (the web quota keys now have a writer); no code changed.
  // 2026-12-31 review fixes: enrollCredential's 'add' gains an optional sessionHash and the outcome 'no_session', and deleteCredential an optional
  // keepSession (types and comments only); no copy calls either method.
  // 2026-12-31 smaller review items: the quota key type gains mf-unchecked@m:<account> (a wider type and a comment); no copy writes it.
  // 2027-01-01 merge of both: the file holds exactly those changes together.
  'src/core/state.ts': 'ce6ee47c4e436d8819b6e6f8a668c9315dc73c1cb2be5a2c8696c0de87ab1093',
  // S5a (2026-12-31): davCircuitPort passes a `disabled` from the fingerprint on instead of `internal`. The Worker secret's
  // fingerprint (the copies' and iCloud's) hashes '' for a missing secret and never throws that, so their answers are unchanged.
  'src/gateway/account-state.ts': '73f451abac7aa321e51f0015b0f70a84966c419fdeafac37869e66da2d837a9f',
  // D6c: the DavHome type import re-rooted (src/protocols/dav/discovery.ts deleted; the type comes from ./connector-io); no code changed.
  'src/protocols/dav/href.ts': 'c57684414035e7c715a849459cc352cf937cb0301ce4e9fadb8e7453feb3806f',
  'src/protocols/dav/multistatus.ts': '8c40bfaa7d23f36361685b42719bbbacb538dbf992e35bb05ae7a8df497d1a2b',
  'src/protocols/dav/xml.ts': 'd61ac0af1a311cf13a9d1b05e4e9a64f36a1b9f21125d4c100422a1309bf4e4b',
  // D6b: two declared fixes that move BOTH sides of the comparison (re-pinned counts in facade-differential.test.ts):
  // D-FIX-ALARM (stripEmailAlarms no longer skips the alarm after one it removes) and D-FIX-URL (an empty URL reads null).
  // 2026-12-31 review fixes: new times on a whole series move its exceptions along (moveSeries), and a date-only UNTIL ends with the
  // event's own day; both are declared behaviour changes, tested in test/unit/calendar/series-move.test.ts. Every other edit is as before.
  // 2026-12-31 smaller review items: a new guest list keeps the reply, role and name of each guest already on the event, and is refused when it
  // would uninvite them all because one person is not allowlisted; declared in the calendar tests, and unchanged for an event without guests.
  'src/protocols/ical/ical-map.ts': 'ed85fd0397038dec2092e00da90bd81252275ed4db692a7235eedc721b285a03',
  'src/protocols/ical/recurrence.ts': 'b18fa5035993eafc95daa01357e14b71c6f6268eb793c2c39f1d0a351ea9c0db',
  // 2026-12-31 smaller review items: timezoneShapeOk also accepts a BYHOUR, BYMINUTE or BYSECOND equal to the DTSTART's (Lotus Notes) and a plain
  // FREQ=YEARLY; the work caps are unchanged.
  'src/protocols/ical/rrule-safety.ts': 'ec5ecc4fe1a147d86cf3e66c9cb6c399abf3e17a7e8d823c3771e5a03f7deba8',
  'src/protocols/ical/vtimezone.ts': 'c8f288017ecb766d96cf94b36501c6a986a253d69e053343f3f208cfa55b3b38',
  // S4: one comment (the web quota keys now have a writer); no code changed.
  // 2026-12-31 smaller review items: isDailyQuotaKey and isQuotaKey also accept mf-unchecked@m:<account>; every key the copies use is accepted
  // and refused as before.
  // 2027-01-01 merge of both: the file holds exactly those changes together.
  'src/state/state-keys.ts': '078bb70424f2e42baf71a53f46dd6fb74d3d5b4b67e861928286691e4c5ec228',
});

/**
 * Deliberate exceptions: modules the copies reference with `import type` only (so they are not in the closure above), which
 * the comparison's WORLD supplies to both sides at run time. src/core/egress.ts: the egress the test world builds over
 * FakeDav and hands to both sides as deps.egress; the calendar step itself changes it (the optional redirect hook), and it
 * cannot be frozen because it is the world (its own tests cover the change). src/core/log.ts: the logger both sides write
 * to is the world's (sctx.log), so its line format is the same object on both sides, not code under comparison.
 */
const SHARED_EXCEPTIONS: readonly string[] = ['src/core/egress.ts', 'src/core/log.ts'];

/** The packages the copies reach (pinned by pnpm-lock.yaml, not here), and the two string arguments of the old service's
 *  own `require(family)` function, which the scanner reads as `require()` calls. */
const CLOSURE_PACKAGES: readonly string[] = ['calendar.read', 'calendar.write', 'fast-xml-parser', 'html-to-text', 'ical.js', 'zod'];
/** What the scanner cannot resolve: only that function's own declaration, `function require(family: …)`, which it reads as
 *  a computed `require()`. */
const CLOSURE_UNRESOLVED: readonly string[] = ['<computed>'];

describe('CALENDAR_SHARED_MODULES: the code the copies share with the tree is pinned at its base value', () => {
  const files: ReadonlyMap<string, string> = new Map([...SRC_FILES, ...COPIES.map((c) => [c.copy, c.raw] as const)]);
  const closure = (): { modules: string[]; packages: string[]; unresolved: string[] } => {
    const modules = new Set<string>();
    const packages = new Set<string>();
    const unresolved = new Set<string>();
    for (const c of COPIES) {
      const r = valueImportClosure(files, c.copy);
      for (const m of r.modules.keys()) modules.add(m);
      for (const p of r.packages.keys()) packages.add(p);
      for (const u of r.unresolved.keys()) unresolved.add(u);
    }
    for (const c of COPIES) modules.delete(c.copy);
    return { modules: [...modules].sort(), packages: [...packages].sort(), unresolved: [...unresolved].sort() };
  };

  it('is exactly the copies\' value-import closure in src/ (computed with the scan library), nothing else unresolved', () => {
    const c = closure();
    expect(c.modules).toEqual(Object.keys(CALENDAR_SHARED_MODULES).sort());
    expect(c.packages).toEqual([...CLOSURE_PACKAGES]);
    expect(c.unresolved).toEqual([...CLOSURE_UNRESOLVED]);
    // The one unresolved reference is the service copy's (and so the base service's) own require function.
    const service = COPIES[0]!;
    expect(valueImportClosure(files, service.copy).unresolved.get('<computed>')).toBe(service.copy);
    for (const c2 of COPIES.slice(1)) expect(valueImportClosure(files, c2.copy).unresolved.size, c2.copy).toBe(0);
  });

  it('every pinned module still has its sha256 at the base', async () => {
    const changed: string[] = [];
    for (const [file, sha] of Object.entries(CALENDAR_SHARED_MODULES)) {
      const src = SRC_FILES.get(file);
      expect(typeof src, file).toBe('string');
      if (await sha256Hex(src!) !== sha) changed.push(file);
    }
    expect(changed).toEqual([]);
  });

  it('the exceptions are reached by `import type` only, and are listed with their reasons', () => {
    const c = closure();
    for (const f of SHARED_EXCEPTIONS) {
      expect(c.modules, f).not.toContain(f);
      expect(Object.keys(CALENDAR_SHARED_MODULES), f).not.toContain(f);
      const typeRefs = COPIES.flatMap((copy) => moduleRefsOf(stripSource(copy.raw))
        .filter((r) => r.spec !== null && r.spec.startsWith('.') && `${resolveSpec(copy.copy, r.spec)}.ts` === f));
      expect(typeRefs.length, f).toBeGreaterThan(0);
      expect(typeRefs.every((r) => r.typeOnly), f).toBe(true);
    }
  });

  it('is not vacuous: one more value import grows the closure, and one changed byte changes a checksum', async () => {
    const service = COPIES[0]!;
    const more = service.raw.replace("import { LIMITS } from '../../src/core/limits';", "import { LIMITS } from '../../src/core/limits';\nimport { egressHosts } from '../../src/core/egress';");
    expect(more).not.toBe(service.raw);
    expect([...valueImportClosure(new Map([...files, [service.copy, more]]), service.copy).modules.keys()]).toContain('src/core/egress.ts');
    const src = SRC_FILES.get('src/core/etag.ts')!;
    expect(await sha256Hex(`${src.slice(0, -1)} `)).not.toBe(CALENDAR_SHARED_MODULES['src/core/etag.ts']);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The old etag-forms assertion, on the frozen client

describe('the frozen service hands the READ\'s tag to the frozen DAV client, not the client\'s (the etag-forms spy case at the base)', () => {
  afterEach(() => { vi.restoreAllMocks(); });
  const WORKING: FakeEtagStyle[] = ['strong', 'weak-get', 'weak-all'];
  const BERLIN = { OWNER_TIMEZONE: 'Europe/Berlin' };

  it.each(WORKING)('style %s: update, delete-this, delete-all and respond pass the GET\'s strong tag', async (style) => {
    const puts: string[] = [];
    const deletes: string[] = [];
    const treeCalls: string[] = [];
    const put = clientHead.DavClient.prototype.put;
    const del = clientHead.DavClient.prototype.delete;
    vi.spyOn(clientHead.DavClient.prototype, 'put').mockImplementation(function (this: clientHead.DavClient, ...a: Parameters<clientHead.DavClient['put']>) {
      if ('ifMatch' in a[3]) puts.push(a[3].ifMatch);
      return put.apply(this, a);
    });
    vi.spyOn(clientHead.DavClient.prototype, 'delete').mockImplementation(function (this: clientHead.DavClient, ...a: Parameters<clientHead.DavClient['delete']>) {
      deletes.push(a[1]);
      return del.apply(this, a);
    });
    // The control: the tree's client is never used by the frozen service.
    vi.spyOn(TreeDavClient.prototype, 'put').mockImplementation(() => { treeCalls.push('put'); throw new Error('the tree client was used'); });
    vi.spyOn(TreeDavClient.prototype, 'delete').mockImplementation(() => { treeCalls.push('delete'); throw new Error('the tree client was used'); });
    const bed = calendarBed({ env: BERLIN });
    bed.dav.etagStyle = style;
    const svc = serviceHead.createCalendarService(bed.t.deps, bed.t.sctx);
    const plain = bed.seed(CAL.home, 'plain.ics', PLAIN);
    const weekly = bed.seed(CAL.home, 'weekly.ics', WEEKLY_DST);
    const inv = bed.seed(CAL.home, 'invite.ics', APPLE_INVITATION);
    const u = await svc.updateEvent({ eventId: plain.eventId, etag: `W/${plain.etag}`, scope: 'all', changes: { summary: 'x' } });
    await svc.deleteEvent({ eventId: weekly.eventId, etag: `W/${weekly.etag}`, scope: 'this', recurrenceId: '2026-10-21T07:00:00Z' });
    await svc.respond({ eventId: inv.eventId, etag: `W/${inv.etag}`, response: 'accepted' });
    await svc.deleteEvent({ eventId: plain.eventId, etag: `W/${u.etag!}`, scope: 'all' });
    expect(puts).toEqual([plain.etag, weekly.etag, inv.etag]);
    expect(deletes).toEqual([u.etag]);
    expect(treeCalls).toEqual([]);
  });
});
