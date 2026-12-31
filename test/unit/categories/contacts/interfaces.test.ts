// The contacts step's connector-side interfaces (GATEWAY-CONTRACTS C§24): the data model's caps measured against the OLD
// code (the frozen CardDAV module, test/oracle/contacts-carddav-head.ts, over the unchanged multistatus parser), the
// connector method table against the connector interface, the CardDAV protocol module against the old module byte for
// byte, the two connector files as legal connector source, and that the value-import closure of the entry module sees the
// connector-side files (the exact live bundle is pinned in test/security/source-scan.test.ts).
import { describe, expect, it } from 'vitest';
import * as dto from '../../../../src/categories/contacts/dto';
import type { ContactsCapability, ContactsConnector } from '../../../../src/categories/contacts/dto';
import * as moduleMod from '../../../../src/categories/contacts/module';
import * as cardConn from '../../../../src/connectors/carddav/index';
import { carddav } from '../../../../src/connectors/carddav/manifest';
import * as icloudConn from '../../../../src/connectors/icloud-contacts/index';
import { icloudContacts } from '../../../../src/connectors/icloud-contacts/manifest';
import { LIMITS } from '../../../../src/core/limits';
import type { ConnectorManifest, ConnectorMethodTable } from '../../../../src/gateway/contract';
import * as carddavProto from '../../../../src/protocols/dav/carddav';
import { parseMultistatus } from '../../../../src/protocols/dav/multistatus';
import { CardDav, LISTING_BODY as OLD_LISTING_BODY, multigetBody as oldMultigetBody, VCARD_CONTENT_TYPE as OLD_CONTENT_TYPE } from '../../../oracle/contacts-carddav-head';
import type { DavClient } from '../../../oracle/dav-client-head';
import {
  BASE_CORE, BASE_PACKAGES, cloudflareBan, connectorImportTargets, connectorRulesAll, SRC_FILES, valueImportClosure,
} from '../../../security/scan-lib';

const bytes = (s: string): number => new TextEncoder().encode(s).byteLength;

// =====================================================================================================================
// The data model's caps

/** The answer's root: DAV: as the default namespace, the CardDAV namespace on the prefix `C`. */
const ROOT_OPEN = '<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">';
const ROOT_CLOSE = '</multistatus>';
const NO_LOG = { info: (): void => undefined, warn: (): void => undefined, error: (): void => undefined };
/** The shortest home the old code accepts (a valid path ending in '/') with the shortest address book inside it. */
const HOME = { origin: 'https://p1-contacts.icloud.com', principalPath: '/1/principal/', homePath: '/', collectionPath: '/a/' };

const listed = (href: string, inner = ''): string => `<response><href>${href}</href>${inner}</response>`;
const typed = (href: string, type: string): string =>
  `<response><href>${href}</href><propstat><prop><getcontenttype>${type}</getcontenttype></prop><status>HTTP/1 200</status></propstat></response>`;
const fetchedOf = (href: string, inner = '<C:address-data/>', status = 'HTTP/1 200'): string =>
  `<response><href>${href}</href><propstat><prop>${inner}</prop><status>${status}</status></propstat></response>`;
const answer = (...responses: string[]): string => `${ROOT_OPEN}${responses.join('')}${ROOT_CLOSE}`;
/** The shortest card path the old code accepts directly inside the shortest book is '/a/x.vcf': '/a/.vcf' has an empty name (resolveResourcePath wants more than the extension). */
const SMALLEST_LISTED = listed('/a/x.vcf');
const SMALLEST_FETCHED = fetchedOf('/a/x.vcf');
const SMALLEST_MISSING = `<response><href>/a/x.vcf</href><status>HTTP/1 404</status></response>`;

/** The old CardDav module over a client that answers every PROPFIND and REPORT with `xml`. */
function oldCardDav(xml: string): CardDav {
  const reply = async () => parseMultistatus(xml, NO_LOG);
  const client = { service: 'carddav', propfind: reply, report: reply } as unknown as DavClient;
  return new CardDav(client, async () => HOME);
}
const listing = async (xml: string) => oldCardDav(xml).list(HOME);
async function fetchedBy(xml: string, paths: readonly string[]): Promise<{ cards: unknown[]; missing: string[] }> {
  const out = { cards: [] as unknown[], missing: [] as string[] };
  await oldCardDav(xml).multiget(paths, async (b) => { out.cards.push(...b.cards); out.missing.push(...b.missing); }, HOME);
  return out;
}

describe('the data model\'s caps: no 8 MiB answer can reach a list cap', () => {
  it('the smallest response that yields a listed card is 42 bytes (dto.ts says 41: a safe lower bound, \'/a/.vcf\' has no name), and each part of it is needed', async () => {
    expect(bytes(SMALLEST_LISTED)).toBe(42);
    expect(dto.CARD_LISTING_MIN_RESPONSE_BYTES).toBeLessThanOrEqual(bytes(SMALLEST_LISTED));
    expect(await listing(answer(SMALLEST_LISTED))).toEqual([{ path: '/a/x.vcf', etag: null }]);
    for (const variant of [listed('/a/.vcf'), listed('/a/x.vc'), listed('/a.vcf'), listed('/b/.vcf'), listed('/a/'), listed('/a/x/.vcf'), listed('//.vcf'), typed('/a/.txt', 'text/plain')]) {
      expect(await listing(answer(variant)), variant).toEqual([]);
    }
    // The listing drops a repeated path, so every card of an answer needs its own href.
    expect(await listing(answer(SMALLEST_LISTED, SMALLEST_LISTED))).toHaveLength(1);
  });

  it('the smallest response that yields a fetched card is 120 bytes (dto.ts says 119: a safe lower bound), and each part of it is needed', async () => {
    expect(bytes(SMALLEST_FETCHED)).toBe(120);
    expect(dto.CARD_FETCHED_MIN_RESPONSE_BYTES).toBeLessThanOrEqual(bytes(SMALLEST_FETCHED));
    expect((await fetchedBy(answer(SMALLEST_FETCHED), ['/a/x.vcf'])).cards).toEqual([{ path: '/a/x.vcf', etag: null, data: '' }]);
    for (const variant of [fetchedOf('/a/.vcf'), fetchedOf('/a/x.vcf', ''), fetchedOf('/a/x.vcf', '<address-data/>'), fetchedOf('/a/x.vcf', undefined, 'HTTP/1 20'),
      fetchedOf('/a/x.vc'), fetchedOf('/b/x.vcf'), SMALLEST_FETCHED.replace('<status>HTTP/1 200</status>', '')]) {
      expect((await fetchedBy(answer(variant), ['/a/x.vcf'])).cards, variant).toEqual([]);
    }
    // A wanted path answers once: the first answer wins.
    expect((await fetchedBy(answer(SMALLEST_FETCHED, SMALLEST_FETCHED), ['/a/x.vcf'])).cards).toHaveLength(1);
  });

  it('the smallest response that makes a path missing is 69 bytes (dto.ts says 68: a safe lower bound)', async () => {
    expect(bytes(SMALLEST_MISSING)).toBe(69);
    expect(dto.CARD_MISSING_MIN_RESPONSE_BYTES).toBeLessThanOrEqual(bytes(SMALLEST_MISSING));
    expect(await fetchedBy(answer(SMALLEST_MISSING), ['/a/x.vcf'])).toEqual({ cards: [], missing: ['/a/x.vcf'] });
    expect(await fetchedBy(answer(SMALLEST_MISSING.replace('404', '40')), ['/a/x.vcf'])).toEqual({ cards: [], missing: [] });
  });

  it('the list caps exceed what an 8 MiB answer can hold', () => {
    expect(LIMITS.davMaxResponseBytes).toBe(8 * 1024 * 1024);
    for (const route of carddav.egress.http[0].routes) expect(route.maxResponseBytes, route.name).toBe(LIMITS.davMaxResponseBytes);
    expect(Math.floor(LIMITS.davMaxResponseBytes / dto.CARD_LISTING_MIN_RESPONSE_BYTES)).toBe(204_600);
    expect(Math.floor(LIMITS.davMaxResponseBytes / dto.CARD_FETCHED_MIN_RESPONSE_BYTES)).toBe(70_492);
    expect(Math.floor(LIMITS.davMaxResponseBytes / dto.CARD_MISSING_MIN_RESPONSE_BYTES)).toBe(123_361);
    expect(dto.CONTACTS_DTO_CAPS.listedCards).toBeGreaterThanOrEqual(204_600);
    expect(dto.CONTACTS_DTO_CAPS.fetchedCards).toBeGreaterThanOrEqual(70_492);
    expect(dto.CONTACTS_DTO_CAPS.missingPaths).toBeGreaterThanOrEqual(123_361);
    expect(dto.CONTACTS_DTO_CAPS.textChars).toBe(LIMITS.davMaxResponseBytes);
    expect(dto.CONTACTS_DTO_CAPS.pathChars).toBe(2048);
  });

  it('an answer filled with the smallest listed cards (a 2 MiB sample) passes the old code and the list schema within the cap arithmetic', async () => {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const segment = (i: number): string => {
      let s = '';
      let n = i;
      do { s += alphabet[n % alphabet.length]; n = Math.floor(n / alphabet.length); } while (n > 0);
      return s;
    };
    const sample = 2 * 1024 * 1024;
    const parts: string[] = [];
    let size = bytes(ROOT_OPEN) + bytes(ROOT_CLOSE);
    for (let i = 0; ; i++) {
      const e = listed(`/a/${segment(i)}.vcf`);
      if (size + e.length > sample) break;
      parts.push(e);
      size += e.length;
    }
    const old = await listing(answer(...parts));
    expect(old).toHaveLength(parts.length);
    expect(old.length).toBeLessThanOrEqual(Math.floor(sample / dto.CARD_LISTING_MIN_RESPONSE_BYTES));
    const r = dto.CardListingDto.safeParse({ book: '/a/', cards: old.map((c) => ({ path: c.path, etag: c.etag })) });
    expect(r.success).toBe(true);
  }, 120_000);

  it('one more element than the cap is refused (the caps are real)', () => {
    const card = { path: '/a/.vcf', etag: null };
    expect(dto.CardListingDto.safeParse({ book: '/a/', cards: Array.from({ length: dto.CONTACTS_DTO_CAPS.listedCards }, () => card) }).success).toBe(true);
    expect(dto.CardListingDto.safeParse({ book: '/a/', cards: Array.from({ length: dto.CONTACTS_DTO_CAPS.listedCards + 1 }, () => card) }).success).toBe(false);
    const full = { path: '/a/.vcf', etag: null, data: '' };
    expect(dto.CardBatchDto.safeParse({ cards: Array.from({ length: dto.CONTACTS_DTO_CAPS.fetchedCards + 1 }, () => full), missing: [] }).success).toBe(false);
    expect(dto.CardBatchDto.safeParse({ cards: [], missing: Array.from({ length: dto.CONTACTS_DTO_CAPS.missingPaths + 1 }, () => '/a/.vcf') }).success).toBe(false);
  });
});

describe('the data model\'s schemas: today\'s bounds, the snapshot, unknown keys refused, a copy yielded', () => {
  it('a book path, a card path, a created card, a tag and null', () => {
    expect(dto.BookPathDto.safeParse('/1/carddavhome/card/').success).toBe(true);
    for (const v of ['/1/carddavhome/card', '/a/../b/', 'a/', '/a%2Fb/', `/${'a'.repeat(2047)}/`, '']) expect(dto.BookPathDto.safeParse(v).success, v.slice(0, 30)).toBe(false);
    const card = '/1/carddavhome/card/x.VCF';
    expect(dto.CardCreatedDto.safeParse({ local: card, etag: '' }).success).toBe(true);
    expect(dto.CardCreatedDto.safeParse({ local: '/1/carddavhome/card/x.ics', etag: null }).success).toBe(false);
    expect(dto.CardCreatedDto.safeParse({ etag: null }).success).toBe(false);
    expect(dto.CardEtagDto.safeParse({ etag: null }).success).toBe(true);
    expect(dto.CardEtagDto.safeParse({}).success).toBe(false);
    expect(dto.CardBatchDto.safeParse({ cards: [{ path: card, etag: '"1"', data: 'BEGIN:VCARD' }], missing: [card] }).success).toBe(true);
    expect(dto.CardBatchDto.safeParse({ cards: [{ path: card, etag: '"1"' }], missing: [] }).success).toBe(false);
    expect(dto.ContactsNullDto.safeParse(null).success).toBe(true);
    for (const v of [undefined, 0, '', {}]) expect(dto.ContactsNullDto.safeParse(v).success).toBe(false);
  });

  it('refuses an unknown key with the fixed message, never runs a getter, and yields a fresh copy', () => {
    const card = '/1/carddavhome/card/x.vcf';
    const r = dto.CardEtagDto.safeParse({ etag: null, secret: 'canary-value' });
    expect(r.success).toBe(false);
    expect(JSON.stringify(r.error?.issues)).toContain('unknown key');
    expect(JSON.stringify(r.error?.issues)).not.toContain('canary-value');
    let runs = 0;
    const withGetter = { etag: null };
    Object.defineProperty(withGetter, 'etag', { enumerable: true, get: () => { runs++; return null; } });
    expect(dto.CardEtagDto.safeParse(withGetter).success).toBe(false);
    expect(runs).toBe(0);
    const input = { book: '/1/carddavhome/card/', cards: [{ path: card, etag: null }] };
    const out = dto.CardListingDto.safeParse(input);
    expect(out.success).toBe(true);
    expect(out.data).toEqual(input);
    expect(out.data).not.toBe(input);
    expect(out.data!.cards[0]).not.toBe(input.cards[0]);
  });

  it('the capability vocabulary holds the declarations\' base capabilities, and the error codes every ErrorCode', () => {
    for (const c of [...carddav.baseCapabilities, ...icloudContacts.baseCapabilities]) expect(dto.CONTACTS_CAPABILITIES).toContain(c);
    expect(new Set(dto.CONTACTS_ERROR_CODES).size).toBe(18);
    expect(Object.isFrozen(dto.CONTACTS_CAPABILITIES) && Object.isFrozen(dto.CONTACTS_ERROR_CODES) && Object.isFrozen(dto.CONTACTS_DTO_CAPS)).toBe(true);
  });
});

describe('the connector error vocabulary: its entries are the category\'s, between the markers', () => {
  it('the entries stand in one marked region inside the table literal', () => {
    const src = SRC_FILES.get('src/categories/contacts/dto.ts')!;
    const begin = '// contacts connector errors: begin';
    const end = '// contacts connector errors: end';
    expect(src.split(begin)).toHaveLength(2);
    expect(src.split(end)).toHaveLength(2);
    const decl = src.indexOf('export const CONTACTS_CONNECTOR_ERRORS: ContactsConnectorErrorTable = freeze({\n');
    expect(decl).toBeGreaterThan(0);
    const b = src.indexOf(begin);
    const e = src.indexOf(end);
    expect(decl < b && b < e).toBe(true);
    expect(src.slice(e + end.length, e + end.length + 5)).toBe('\n});\n');
  });
});

// =====================================================================================================================
// The method table against the interface

describe('the connector method table: one row per ContactsConnector method, with its op, schema and optional flag', () => {
  const M = moduleMod.CONTACTS_CONNECTOR_METHODS;

  it('lists every method of the interface, in the interface\'s order', () => {
    expect(Object.keys(M)).toEqual(['book', 'listCards', 'listBooks', 'multiget', 'snapshot', 'createCard', 'putCard', 'deleteCard']);
    expect(M).toEqual({
      book: { op: 'read', output: dto.BookPathDto, optional: false },
      listCards: { op: 'read', output: dto.CardListingDto, optional: false },
      // S5a: only the owner's connection check calls it; a connector may leave it out.
      listBooks: { op: 'read', output: dto.CardBookListDto, optional: true },
      multiget: { op: 'read', output: dto.CardBatchDto, optional: false },
      snapshot: { op: 'read', output: dto.ContactsNullDto, optional: false },
      createCard: { op: 'write', output: dto.CardCreatedDto, optional: true },
      putCard: { op: 'write', output: dto.CardEtagDto, optional: true },
      deleteCard: { op: 'write', output: dto.ContactsNullDto, optional: true },
    });
    expect(M.snapshot.output).toBe(dto.ContactsNullDto);
    expect(M.deleteCard.output).toBe(dto.ContactsNullDto);
  });

  it('every output schema is one of the data model\'s schemas, and parses a sample', () => {
    const schemas = new Set<unknown>(Object.values(dto.CONTACTS_DTO));
    const samples: Record<string, unknown> = {
      book: '/1/carddavhome/card/', listCards: { book: '/1/carddavhome/card/', cards: [] }, multiget: { cards: [], missing: [] }, snapshot: null,
      createCard: { local: '/1/carddavhome/card/a.vcf', etag: null }, listBooks: { books: [{ path: '/1/carddavhome/card/', name: 'card', chosen: true }] }, putCard: { etag: '"2"' }, deleteCard: null,
    };
    for (const [name, row] of Object.entries(M)) {
      expect(schemas.has(row.output), name).toBe(true);
      expect(row.output.safeParse(samples[name]).success, name).toBe(true);
    }
  });

  it('the optional rows are exactly the write methods and listBooks, and no row requires a capability', () => {
    expect(Object.entries(M).filter(([, r]) => r.optional).map(([n]) => n)).toEqual(['listBooks', 'createCard', 'putCard', 'deleteCard']);
    expect(Object.entries(M).filter(([, r]) => r.op === 'write').map(([n]) => n)).toEqual(['createCard', 'putCard', 'deleteCard']);
    expect(Object.values(M).some((r) => 'requires' in r)).toBe(false);
  });

  it('the table type has teeth (compile time)', () => {
    const exact: moduleMod.ContactsMethodRowsAreExact = true;
    // @ts-expect-error createCard is optional in the interface, so its row must say optional: true
    const wrongFlag: ConnectorMethodTable<ContactsConnector, ContactsCapability>['createCard'] = { op: 'write', output: dto.CardCreatedDto, optional: false };
    // @ts-expect-error snapshot answers null, which the CardEtagDto schema does not parse to
    const wrongOutput: ConnectorMethodTable<ContactsConnector, ContactsCapability>['snapshot'] = { op: 'read', output: dto.CardEtagDto, optional: false };
    expect([exact, wrongFlag.optional, wrongOutput.op]).toEqual([true, false, 'read']);
  });
});

// =====================================================================================================================
// The modules: exports, values

describe('the connector-side modules export exactly the agreed names; the protocol constants are the old module\'s, byte for byte', () => {
  it('the data model, the module, the protocol module and the connectors', () => {
    expect(Object.keys(dto).sort()).toEqual([
      'BookPathDto', 'CARD_FETCHED_MIN_RESPONSE_BYTES', 'CARD_LISTING_MIN_RESPONSE_BYTES', 'CARD_MISSING_MIN_RESPONSE_BYTES', 'CONTACTS_CAPABILITIES',
      'CONTACTS_CONNECTOR_ERRORS', 'CONTACTS_DTO', 'CONTACTS_DTO_CAPS', 'CONTACTS_ERROR_CODES', 'CONTACTS_ERROR_FIELDS', 'CardBatchDto', 'CardBookListDto', 'CardCreatedDto',
      'CardEtagDto', 'CardListingDto', 'ContactsConnectorErrorDto', 'ContactsNullDto',
    ]);
    expect(Object.keys(moduleMod).sort()).toEqual(['CONTACTS_CONNECTOR_METHODS', 'contactsModule']);
    expect(Object.keys(carddavProto).sort()).toEqual(['ETAG_BODY', 'LISTING_BODY', 'VCARD_CONTENT_TYPE', 'isCardListed', 'multigetBody']);
    expect(Object.keys(cardConn).sort()).toEqual(['carddavConnector', 'carddavImpl']);
    expect(Object.keys(icloudConn)).toEqual(['icloudContactsConnector']);
    expect(carddavProto.isCardListed.length).toBe(2);
    expect(carddavProto.multigetBody.length).toBe(1);
    expect(cardConn.carddavImpl.length).toBe(1);
  });

  it('the bodies and the content type are the old module\'s', () => {
    expect(carddavProto.LISTING_BODY).toBe(OLD_LISTING_BODY);
    expect(carddavProto.VCARD_CONTENT_TYPE).toBe(OLD_CONTENT_TYPE);
    expect(carddavProto.ETAG_BODY).toBe('<d:propfind xmlns:d="DAV:"><d:prop><d:getetag/></d:prop></d:propfind>');
    for (const paths of [[], ['/a/b/c.vcf'], ['/1/carddavhome/card/A%40B.vcf', '/1/carddavhome/card/x&y.vcf'], Array.from({ length: 20 }, (_, i) => `/1/carddavhome/card/${i}.vcf`)]) {
      expect(carddavProto.multigetBody(paths)).toBe(oldMultigetBody(paths));
    }
  });

  it('the connectors: each a frozen manifest over its own declaration, with the same code', async () => {
    for (const [m, decl] of [[cardConn.carddavConnector, carddav], [icloudConn.icloudContactsConnector, icloudContacts]] as const) {
      expect(Object.isFrozen(m)).toBe(true);
      expect(m.decl).toBe(decl);
      expect(typeof m.create).toBe('function');
      expect(await (m as ConnectorManifest<'contacts', unknown, string>).capabilities({} as never)).toEqual(['contacts.provenance.marker']);
    }
    expect(carddav.limits.requestsPerCall).toBe(1000);
    expect(icloudContacts.limits.requestsPerCall).toBe(1000);
  });
});

// =====================================================================================================================
// Connector source rules and the live path

describe('the two connector files and the protocol module are legal connector source (rules C0 to C17, import targets, the cloudflare ban)', () => {
  it.each(['src/connectors/carddav/index.ts', 'src/connectors/icloud-contacts/index.ts'])('%s', (file) => {
    const src = SRC_FILES.get(file);
    expect(typeof src).toBe('string');
    expect(connectorRulesAll(file, src!)).toEqual([]);
    expect(connectorImportTargets(file, src!, SRC_FILES)).toEqual([]);
    expect(cloudflareBan(file, src!)).toEqual([]);
  });

  it('the rules see these files (not vacuous): a module-scope object, a class and a fetch are each refused', () => {
    const file = 'src/connectors/icloud-contacts/index.ts';
    const src = SRC_FILES.get(file)!;
    for (const bad of ['\nexport const PRESET = { rootUrl: \'https://contacts.icloud.com/\' };\n', '\nclass Home {}\n', '\nconst f = () => fetch(\'x\');\n']) {
      expect(connectorRulesAll(file, src + bad).length, bad).toBeGreaterThan(0);
    }
  });

  it('the protocol module value-imports only the protocol modules beside it; its closure stays inside the base', () => {
    const c = valueImportClosure(SRC_FILES, 'src/protocols/dav/carddav.ts');
    const mods = [...c.modules.keys()];
    expect(mods).toContain('src/protocols/dav/multistatus.ts');
    expect(mods).toContain('src/protocols/dav/xml.ts');
    for (const m of mods) expect(m.startsWith('src/protocols/dav/') || BASE_CORE.has(m), m).toBe(true);
    for (const p of c.packages.keys()) expect(BASE_PACKAGES.has(p), p).toBe(true);
    expect(c.modules.has('src/core/ids.ts')).toBe(false);
  });
});

describe('the connector-side files and the value-import closure', () => {
  const FILES = ['src/categories/contacts/dto.ts', 'src/categories/contacts/module.ts', 'src/connectors/carddav/index.ts', 'src/connectors/icloud-contacts/index.ts',
    'src/protocols/dav/carddav.ts'] as const;

  it('the files exist, and the entry module\'s closure holds each; the conformance cases are outside it', () => {
    for (const f of FILES) expect(SRC_FILES.has(f), f).toBe(true);
    const live = valueImportClosure(SRC_FILES, 'src/index.ts').modules;
    for (const f of FILES) expect(live.has(f), f).toBe(true);
    expect(live.has('src/categories/contacts/conformance.ts')).toBe(false);
  });
});
