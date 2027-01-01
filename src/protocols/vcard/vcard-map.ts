// vCard ↔ DTO mapping, Apple labels, input validation and contact-point protection (DESIGN §9.8, SEC-28, SEC-46).
// No Workers-runtime module imports. Photo data and every URL in a card are only ever treated as text: nothing here
// (or anywhere in the contacts code) fetches them.
import { normalizeAddress } from '../../core/address';
import { sanitizeText, untrusted } from '../../core/content';
import { BridgeError } from '../../core/errors';
import type { ContactId } from '../../core/ids';
import type { Contact, ContactFields, Labeled, PostalAddress } from '../../core/services';
import { components, escapeText, newLine, splitEscaped, typeValues, paramValue, unescapeText, VCardDoc, type VLine, type VParam } from './vcard';

/** The provenance marker cards created before D6b carry. Recognized forever (decision 28, SEC-113); no longer written. */
export const BRIDGE_MARKER = 'X-ICLOUD-MCP-BRIDGE';
/** The gateway's provenance marker (GATEWAY-DESIGN §10.3). Recognized from D0 on; written on create from D6b (D-FIX-MARKER). */
export const PYRAMID_MARKER = 'X-PYRAMID-CREATED';
/** Every property name that marks a card as created by the gateway. Reading only; create writes PYRAMID_MARKER (D-FIX-MARKER). */
export const PROVENANCE_MARKERS: readonly string[] = Object.freeze([BRIDGE_MARKER, PYRAMID_MARKER]);
export const PRODID = '-//icloud-mcp-bridge//EN';

/** Caps on what a read returns (a hostile card cannot blow up a result with one field). */
const READ_VALUE_MAX = 2_000;
const READ_LIST_MAX = 100;
const NOTE_MAX_CHARS = 10_000;

// ---------------------------------------------------------------------------------------------
// Reading

export interface CardData {
  uid: string | null;
  fn: string;
  n: { given: string; family: string; middle: string; prefix: string; suffix: string };
  nickname: string | null; organization: string | null; department: string | null; title: string | null;
  emails: Labeled[]; phones: Labeled[]; urls: Labeled[]; addresses: PostalAddress[];
  birthday: string | null; note: string | null;
  isGroup: boolean; members: string[]; createdByBridge: boolean;
}

const cap = (s: string, max = READ_VALUE_MAX): string => (s.length > max ? s.slice(0, max) : s);

/** Apple's `_$!<Name>!$_` label → 'name'; any other X-ABLabel text is a custom label kept verbatim. */
export function readAbLabel(text: string): string {
  const m = /^_\$!<(.+)>!\$_$/.exec(text);
  return m === null ? text : m[1]!.toLowerCase();
}

const TYPE_LABELS: readonly [string, string][] = [
  ['IPHONE', 'iphone'], ['CELL', 'mobile'], ['MAIN', 'main'], ['HOME', 'home'], ['WORK', 'work'], ['OTHER', 'other'],
];
const IGNORED_TYPES: ReadonlySet<string> = new Set(['PREF', 'INTERNET', 'VOICE']);

/** The label of a contact-point line: the group's X-ABLabel, else the first meaningful TYPE value. */
export function labelOf(doc: VCardDoc, l: VLine): string | null {
  const ab = doc.abLabel(l);
  if (ab !== null && ab.trim().length > 0) return cap(readAbLabel(ab), 200);
  const types = typeValues(l);
  for (const [t, label] of TYPE_LABELS) if (types.includes(t)) return label;
  const other = types.find((t) => t.length > 0 && !IGNORED_TYPES.has(t));
  return other === undefined ? null : cap(other.toLowerCase(), 64);
}

/**
 * Contact-point values and labels are returned single-line (the upsert schema accepts only single-line values, and
 * the protection check needs the model to be able to send back exactly what it read): line breaks become ', '
 * in addresses and ' ' elsewhere.
 */
export function flat(s: string, sep = ' '): string {
  // Linear: split on line breaks, trim each piece, drop the empty ones (a regex with whitespace runs on both sides of
  // the line break is quadratic on a long run of spaces). Same result as replacing /\s*(?:\r\n|\r|\n)\s*/g by `sep`
  // and trimming (trim() removes exactly the characters \s matches), except that a line break at either end no
  // longer leaves a stray separator such as a leading ','.
  if (s.indexOf('\n') < 0 && s.indexOf('\r') < 0) return s.trim();
  const out: string[] = [];
  for (const piece of s.split(/\r\n|\r|\n/)) {
    const t = piece.trim();
    if (t.length > 0) out.push(t);
  }
  return out.join(sep);
}

function readAddress(doc: VCardDoc, l: VLine): PostalAddress {
  const c = components(l.value, ';');
  const at = (i: number): string => flat(c[i] ?? '', ', ');
  const street = [at(0), at(1), at(2)].filter((x) => x.length > 0).join(', ');
  const lab = labelOf(doc, l);
  return {
    label: lab === null ? null : flat(lab), street: cap(street), city: cap(at(3)), region: cap(at(4)), postalCode: cap(at(5)), country: cap(at(6)),
  };
}

/** The single-line value of a contact-point line. */
function pointText(l: VLine): string {
  return flat(unescapeText(l.value));
}

/** BDAY → 'YYYY-MM-DD' or '--MM-DD' (Apple's year-less 1604 form included); anything else is returned trimmed. */
function readBirthday(l: VLine): string | null {
  const v = unescapeText(l.value).trim();
  if (v.length === 0) return null;
  const omit = paramValue(l, 'X-APPLE-OMIT-YEAR');
  let m = /^(\d{4})-?(\d{2})-?(\d{2})(?:T.*)?$/.exec(v);
  if (m !== null) {
    if (omit !== null && omit.trim() === m[1]) return `--${m[2]!}-${m[3]!}`;
    // D6b D-FIX-BDAY: 1604 is Apple's year-less sentinel year. A BDAY of that year without a matching X-APPLE-OMIT-YEAR
    // parameter is still a birthday without a year: `--MM-DD`, never `1604-MM-DD`.
    if (m[1] === '1604') return `--${m[2]!}-${m[3]!}`;
    return `${m[1]!}-${m[2]!}-${m[3]!}`;
  }
  m = /^--(\d{2})-?(\d{2})$/.exec(v);
  if (m !== null) return `--${m[1]!}-${m[2]!}`;
  return cap(v, 64);
}

function single(doc: VCardDoc, name: string): string | null {
  const l = doc.first(name);
  if (l === null) return null;
  const v = unescapeText(l.value).trim();
  return v.length === 0 ? null : cap(v);
}

function labeledList(doc: VCardDoc, name: string): Labeled[] {
  const out: Labeled[] = [];
  for (const l of doc.find(name)) {
    const v = pointText(l);
    if (v.length === 0) continue;
    const lab = labelOf(doc, l);
    out.push({ value: cap(v), label: lab === null ? null : flat(lab) });
    if (out.length >= READ_LIST_MAX) break;
  }
  return out;
}

/**
 * True iff the card carries a provenance marker, `X-ICLOUD-MCP-BRIDGE:1` or `X-PYRAMID-CREATED:1`: an ungrouped line
 * of that name (case-insensitive) whose value is `1` after unescaping and trimming. A grouped line, another value or
 * another name is not a marker.
 */
export function isBridgeCreated(doc: VCardDoc): boolean {
  return PROVENANCE_MARKERS.some((name) => doc.find(name).some((l) => l.group === null && unescapeText(l.value).trim() === '1'));
}

/** A card with `X-ADDRESSBOOKSERVER-KIND:group`. */
export function isGroupCard(doc: VCardDoc): boolean {
  return doc.find('X-ADDRESSBOOKSERVER-KIND').some((l) => unescapeText(l.value).trim().toLowerCase() === 'group');
}

export function composeName(n: CardData['n']): string {
  return [n.prefix, n.given, n.middle, n.family, n.suffix].map((x) => x.trim()).filter((x) => x.length > 0).join(' ');
}

/** Extracts everything the bridge reads from a card. */
export function readCard(doc: VCardDoc): CardData {
  const nLine = doc.first('N');
  const nc = nLine === null ? [] : components(nLine.value, ';');
  const part = (i: number): string => cap((nc[i] ?? '').trim());
  const n = { family: part(0), given: part(1), middle: part(2), prefix: part(3), suffix: part(4) };
  const orgLine = doc.first('ORG');
  const oc = orgLine === null ? [] : components(orgLine.value, ';');
  const organization = (oc[0] ?? '').trim();
  const department = (oc[1] ?? '').trim();
  const bday = doc.first('BDAY');
  const note = doc.first('NOTE');
  const isGroup = isGroupCard(doc);
  const members: string[] = [];
  if (isGroup) {
    for (const l of doc.find('X-ADDRESSBOOKSERVER-MEMBER')) {
      const m = /^urn:uuid:(.+)$/i.exec(unescapeText(l.value).trim());
      if (m !== null && m[1]!.length <= 256) members.push(m[1]!);
    }
  }
  const addresses: PostalAddress[] = [];
  for (const l of doc.find('ADR')) {
    if (addresses.length >= READ_LIST_MAX) break;
    const a = readAddress(doc, l);
    if ([a.street, a.city, a.region, a.postalCode, a.country].some((x) => x.length > 0)) addresses.push(a);
  }
  let fn = single(doc, 'FN') ?? '';
  if (fn.length === 0) fn = composeName(n);
  if (fn.length === 0) fn = organization;
  const uid = single(doc, 'UID');
  return {
    uid: uid === null ? null : cap(uid, 256),
    fn: cap(fn), n,
    nickname: single(doc, 'NICKNAME'),
    organization: organization.length > 0 ? cap(organization) : null,
    department: department.length > 0 ? cap(department) : null,
    title: single(doc, 'TITLE'),
    emails: labeledList(doc, 'EMAIL'), phones: labeledList(doc, 'TEL'), urls: labeledList(doc, 'URL'), addresses,
    birthday: bday === null ? null : readBirthday(bday),
    note: note === null ? null : unescapeText(note.value),
    isGroup, members, createdByBridge: isBridgeCreated(doc),
  };
}

/** The Contact DTO for a card (photos are never returned). */
export function toContact(data: CardData, id: ContactId, etag: string | null, groups: string[]): Contact {
  return {
    id, etag, fullName: data.fn,
    name: { ...data.n },
    nickname: data.nickname, organization: data.organization, department: data.department, title: data.title,
    emails: data.emails, phones: data.phones, addresses: data.addresses, urls: data.urls,
    birthday: data.birthday,
    note: data.note === null ? null : untrusted(data.note, NOTE_MAX_CHARS),
    groups,
    createdByBridge: data.createdByBridge,
  };
}

// ---------------------------------------------------------------------------------------------
// Input validation (second line of defence after the tool schema; SEC-28)

const LINE_BAD_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const TEXT_BAD_RE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029]/;
const LONE_SURROGATE_RE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const LINE_MAX = 200;
const URL_MAX = 2_048;
const NOTE_MAX = 10_000;
const LIST_MAX = 20;
const FIELD_KEYS: ReadonlySet<string> = new Set([
  'fullName', 'given', 'family', 'middle', 'prefix', 'suffix', 'nickname', 'organization', 'department', 'title',
  'emails', 'phones', 'addresses', 'urls', 'birthday', 'note',
]);
const LIST_KEYS = ['emails', 'phones', 'urls', 'addresses'] as const;
export type ListKey = (typeof LIST_KEYS)[number];

const invalid = (field: string): BridgeError => new BridgeError('invalid_input', { field });

function lineStr(v: unknown, field: string, max = LINE_MAX): string {
  if (typeof v !== 'string' || v.length > max || LINE_BAD_RE.test(v) || LONE_SURROGATE_RE.test(v)) throw invalid(field);
  return v.trim();
}

function nullableLine(v: unknown, field: string): string | null {
  if (v === null) return null;
  const s = lineStr(v, field);
  return s.length === 0 ? null : s;
}

function label(v: unknown, field: string): string | null {
  if (v === undefined || v === null) return null;
  const s = lineStr(v, field);
  return s.length === 0 ? null : s;
}

function plainObject(v: unknown, field: string, keys: readonly string[]): Record<string, unknown> {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw invalid(field);
  for (const k of Object.keys(v)) if (!keys.includes(k)) throw invalid(`${field}.${k}`);
  return v as Record<string, unknown>;
}

function validDate(y: number, m: number, d: number): boolean {
  if (m < 1 || m > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function birthday(v: unknown): string | null {
  if (v === null) return null;
  if (typeof v !== 'string') throw invalid('fields.birthday');
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (m !== null) {
    if (!validDate(Number(m[1]), Number(m[2]), Number(m[3])) || Number(m[1]) < 1000) throw invalid('fields.birthday');
    return v;
  }
  m = /^--(\d{2})-(\d{2})$/.exec(v);
  if (m !== null && validDate(2000, Number(m[1]), Number(m[2]))) return v;
  throw invalid('fields.birthday');
}

/** Validated, trimmed fields. Absent keys are undefined; null means "clear". */
export interface ValidFields {
  fullName?: string; given?: string; family?: string; middle?: string; prefix?: string; suffix?: string;
  nickname?: string | null; organization?: string | null; department?: string | null; title?: string | null;
  emails?: Labeled[] | null; phones?: Labeled[] | null; addresses?: PostalAddress[] | null; urls?: Labeled[] | null;
  birthday?: string | null; note?: string | null;
}

/**
 * Validates model-supplied fields: no unknown keys, no control characters in single-line values (CR/LF/NUL/C1),
 * only LF and TAB in the note, length caps, valid emails and dates, ≤ 20 items per list.
 * `null` for a list is passed through (the protection check refuses it on cards the bridge did not create).
 */
export function validateFields(input: unknown): ValidFields {
  const f = plainObject(input, 'fields', [...FIELD_KEYS]);
  const out: ValidFields = {};
  if (f.fullName !== undefined) {
    const s = lineStr(f.fullName, 'fields.fullName');
    if (s.length === 0) throw invalid('fields.fullName');
    out.fullName = s;
  }
  for (const k of ['given', 'family', 'middle', 'prefix', 'suffix'] as const) {
    if (f[k] !== undefined) out[k] = lineStr(f[k], `fields.${k}`);
  }
  for (const k of ['nickname', 'organization', 'department', 'title'] as const) {
    if (f[k] !== undefined) out[k] = nullableLine(f[k], `fields.${k}`);
  }
  if (f.birthday !== undefined) out.birthday = birthday(f.birthday);
  if (f.note !== undefined) {
    if (f.note === null) out.note = null;
    else {
      if (typeof f.note !== 'string' || f.note.length > NOTE_MAX || TEXT_BAD_RE.test(f.note) || LONE_SURROGATE_RE.test(f.note)) throw invalid('fields.note');
      out.note = f.note.trim().length === 0 ? null : f.note;
    }
  }
  for (const k of ['emails', 'phones', 'urls'] as const) {
    const v = f[k];
    if (v === undefined) continue;
    if (v === null) { out[k] = null; continue; }
    if (!Array.isArray(v) || v.length > LIST_MAX) throw invalid(`fields.${k}`);
    out[k] = v.map((item, i) => {
      const field = `fields.${k}.${i}`;
      const o = plainObject(item, field, ['value', 'label']);
      const value = lineStr(o.value, `${field}.value`, k === 'urls' ? URL_MAX : LINE_MAX);
      if (value.length === 0) throw invalid(`${field}.value`);
      if (k === 'emails' && normalizeAddress(value) === null) throw invalid(`${field}.value`);
      return { value, label: label(o.label, `${field}.label`) };
    });
  }
  if (f.addresses !== undefined) {
    const v = f.addresses;
    if (v === null) out.addresses = null;
    else {
      if (!Array.isArray(v) || v.length > LIST_MAX) throw invalid('fields.addresses');
      out.addresses = v.map((item, i) => {
        const field = `fields.addresses.${i}`;
        const o = plainObject(item, field, ['label', 'street', 'city', 'region', 'postalCode', 'country']);
        const part = (k: string): string => (o[k] === undefined ? '' : lineStr(o[k], `${field}.${k}`));
        const a: PostalAddress = {
          label: label(o.label, `${field}.label`), street: part('street'), city: part('city'), region: part('region'),
          postalCode: part('postalCode'), country: part('country'),
        };
        if ([a.street, a.city, a.region, a.postalCode, a.country].every((x) => x.length === 0)) throw invalid(field);
        return a;
      });
    }
  }
  return out;
}

/** True when a create has a name: fullName, given or family (non-empty). */
export function hasName(f: ValidFields): boolean {
  return (f.fullName ?? '').length > 0 || (f.given ?? '').length > 0 || (f.family ?? '').length > 0;
}

// ---------------------------------------------------------------------------------------------
// Contact-point protection (SEC-46)

export function normalizePoint(kind: ListKey, v: Labeled | PostalAddress): string {
  if (kind === 'addresses') {
    const a = v as PostalAddress;
    return [a.street, a.city, a.region, a.postalCode, a.country].map((x) => x.trim().toLowerCase()).join('\u001f');
  }
  const s = (v as Labeled).value.trim();
  if (kind === 'emails') return s.toLowerCase();
  if (kind === 'phones') return (s.startsWith('+') ? '+' : '') + s.replace(/\D/g, '');
  return s;
}

/** Existing values of a list field as the bridge reads them (uncapped count, so nothing hides past a cap). */
function existingPoints(doc: VCardDoc, kind: ListKey): string[] {
  const name = PROP_OF[kind];
  const out: string[] = [];
  for (const l of doc.find(name)) {
    if (kind === 'addresses') {
      const a = readAddress(doc, l);
      if ([a.street, a.city, a.region, a.postalCode, a.country].some((x) => x.length > 0)) out.push(normalizePoint(kind, a));
    } else {
      const v = pointText(l);
      if (v.length > 0) out.push(normalizePoint(kind, { value: v, label: null }));
    }
  }
  return out;
}

/**
 * On a card the bridge did not create, every supplied list field must keep every existing value (null → refused),
 * and the identity fields may only be filled in when empty (see protectIdentity).
 * Throws gate_refused{reason:'contact_point_protected', field} before anything is edited.
 */
export function checkProtection(doc: VCardDoc, f: ValidFields): void {
  if (isBridgeCreated(doc)) return;
  for (const k of LIST_KEYS) {
    const supplied = f[k];
    if (supplied === undefined) continue;
    const refuse = (): never => { throw new BridgeError('gate_refused', { reason: 'contact_point_protected', field: k }); };
    const existing = existingPoints(doc, k);
    if (supplied === null) return refuse();   // clearing a contact-point field is never allowed here
    const have = new Set(supplied.map((x) => normalizePoint(k, x)));
    for (const e of existing) if (!have.has(e)) refuse();
  }
  protectIdentity(doc, f);
}

// ---------------------------------------------------------------------------------------------
// Identity protection (review D-3): who a card IS cannot be changed on cards the bridge did not create, so a contact
// cannot be redirected by renaming the real card and creating a look-alike under its name.

/**
 * The comparison key for names: NFKC, controls and invisible characters removed (sanitizeText), whitespace runs
 * collapsed to one space and trimmed, case-folded (upper then lower, so 'ß' ~ 'ss' and 'ı' ~ 'i'). Linear.
 */
export function nameKey(s: string): string {
  const visible = sanitizeText(String(s).normalize('NFKC'));
  return visible.replace(/\s+/g, ' ').trim().toUpperCase().toLowerCase().normalize('NFKC');
}

/** The name a new card created from `f` displays (newCardText: FN, else the composed N). */
export function displayNameOf(f: ValidFields): string {
  if (f.fullName !== undefined) return f.fullName;
  return composeName({ family: f.family ?? '', given: f.given ?? '', middle: f.middle ?? '', prefix: f.prefix ?? '', suffix: f.suffix ?? '' });
}

/**
 * Every name (as `nameKey`) a card can be shown under: the FN and the name composed from N. Clients differ in which of the
 * two they show (Apple devices compose it from N), so the duplicate-name rule looks at both. Empty names are left out.
 */
export function shownNameKeys(fn: string, n: CardData['n']): string[] {
  const keys = [nameKey(fn), nameKey(composeName(n))].filter((k) => k.length > 0);
  return keys.length === 2 && keys[0] === keys[1] ? [keys[0]!] : keys;
}

/** The N parts a new card created from `f` is written with (newCardText): only a full name goes into the given name. */
function newNameParts(f: ValidFields): CardData['n'] {
  const n = {
    family: f.family ?? '', given: f.given ?? '', middle: f.middle ?? '', prefix: f.prefix ?? '', suffix: f.suffix ?? '',
  };
  if (composeName(n).length === 0 && f.fullName !== undefined) n.given = f.fullName;
  return n;
}

/** `shownNameKeys` of the card newCardText writes for `f`. */
export function newCardNameKeys(f: ValidFields): string[] {
  return shownNameKeys(displayNameOf(f), newNameParts(f));
}

const IDENTITY_HINT = 'This contact was not created by the bridge: its name, nickname and organization can be filled in '
  + 'when empty but never changed or removed. Leave those fields out, or ask the owner to make this change in Apple Contacts.';
const N_KEYS = ['family', 'given', 'middle', 'prefix', 'suffix'] as const;
type IdentityKey = 'fullName' | (typeof N_KEYS)[number] | 'nickname' | 'organization';

/**
 * Identity fields (fullName, the N parts, nickname, organization) on a card the bridge did not create: a supplied value
 * equal under nameKey to the current one is a no-op (removed from the returned fields, so its line stays
 * byte-for-byte); a field that is currently empty may be set; anything else — a change, a clear (null or '') — is
 * refused with gate_refused{reason:'contact_point_protected', field}. The current full name is the name the card
 * displays (FN, else the composed N, else the organization), and the name displayed after the edit must equal it.
 * Bridge-created cards: a copy of `f`. Never edits `doc`.
 */
export function protectIdentity(doc: VCardDoc, f: ValidFields): ValidFields {
  if (isBridgeCreated(doc)) return { ...f };
  const cur = readCard(doc);
  const out: ValidFields = { ...f };
  const refuse = (field: IdentityKey): never => {
    throw new BridgeError('gate_refused', { reason: 'contact_point_protected', field, hint: IDENTITY_HINT });
  };
  const one = (field: IdentityKey, current: string, supplied: string | null | undefined): void => {
    if (supplied === undefined) return;
    const have = nameKey(current);
    if (have.length === 0) return;                     // empty: may be filled in
    const want = supplied === null ? '' : nameKey(supplied);
    if (want.length === 0 || want !== have) refuse(field);
    delete out[field];                                 // unchanged: leave the existing line untouched
  };
  one('fullName', cur.fn, f.fullName);
  for (const k of N_KEYS) one(k, cur.n[k], f[k]);
  one('nickname', cur.nickname ?? '', f.nickname);
  one('organization', cur.organization ?? '', f.organization);
  // What the card will display afterwards (FN, else composed N, else organization) must not differ from today.
  const before = nameKey(cur.fn);
  if (before.length > 0) {
    const fnLine = out.fullName ?? single(doc, 'FN') ?? '';
    const n = { ...cur.n };
    for (const k of N_KEYS) if (out[k] !== undefined) n[k] = out[k]!;
    const org = out.organization !== undefined ? out.organization ?? '' : cur.organization ?? '';
    const after = nameKey(fnLine) || nameKey(composeName(n)) || nameKey(org);
    if (after !== before) refuse(([...N_KEYS, 'organization', 'fullName'] as const).find((k) => out[k] !== undefined) ?? 'fullName');
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Writing

const PROP_OF: Readonly<Record<ListKey, string>> = { emails: 'EMAIL', phones: 'TEL', urls: 'URL', addresses: 'ADR' };

/** Fixed TYPE tables per property: label → TYPE values written as `type=` parameters. */
const TYPE_TABLE: Readonly<Record<ListKey, Readonly<Record<string, readonly string[]>>>> = {
  emails: { home: ['INTERNET', 'HOME'], work: ['INTERNET', 'WORK'], other: ['INTERNET', 'OTHER'] },
  phones: {
    mobile: ['CELL', 'VOICE'], iphone: ['IPHONE', 'CELL', 'VOICE'], main: ['MAIN'], home: ['HOME', 'VOICE'],
    work: ['WORK', 'VOICE'], other: ['OTHER', 'VOICE'],
  },
  urls: { home: ['HOME'], work: ['WORK'], other: ['OTHER'] },
  addresses: { home: ['HOME'], work: ['WORK'], other: ['OTHER'] },
};
/** TYPE values written when there is no label (or a custom label carried by X-ABLabel). */
const BASE_TYPES: Readonly<Record<ListKey, readonly string[]>> = { emails: ['INTERNET'], phones: [], urls: [], addresses: [] };

const typeParams = (types: readonly string[]): VParam[] => types.map((t) => ({ name: 'type', values: [t] }));

function pointValue(kind: ListKey, v: Labeled | PostalAddress): string {
  if (kind === 'addresses') {
    const a = v as PostalAddress;
    return ['', '', a.street, a.city, a.region, a.postalCode, a.country].map(escapeText).join(';');
  }
  return escapeText((v as Labeled).value);
}

/** New lines for one contact point: a standard label → TYPE params; a custom label → `itemK.` group + X-ABLabel. */
function pointLines(doc: VCardDoc, kind: ListKey, v: Labeled | PostalAddress): VLine[] {
  const name = PROP_OF[kind];
  const value = pointValue(kind, v);
  const lab = v.label === null ? null : v.label.trim();
  if (lab === null || lab.length === 0) return [newLine(name, value, typeParams(BASE_TYPES[kind]))];
  const std = TYPE_TABLE[kind][lab.toLowerCase()];
  if (std !== undefined) return [newLine(name, value, typeParams(std))];
  const group = `item${doc.nextItemNumber()}`;
  return [newLine(name, value, typeParams(BASE_TYPES[kind]), group), newLine('X-ABLabel', escapeText(lab), [], group)];
}

function appendPoints(doc: VCardDoc, kind: ListKey, values: (Labeled | PostalAddress)[]): void {
  for (const v of values) doc.insertBeforeEnd(pointLines(doc, kind, v));
}

function dedupe<T extends Labeled | PostalAddress>(kind: ListKey, values: T[]): T[] {
  const seen = new Set<string>();
  return values.filter((v) => {
    const k = normalizePoint(kind, v);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** Sets a single-valued property: replaces the first line in place (keeping its group), drops duplicates; null removes. */
function setSingle(doc: VCardDoc, name: string, value: string | null, params: VParam[] = []): void {
  const existing = doc.find(name);
  if (value === null) {
    doc.remove(existing);
    return;
  }
  const first = existing[0];
  if (first === undefined) {
    doc.insertBeforeEnd([newLine(name, value, params)]);
    return;
  }
  doc.replace(first, newLine(first.name, value, params, first.group));
  doc.remove(existing.slice(1));
}

function birthdayLine(b: string): { value: string; params: VParam[] } {
  if (b.startsWith('--')) {
    return { value: `1604-${b.slice(2)}`, params: [{ name: 'X-APPLE-OMIT-YEAR', values: ['1604'] }, { name: 'value', values: ['date'] }] };
  }
  return { value: b, params: [{ name: 'value', values: ['date'] }] };
}

/** `YYYY-MM-DDTHH:MM:SSZ` (REV). */
export function revStamp(now: number): string {
  return new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function setRev(doc: VCardDoc, now: number): void {
  setSingle(doc, 'REV', revStamp(now));
}

/**
 * A rename of a bridge-created card reaches both forms of its name, so no client keeps showing the old one. Edits `f` (the
 * caller's copy): a new full name without any N part goes into the given name, as newCardText writes it; new N parts
 * without a full name also set the FN, if the FN was the name composed from N until now.
 */
function keepNamesInStep(doc: VCardDoc, f: ValidFields): void {
  const cur = readCard(doc);
  const composed = nameKey(composeName(cur.n));
  const parts = N_KEYS.some((k) => f[k] !== undefined);
  if (f.fullName !== undefined && !parts) {
    const key = nameKey(f.fullName);
    if (key === nameKey(cur.fn) || key === composed) return;
    for (const k of N_KEYS) f[k] = '';
    f.given = f.fullName;
  } else if (f.fullName === undefined && parts && composed.length > 0 && composed === nameKey(cur.fn)) {
    const n = { ...cur.n };
    for (const k of N_KEYS) if (f[k] !== undefined) n[k] = f[k]!;
    const name = composeName(n);
    if (name.length > 0) f.fullName = name;
  }
}

/**
 * Applies validated fields to a card in place: protection first (SEC-46; throws before any edit), then minimal edits.
 * Untouched lines keep their original bytes. REV is set to `now`.
 */
export function applyFields(doc: VCardDoc, fields: ValidFields, now: number): void {
  doc.assertEditable();
  checkProtection(doc, fields);
  const bridge = isBridgeCreated(doc);
  // Unchanged identity fields of a card the bridge did not create are dropped here, so their lines stay byte-for-byte.
  const f = protectIdentity(doc, fields);
  if (bridge) keepNamesInStep(doc, f);

  if (f.fullName !== undefined) setSingle(doc, 'FN', escapeText(f.fullName));
  const nKeys = N_KEYS;
  if (nKeys.some((k) => f[k] !== undefined)) {
    const nLine = doc.first('N');
    const raw = nLine === null ? [] : splitEscaped(nLine.value, ';');
    const parts = nKeys.map((k, i) => (f[k] !== undefined ? escapeText(f[k]!) : raw[i] ?? ''));
    setSingle(doc, 'N', [...parts, ...raw.slice(5)].join(';'));
  }
  if (f.nickname !== undefined) setSingle(doc, 'NICKNAME', f.nickname === null ? null : escapeText(f.nickname));
  if (f.title !== undefined) setSingle(doc, 'TITLE', f.title === null ? null : escapeText(f.title));
  if (f.organization !== undefined || f.department !== undefined) {
    const orgLine = doc.first('ORG');
    const raw = orgLine === null ? [] : splitEscaped(orgLine.value, ';');
    const org = f.organization !== undefined ? escapeText(f.organization ?? '') : raw[0] ?? '';
    const dept = f.department !== undefined ? escapeText(f.department ?? '') : raw[1] ?? '';
    const rest = raw.slice(2);
    const all = [org, dept, ...rest];
    while (all.length > 1 && all[all.length - 1] === '') all.pop();
    setSingle(doc, 'ORG', all.every((x) => x === '') ? null : all.join(';'));
  }
  if (f.birthday !== undefined) {
    if (f.birthday === null) setSingle(doc, 'BDAY', null);
    else {
      const b = birthdayLine(f.birthday);
      setSingle(doc, 'BDAY', b.value, b.params);
    }
  }
  if (f.note !== undefined) setSingle(doc, 'NOTE', f.note === null ? null : escapeText(f.note));

  for (const k of LIST_KEYS) {
    const supplied = f[k];
    if (supplied === undefined) continue;
    const lines = doc.find(PROP_OF[k]);
    if (bridge) {
      // Plain replace: remove every line of the property with its X-ABLabel/X-ABADR siblings, then append.
      doc.remove(lines);
      if (supplied !== null) appendPoints(doc, k, dedupe(k, supplied as (Labeled | PostalAddress)[]));
    } else {
      // Add-only (protection already passed): existing lines stay byte-for-byte; append only the new values.
      const existing = new Set(existingPoints(doc, k));
      const fresh = dedupe(k, (supplied ?? []) as (Labeled | PostalAddress)[]).filter((v) => !existing.has(normalizePoint(k, v)));
      appendPoints(doc, k, fresh);
    }
  }
  setRev(doc, now);
}

/**
 * A new bridge-created card (§9.8 Create). `uid` is server-side generated (uppercase UUID).
 * D6b D-FIX-MARKER: a new card carries `X-PYRAMID-CREATED:1` (the gateway's marker) instead of `X-ICLOUD-MCP-BRIDGE:1`.
 * Both are recognized when reading (isBridgeCreated, SEC-113), so a card created before D6b stays bridge-created.
 */
export function newCardText(f: ValidFields, uid: string, now: number): string {
  if (!/^[0-9A-F-]{36}$/.test(uid)) throw new BridgeError('internal');
  // A card with only a full name: it is put in the given name so Apple devices (which compose from N) display it.
  const n = newNameParts(f);
  const fn = f.fullName ?? composeName(n);
  const doc = VCardDoc.parse([
    'BEGIN:VCARD', 'VERSION:3.0', `PRODID:${PRODID}`,
    `N:${[n.family, n.given, n.middle, n.prefix, n.suffix].map(escapeText).join(';')}`,
    `FN:${escapeText(fn)}`, `UID:${uid}`, `${PYRAMID_MARKER}:1`, 'END:VCARD', '',
  ].join('\r\n'));
  // Fields other than the name are applied with the normal editor (the card is bridge-created, so plain replace).
  const rest: ValidFields = { ...f };
  delete rest.fullName; delete rest.given; delete rest.family; delete rest.middle; delete rest.prefix; delete rest.suffix;
  applyFields(doc, rest, now);
  // Every line of a new card is rendered (and folded) by the editor.
  for (const l of doc.lines) l.raw = null;
  return doc.toString();
}
