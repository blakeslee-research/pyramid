// D6b stage 2 proof (test code): the single-account projection `projectToLegacy` between TODAY's tool calls (first-format
// ids, `p1.` cursors, today's result objects) and the stage-2 tool core (second-format ids, `p2.` handles, labels, fan-out
// results). test/unit/gateway/tool-sides.ts drives the four comparisons' new side through it (VITE_DIFF_SIDE=tool); the
// recorded-scenario replay uses the same functions.
//
// THE ID GRAMMAR IS REIMPLEMENTED HERE, independently of the product (src/gateway/ids.ts, src/core/ids.ts and
// src/protocols/imap/local-id.ts are never called), from GATEWAY-CONTRACTS C§1 and the D6b plan section 1:
//   m1.<P>   <-> m2.icloud.<b64url(P)>          mo1.<x> <-> m2.m365.<x>          mg1.<g> <-> m2.gmail.<b64url(g)>
//   k1.<P> / e1.<P> / c1.<P> <-> k2.icloud.<P> / e2.icloud.<P> / c2.icloud.<P>   (the same payload)
//   an iCloud mailbox name <-> f2.icloud.<b64url(L)>, L = b64url(utf8(canonical name)), canonical = 'INBOX' for any spelling
//   whose upper case is 'INBOX', the name otherwise; no L for an empty or ill-formed (lone surrogate) name or an L over 1000.
// b64url: RFC 4648 section 5 without padding; decoding is strict (canonical: re-encoding gives the same text; fatal UTF-8).
//
// WHAT lift AND project DO: see LIFT / PROJECT below and the table in the stage-2 report. The rule for project: a part of
// the new result is projected only when it has exactly the shape the contract (plan section 2) says; anything else is left
// as it is, so it shows as a difference in the comparison instead of being smoothed over.
//
// CURSORS. The projection serves `cursorPut` / `cursorTake` itself (wrapState): the core's p2 rows live in this module's
// store, never reach the harness's state (no cursor event is recorded), and a returned `p2.` handle is turned back into
// the single source's own legacy cursor for the comparison. lift turns a `p1.` cursor back into the handle the store holds
// for it (the handle the core issued for that page); a `p1.` cursor the core never issued (a generator's own) is given a
// handle minted here whose stored state is exactly what the core would store for it ({pos: that cursor, skip 0}), bound to
// no query (the inner cursor carries its own query hash, which the category checks as today).
import type { BridgeStateApi } from '../../../src/core/state';

type Rec = Record<string, unknown>;
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (o: Rec, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

// =====================================================================================================================
// base64url (independent)

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** base64url of bytes, no padding. */
export function b64urlOfBytes(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]! + ALPHABET[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += ALPHABET[(n >> 18) & 63]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/** The bytes of a canonical base64url text (no padding, no stray bits), or null. */
export function bytesOfB64url(s: string): Uint8Array | null {
  if (!B64URL_RE.test(s) || s.length % 4 === 1) return null;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of s) {
    acc = (acc << 6) | ALPHABET.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) return null; // stray trailing bits: not canonical
  return new Uint8Array(out);
}

/** base64url of the UTF-8 of `s` (a lone surrogate encodes as U+FFFD, as TextEncoder does). */
export function b64url(s: string): string { return b64urlOfBytes(new TextEncoder().encode(s)); }

/** The UTF-8 text of a canonical base64url string (fatal decoding, BOM kept), or null. */
export function unb64url(s: string): string | null {
  const b = bytesOfB64url(s);
  if (b === null) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
  } catch {
    return null;
  }
}

// =====================================================================================================================
// Ids (independent)

/** True when `s` has no lone surrogate. */
function wellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** The packed container local of an iCloud mailbox name, or null (see the header). */
export function mailboxLocalOf(name: string): string | null {
  if (typeof name !== 'string' || name.length === 0 || !wellFormed(name)) return null;
  const local = b64url(name.toUpperCase() === 'INBOX' ? 'INBOX' : name);
  return local.length <= 1000 ? local : null;
}
/** `f2.icloud.…` of an iCloud mailbox name, or null. */
export function folderIdOfName(name: string): string | null {
  const local = mailboxLocalOf(name);
  return local === null ? null : `f2.icloud.${b64url(local)}`;
}
/** The canonical mailbox name of an `f2.icloud.…` id, or null (anything not exactly what folderIdOfName produces). */
export function nameOfFolderId(id: unknown): string | null {
  if (typeof id !== 'string' || !id.startsWith('f2.icloud.')) return null;
  const local = unb64url(id.slice('f2.icloud.'.length));
  if (local === null || local.length === 0) return null;
  const name = unb64url(local);
  if (name === null || mailboxLocalOf(name) !== local) return null;
  return name;
}

/** The first-format prefixes and their second-format heads (`same`: the payload is carried as is, else base64url'd). */
const V1_FORMS: readonly { readonly v1: string; readonly v2: string; readonly same: boolean }[] = [
  { v1: 'm1.', v2: 'm2.icloud.', same: false },
  { v1: 'mo1.', v2: 'm2.m365.', same: true },
  { v1: 'mg1.', v2: 'm2.gmail.', same: false },
  { v1: 'k1.', v2: 'k2.icloud.', same: true },
  { v1: 'e1.', v2: 'e2.icloud.', same: true },
  { v1: 'c1.', v2: 'c2.icloud.', same: true },
];

/** A first-format id → its second-format form by prefix (the payload as given, valid or not); anything else unchanged. */
export function liftId(v: unknown): unknown {
  if (typeof v !== 'string') return v;
  for (const f of V1_FORMS) {
    if (v.startsWith(f.v1)) {
      const p = v.slice(f.v1.length);
      return f.v2 + (f.same ? p : b64url(p));
    }
  }
  return v;
}

/** A second-format id → today's id (strict: a payload that is not canonical base64url of UTF-8 stays as it is). */
export function lowerId(v: unknown): unknown {
  if (typeof v !== 'string') return v;
  for (const f of V1_FORMS) {
    if (v.startsWith(f.v2)) {
      const q = v.slice(f.v2.length);
      if (f.same) return f.v1 + q;
      const p = unb64url(q);
      return p === null ? v : f.v1 + p;
    }
  }
  return v;
}

/** The account a first-format message id names ('icloud' | 'm365' | 'gmail'), or null (independent of src/core/ids.ts). */
export function v1MessageAccount(v: unknown): 'icloud' | 'm365' | 'gmail' | null {
  if (typeof v !== 'string') return null;
  return v.startsWith('m1.') ? 'icloud' : v.startsWith('mo1.') ? 'm365' : v.startsWith('mg1.') ? 'gmail' : null;
}
/** The cursor kind of a `p1.` cursor as its payload (base64url JSON) names it in `k`, or null. */
export function v1CursorKind(v: unknown): string | null {
  if (typeof v !== 'string' || !v.startsWith('p1.')) return null;
  const text = unb64url(v.slice(3));
  if (text === null) return null;
  try {
    const o: unknown = JSON.parse(text);
    return isRec(o) && typeof o.k === 'string' ? o.k : null;
  } catch {
    return null;
  }
}

// =====================================================================================================================
// The cursor store (served in place of the Durable Object's cursorPut / cursorTake)

interface CursorRow { readonly grant: string | null; readonly tool: string; readonly q: string | null; readonly text: string }
const HANDLE_CHARS = ALPHABET;

/** One store per projection: handle → row, and the legacy cursor → the handle issued for it (per tool and account). */
export class CursorStore {
  private readonly rows = new Map<string, CursorRow>();
  private readonly byLegacy = new Map<string, string>();
  private n = 0;
  /** Counts, for the report: rows the core put, handles minted for a generator's own cursor, takes served, takes refused. */
  readonly stats = { put: 0, minted: 0, taken: 0, refused: 0 };

  private handle(): string {
    // Deterministic, unique, 22 base64url characters (the object's handle grammar).
    this.n += 1;
    let s = '';
    let x = this.n;
    for (let i = 0; i < 22; i++) { s += HANDLE_CHARS[x % 64]!; x = Math.floor(x / 64); }
    return s;
  }

  put(grant: string, tool: string, q: string, text: string): string {
    const h = this.handle();
    this.rows.set(h, { grant, tool, q, text });
    this.stats.put += 1;
    return h;
  }

  take(handle: string, grant: string, tool: string, q: string): string | null {
    const r = this.rows.get(handle);
    if (r === undefined || r.tool !== tool || (r.grant !== null && r.grant !== grant) || (r.q !== null && r.q !== q)) {
      this.stats.refused += 1;
      return null;
    }
    this.stats.taken += 1;
    return r.text;
  }

  /** The single part of a row the core put for `tool`, when it is exactly {pos, skip 0, not done} of `account`. */
  legacyOf(handle: string, tool: string, account: string): string | null {
    const r = this.rows.get(handle);
    if (r === undefined || r.tool !== tool) return null;
    let s: unknown;
    try { s = JSON.parse(r.text); } catch { return null; }
    if (!isRec(s) || s.v !== 2 || s.tool !== tool || !isRec(s.parts)) return null;
    const ks = Object.keys(s.parts);
    if (ks.length !== 1 || ks[0] !== account) return null;
    const p = s.parts[account];
    if (!isRec(p) || Object.keys(p).sort().join(',') !== 'done,pos,skip' || p.done !== false || p.skip !== 0 || typeof p.pos !== 'string') return null;
    this.byLegacy.set(`${tool}\u0000${account}\u0000${p.pos}`, handle);
    return p.pos;
  }

  /** The `p2.` handle for a legacy cursor of `tool` in `account`: the one the core issued, else a minted one. */
  handleFor(tool: string, account: string, legacy: string): string {
    const known = this.byLegacy.get(`${tool}\u0000${account}\u0000${legacy}`);
    if (known !== undefined) return `p2.${known}`;
    const h = this.handle();
    const text = JSON.stringify({ v: 2, tool, parts: { [account]: { pos: legacy, skip: 0, done: false } } });
    this.rows.set(h, { grant: null, tool, q: null, text });
    this.stats.minted += 1;
    return `p2.${h}`;
  }

  /** `inner` with cursorPut / cursorTake served by this store (every other member is the inner state's own). */
  wrap(inner: BridgeStateApi): BridgeStateApi {
    return new Proxy(inner, {
      get: (t, p) => {
        if (p === 'cursorPut') return async (grant: string, tool: string, q: string, text: string) => this.put(grant, tool, q, text);
        if (p === 'cursorTake') return async (h: string, grant: string, tool: string, q: string) => this.take(h, grant, tool, q);
        const v: unknown = Reflect.get(t, p);
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
      },
    });
  }
}

// =====================================================================================================================
// LIFT: today's tool arguments → the stage-2 tool core's

/** Today's folder text → the form the new schema takes: as given (a role word in any case, or an exact name: the new
 *  ContainerRef reads both exactly as today's resolveFolder did); a name longer than the new name bound (200) as its
 *  `f2.icloud.` id (iCloud only), so the same container is named. */
const NAME_MAX = 200;
function liftFolder(v: unknown, account: string): unknown {
  if (typeof v !== 'string' || v.length <= NAME_MAX || v.startsWith('f2.') || account !== 'icloud') return v;
  return folderIdOfName(v) ?? v;
}

const WRITE_TOOLS: ReadonlySet<string> = new Set([
  'mail_update', 'mail_draft', 'mail_send', 'calendar_create_event', 'calendar_update_event', 'calendar_delete_event', 'calendar_respond',
  'contacts_upsert', 'contacts_delete',
]);
/** The mail fan-out tools: the old call targeted one account (iCloud by default, or the one named), so the lifted call names it. */
const MAIL_FANOUT: ReadonlySet<string> = new Set(['mail_list_folders', 'mail_search']);
const CURSOR_TOOLS: ReadonlySet<string> = new Set(['mail_search', 'calendar_list_events', 'contacts_search']);

function mapKey(o: Rec, k: string, f: (v: unknown) => unknown): void {
  if (!own(o, k)) return;
  const v = o[k];
  o[k] = Array.isArray(v) ? v.map(f) : f(v);
}

/**
 * Today's arguments of `tool` (as the old tool layer took them, for the account `account` the old call acted in) → the
 * stage-2 core's: first-format ids lifted (liftId) in every declared id field; `account` removed from the read tools and
 * the mail fan-outs given `accounts: [account]`; writes given `account` (appended); folder references per liftFolder;
 * a `p1.` cursor replaced by its `p2.` handle (store.handleFor); mail_draft / mail_send given the schema's
 * `quoteOriginal: true` when absent (the services read an absent quoteOriginal as true: `quoteOriginal !== false`, today's
 * and the frozen code's compose alike). Every other key is passed as it is, in its order.
 */
export function liftArgs(tool: string, args: Readonly<Rec>, account: string, store: CursorStore): Rec {
  const out: Rec = {};
  for (const [k, v] of Object.entries(args)) if (!(k === 'account' && !WRITE_TOOLS.has(tool))) out[k] = v;
  switch (tool) {
    case 'mail_search': mapKey(out, 'folder', (v) => liftFolder(v, account)); break;
    case 'mail_get': case 'mail_get_attachment': case 'contacts_get': case 'contacts_upsert': case 'contacts_delete': mapKey(out, 'id', liftId); break;
    case 'mail_update': mapKey(out, 'ids', liftId); mapKey(out, 'moveTo', (v) => liftFolder(v, account)); break;
    case 'mail_draft': case 'mail_send':
      mapKey(out, 'replyToId', liftId); mapKey(out, 'forwardId', liftId);
      if (!own(out, 'quoteOriginal')) out.quoteOriginal = true;
      break;
    case 'calendar_list_events': mapKey(out, 'calendarIds', liftId); break;
    case 'calendar_get_event': case 'calendar_update_event': case 'calendar_delete_event': case 'calendar_respond': mapKey(out, 'eventId', liftId); break;
    case 'calendar_create_event': mapKey(out, 'calendarId', liftId); break;
    default: break;
  }
  if (CURSOR_TOOLS.has(tool) && typeof out.cursor === 'string' && out.cursor.startsWith('p1.')) out.cursor = store.handleFor(tool, account, out.cursor);
  if (MAIL_FANOUT.has(tool)) out.accounts = [account];
  if (WRITE_TOOLS.has(tool)) { delete out.account; out.account = account; }
  return out;
}

// =====================================================================================================================
// PROJECT: the stage-2 core's result → today's tool result

/** `o` without the core's labels: `account` (must be `account`) and, with `tags`, `tags` (must be an array of strings);
 *  null when they are not exactly there (the caller then leaves the result as it is). */
function unlabel(o: unknown, account: string, tags: boolean): Rec | null {
  if (!isRec(o) || o.account !== account) return null;
  if (tags && !(Array.isArray(o.tags) && o.tags.every((t) => typeof t === 'string'))) return null;
  if (!tags && own(o, 'tags')) return null;
  const out: Rec = {};
  for (const [k, v] of Object.entries(o)) if (k !== 'account' && !(tags && k === 'tags')) out[k] = v;
  return out;
}
/** `o` with the string at `key` (or every string of the array at `key`) lowered. */
function lowerKey(o: Rec, key: string): Rec {
  if (!own(o, key)) return o;
  const v = o[key];
  return { ...o, [key]: Array.isArray(v) ? v.map(lowerId) : lowerId(v) };
}
/** `{account, ...rest}` (today's wrapper of a single-account mail result). */
const wrapAccount = (account: string, r: Rec): Rec => ({ account, ...r });

/** The fan-out result of ONE target, as {items (labels removed), nextCursor (the p2 handle)}, or null when it is not
 *  exactly one 'ok' source of `account` with `partial: false`. */
function oneSource(r: unknown, account: string): { items: Rec[]; nextCursor: unknown; extra: Rec } | null {
  if (!isRec(r) || !Array.isArray(r.items) || !Array.isArray(r.sources) || r.partial !== false || !own(r, 'nextCursor')) return null;
  const ks = Object.keys(r);
  if (ks[0] !== 'items' || ks[1] !== 'sources' || ks[2] !== 'partial' || ks[3] !== 'nextCursor') return null;
  if (r.sources.length !== 1) return null;
  const s = r.sources[0];
  if (!isRec(s) || s.account !== account || s.status !== 'ok' || s.returned !== r.items.length) return null;
  const items: Rec[] = [];
  for (const it of r.items) {
    const u = unlabel(it, account, true);
    if (u === null) return null;
    items.push(u);
  }
  const extra: Rec = {};
  for (const k of ks.slice(4)) extra[k] = r[k];
  return { items, nextCursor: r.nextCursor, extra };
}

/** A new folder item → today's {name, role, messages, unseen}, when its id is the one of its name (iCloud: exactly
 *  folderIdOfName(name); a linked account: an `f2.<account>.` id) and it has kind and path; else as it is. */
function lowerFolder(f: Rec, account: string): Rec {
  const ks = Object.keys(f).join(',');
  if (ks !== 'id,name,path,kind,role,messages,unseen') return f;
  const idOk = account === 'icloud'
    ? typeof f.name === 'string' && folderIdOfName(f.name) === f.id
    : typeof f.id === 'string' && f.id.startsWith(`f2.${account}.`) && f.id.length > `f2.${account}.`.length;
  if (!idOk || !Array.isArray(f.path) || !['folder', 'label', 'virtual'].includes(f.kind as string)) return f;
  return { name: f.name, role: f.role, messages: f.messages, unseen: f.unseen };
}

/** A new search envelope → today's: id lowered; `received` (right after `date`, a string or null) removed; on a linked
 *  account `answered: null` → false and `sizeBytes: null` → 0, today's placeholders (plan section 2 row 4, D§9.9; a size the
 *  provider gave stays as it is). Anything not of that shape stays. */
function lowerEnvelope(e: Rec, account: string): Rec {
  const ks = Object.keys(e);
  const at = ks.indexOf('received');
  if (at < 0 || ks[at - 1] !== 'date' || !(typeof e.received === 'string' || e.received === null)) return e;
  const out: Rec = {};
  for (const k of ks) if (k !== 'received') out[k] = k === 'id' ? lowerId(e.id) : e[k];
  if (account !== 'icloud' && isRec(out.flags) && out.flags.answered === null && (out.sizeBytes === null || typeof out.sizeBytes === 'number')) {
    out.flags = { ...out.flags, answered: false };
    if (out.sizeBytes === null) out.sizeBytes = 0;
  }
  return out;
}

/** The p2 handle of a page → the single source's own legacy cursor (null stays null); a handle that is not exactly one
 *  {pos, skip 0} part of `account` stays as it is (a difference). */
function lowerCursor(c: unknown, tool: string, account: string, store: CursorStore): unknown {
  if (c === null || typeof c !== 'string' || !c.startsWith('p2.')) return c;
  return store.legacyOf(c.slice(3), tool, account) ?? c;
}

/**
 * The stage-2 core's result of `tool` (one call in `account`) → today's tool result (what the old tool layer's `run`
 * returned): see the per-tool table in the stage-2 report. A result not of the expected shape is returned as it is.
 */
export function projectResult(tool: string, r: unknown, account: string, store: CursorStore): unknown {
  switch (tool) {
    case 'mail_list_folders': {
      const one = oneSource(r, account);
      if (one === null || one.nextCursor !== null || Object.keys(one.extra).length > 0) return r;
      return { account, folders: one.items.map((f) => lowerFolder(f, account)) };
    }
    case 'mail_search': {
      const one = oneSource(r, account);
      if (one === null || Object.keys(one.extra).length > 0) return r;
      return { account, items: one.items.map((e) => lowerEnvelope(e, account)), nextCursor: lowerCursor(one.nextCursor, tool, account, store) };
    }
    case 'mail_get': { const u = unlabel(r, account, true); return u === null ? r : wrapAccount(account, lowerKey(u, 'id')); }
    case 'mail_get_attachment': { const u = unlabel(r, account, true); return u === null ? r : wrapAccount(account, u); }
    case 'mail_update': {
      const u = unlabel(r, account, false);
      if (u === null || !Array.isArray(u.results)) return r;
      return { ...u, results: u.results.map((x) => (isRec(x) ? lowerKey(lowerKey(x, 'id'), 'newId') : x)) };
    }
    case 'mail_draft': case 'mail_send': { const u = unlabel(r, account, false); return u === null ? r : lowerKey(u, 'draftId'); }
    case 'calendar_list_calendars': {
      const one = oneSource(r, account);
      if (one === null || one.nextCursor !== null || Object.keys(one.extra).length > 0) return r;
      return { calendars: one.items.map((c) => lowerKey(c, 'id')) };
    }
    case 'calendar_list_events': {
      const one = oneSource(r, account);
      if (one === null) return r;
      const extraKeys = Object.keys(one.extra);
      if (!extraKeys.every((k) => k === 'skipped' || k === 'note')) return r;
      return {
        items: one.items.map((e) => lowerKey(lowerKey(e, 'eventId'), 'calendarId')),
        nextCursor: lowerCursor(one.nextCursor, tool, account, store),
        ...one.extra,
      };
    }
    case 'calendar_get_event': { const u = unlabel(r, account, true); return u === null ? r : lowerKey(lowerKey(u, 'eventId'), 'calendarId'); }
    case 'calendar_create_event': case 'calendar_update_event': case 'calendar_delete_event': case 'calendar_respond': {
      const u = unlabel(r, account, false); return u === null ? r : lowerKey(u, 'eventId');
    }
    case 'contacts_search': {
      const one = oneSource(r, account);
      if (one === null || Object.keys(one.extra).length > 0) return r;
      return { items: one.items.map((c) => lowerKey(c, 'id')), nextCursor: lowerCursor(one.nextCursor, tool, account, store) };
    }
    case 'contacts_get': { const u = unlabel(r, account, true); return u === null ? r : lowerKey(u, 'id'); }
    case 'contacts_upsert': case 'contacts_delete': { const u = unlabel(r, account, false); return u === null ? r : lowerKey(u, 'id'); }
    default: return r;
  }
}

// =====================================================================================================================
// The projection object (tool-sides' parameter)

/** What tool-sides needs from a projection beyond stage 1's identity: the account of the call and the state wrapper. */
export interface LegacyProjection {
  readonly name: string;
  lift(tool: string, args: Readonly<Rec>, account: string): Rec;
  project(tool: string, result: unknown, account: string): unknown;
  /** The state the core sees: cursorPut / cursorTake served by the projection's store. */
  wrapState(state: BridgeStateApi): BridgeStateApi;
  readonly store: CursorStore;
}

/** A fresh single-account projection with its own cursor store. */
export function createLegacyProjection(): LegacyProjection {
  const store = new CursorStore();
  return Object.freeze({
    name: 'projectToLegacy',
    lift: (tool: string, args: Readonly<Rec>, account: string) => liftArgs(tool, args, account, store),
    project: (tool: string, result: unknown, account: string) => projectResult(tool, result, account, store),
    wrapState: (state: BridgeStateApi) => store.wrap(state),
    store,
  });
}

/** The projection the comparisons' tool side uses (one store per process: a page's handle is found again on the next call
 *  whatever service object makes it). */
export const PROJECT_TO_LEGACY: LegacyProjection = createLegacyProjection();
