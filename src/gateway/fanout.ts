// D6b fan-out over several accounts (GATEWAY-DESIGN §9.5, §9.6; plan §3 "Stage 2 modules", §8 items 1 and 8; SEC-87).
//
// SOURCES. One `spec.page` call per target (a "source"), at most FANOUT_CONCURRENCY in flight (a simple semaphore: a
// source is admitted when a slot frees, in target order). ONE target runs with the call's own service context as is
// (today's deadline and signal: no reserve, no timer of the fan-out's own; its error or timeout is its own, returned
// unchanged; owner decision 2026-11-17). SEVERAL: each
// source runs with its own service context: the call's correlation id and logger, its own AbortSignal (aborted at its
// deadline or when the call's signal aborts) and its own deadline `min(deadlineAt − 5 s, admittedAt + 45 s)` (the reserve
// leaves time to merge and answer), so a later wave is not shortchanged. A source still running at its deadline is
// `timeout` (its late answer is ignored).
//
// PAGING. A source's position is CursorPart {pos, skip, done}: `pos` is the category's OWN legacy cursor at the start of
// the page (null = first page; today's p1 form, carrying today's query hash), `skip` how many items of that page earlier
// pages already returned. Each source is asked for `limit` items from `pos` and its first `skip` items are dropped (if the
// page is shorter than `skip` and has a next page, the source moves on to it with `skip` reduced, at most
// MAX_REFETCH times). A k-way merge then takes the top `limit` items over the sources' heads, so every source contributes
// a PREFIX of its page and `skip` stays exact: the new part is {pos: same, skip: skip + taken} while items of the page
// remain, {pos: next, skip: 0} once the page is used up, done once it is used up with no next page. A failed or timed-out
// source keeps its previous part (with lastError). A new position longer than MAX_POSITION_CHARS cannot be stored: that
// source ends `truncated` with `more: true` and its part done (lastError too_large).
//
// MERGE. MergeSpec {key, dir, compare}: 'instant' (ISO text or epoch number), 'number', 'collated' (Intl.Collator, base
// sensitivity, numeric) or 'none' (sources concatenated in target order: listings). A missing or unreadable key sorts
// last; ties by account id, then the item's `id` (else `eventId`). Each returned item gets `account` (its source's
// account id) as its LAST key; the wrapper's label step places `account`/`tags` (Δ3).
//
// STRUCTURAL BUDGET (several targets only; ONE target has none: it behaves as today, owner decision 2026-11-17). Each
// source may contribute at most floor(FANOUT_ITEM_BUDGET / n) characters of item JSON (before the merge): the longest
// prefix that fits is kept and the source is `truncated` (more: true). A first item that alone exceeds it is dropped and
// counted as returned-past (so paging always advances), and the source is `truncated`. A listing (no cursor) reports its
// cut source `truncated` with more: true and nextCursor null.
//
// MAIL THAT COULD NOT BE CHECKED. The owner's mail filter leaves out a message it cannot judge and counts it, per account,
// in the call's `notes` (ServiceContext.notes; absent without a filter). Such a source, one target included, is `truncated`
// with upstream_unavailable{mail_filter_unavailable}, MAIL_FILTER_SOURCE_HINT and more: true, so `partial` is true: the
// caller learns that something is missing, never what. Its paging is unchanged.
//
// ALL FAILED. When every source that was asked failed (error or timeout), runFanout THROWS: one target → its error
// unchanged; several → the first failed source's error in target order. A timeout is
// upstream_unavailable{reason:'source_timeout'} (several targets only). Otherwise it returns; `partial` = some source not
// 'ok' (the wrapper's).
import type { ServiceContext } from '../core/context';
import { BridgeError, type ErrorCode } from '../core/errors';
import { floor, freeze, hasOwn, isArray, isFiniteNumber, isSafeInteger, jsonStringify, keys, min } from '../core/intrinsics';
import type { VisibleBinding } from './accounts';
import type { AccountId, Tag } from './contract';
import type { FanoutSpec, MergeSpec, ToolCall } from './tools';

/** One source of a fan-out result. */
export interface SourceStatus {
  account: AccountId; label: string; tags: readonly Tag[]; status: 'ok' | 'error' | 'timeout' | 'truncated';
  code?: ErrorCode; reason?: string; hint?: string; returned: number; more: boolean; approximate?: true;
}

/** One source's paging state: the category's own legacy cursor at the page start (null = the first page), how many
 *  items of that page were already returned, and whether the source is exhausted. */
export interface CursorPart { readonly pos: string | null; readonly skip: number; readonly done: boolean; readonly lastError?: ErrorCode }

export interface FanoutOutcome<Item> {
  /** The merged top `limit` items, each with `account` appended as its last key. */
  readonly items: (Item & { account: AccountId })[];
  /** One per target, in target order. */
  readonly sources: SourceStatus[];
  /** The new parts, one per target (hasMore(parts) false → nextCursor null). */
  readonly parts: Record<AccountId, CursorPart>;
  /** The sum of the sources' `skipped`. */
  readonly skipped: number;
}

/** ADDITION: per-call options. */
export interface FanoutOptions<I> {
  /** The input for one source (Resolved.perTarget[vb.account]); default: `input` for every source. */
  readonly inputFor?: (vb: VisibleBinding) => I;
}

/** At most this many sources in flight. */
export const FANOUT_CONCURRENCY = 4;
/** The reserve kept for render and audit (ms). */
export const FANOUT_RESERVE_MS = 5_000;
/** One source's share when there are several (ms after admission). */
export const FANOUT_SOURCE_MS = 45_000;
/** The structural budget of item JSON characters, shared equally between the sources. */
export const FANOUT_ITEM_BUDGET = 100_000;
/** The longest legacy position a cursor part stores. */
export const MAX_POSITION_CHARS = 4_096;
/** The hint of a source in which the owner's mail filter could not judge some messages (see the header). */
export const MAIL_FILTER_SOURCE_HINT = 'Some emails could not be checked by the owner\'s mail filter right now and are not shown. Search again later, or tell the owner.';
/** At most this many extra page reads to get past a `skip` longer than the page (a caller that lowered `limit`). */
const MAX_REFETCH = 8;

const FIRST: CursorPart = freeze({ pos: null, skip: 0, done: false });

/** What one source produced. */
type SourceResult =
  | { readonly kind: 'done'; readonly prior: CursorPart }
  | { readonly kind: 'failed'; readonly prior: CursorPart; readonly timeout: boolean; readonly err: unknown }
  | { readonly kind: 'ok'; readonly pos: string | null; readonly skip: number; readonly next: string | null;
      readonly kept: readonly unknown[]; readonly effective: number; readonly cut: boolean; readonly droppedHead: boolean;
      /** Items still to skip on the next page (only when MAX_REFETCH ran out while skipping). */
      readonly carry: number;
      readonly skipped: number };

const TIMEOUT: unique symbol = Symbol('fanout-timeout');

function timeoutError(): BridgeError {
  return new BridgeError('upstream_unavailable', { reason: 'source_timeout' });
}

function validPart(p: unknown): p is CursorPart {
  if (p === null || typeof p !== 'object' || isArray(p)) return false;
  const r = p as Record<string, unknown>;
  return (r.pos === null || typeof r.pos === 'string') && typeof r.skip === 'number' && isSafeInteger(r.skip) && r.skip >= 0
    && typeof r.done === 'boolean';
}

/** The JSON length of one item (an item that cannot be serialized counts as over any budget). */
function jsonLength(item: unknown): number {
  try {
    const s = jsonStringify(item);
    return typeof s === 'string' ? s.length : Number.MAX_SAFE_INTEGER;
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/** Runs one source to completion, timeout or failure. Never throws. */
async function runSource<I, Item>(spec: FanoutSpec<I, Item>, vb: VisibleBinding, srcInput: I, prior: CursorPart, limit: number,
  mk: (vb: VisibleBinding, sctx: ServiceContext) => ToolCall, base: ServiceContext, several: boolean, budget: number): Promise<SourceResult> {
  if (prior.done) return { kind: 'done', prior };
  const admittedAt = Date.now();
  // One target: the call's own context (deadline and signal) as is, as today: no reserve and no timer of the fan-out's own,
  // so its error or timeout is the source's own, returned unchanged. Several: each its own deadline and signal.
  const deadline = min(base.deadlineAt - FANOUT_RESERVE_MS, admittedAt + FANOUT_SOURCE_MS);
  const controller = several ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let expire: (() => void) | null = null;
  const expired = new Promise<typeof TIMEOUT>((resolve) => { expire = () => resolve(TIMEOUT); });
  const stop = (): void => { controller?.abort(); expire?.(); };
  if (controller !== null) {
    if (base.signal.aborted) stop();
    else base.signal.addEventListener('abort', stop, { once: true });
    const wait = deadline - Date.now();
    if (wait <= 0) stop();
    else timer = setTimeout(stop, wait);
  }
  try {
    const sctx: ServiceContext = controller === null ? base
      : { correlationId: base.correlationId, deadlineAt: deadline, signal: controller.signal, log: base.log, ...(base.notes !== undefined ? { notes: base.notes } : {}) };
    const call = mk(vb, sctx);
    let pos = prior.pos;
    let skip = prior.skip;
    let skipped = 0;
    for (let round = 0; ; round++) {
      if (controller?.signal.aborted === true) return { kind: 'failed', prior, timeout: true, err: timeoutError() };
      const pending = spec.page(srcInput, call, { limit, position: pos });
      void pending.catch(() => undefined);   // a late failure after the deadline is ignored
      const page = await Promise.race([pending, expired]);
      if (page === TIMEOUT) return { kind: 'failed', prior, timeout: true, err: timeoutError() };
      const items = isArray(page.items) ? page.items : [];
      if (typeof page.skipped === 'number' && isSafeInteger(page.skipped) && page.skipped > 0) skipped += page.skipped;
      const next = typeof page.next === 'string' ? page.next : null;
      // A STATED LIMIT of the mail filter: `skip` counts items of this page as it was the last time. When a verdict changed in
      // between (a message that could not be checked now can be, or the other way round), the replayed page can repeat one
      // message or pass over one. Nothing hidden is shown by it, and the page read during the outage was marked partial.
      if (skip > 0 && skip >= items.length && next !== null && round < MAX_REFETCH) {
        skip -= items.length;
        pos = next;
        continue;
      }
      const effective = items.slice(min(skip, items.length));
      const kept: unknown[] = [];
      let used = 0;
      for (const it of effective) {
        const len = jsonLength(it);
        if (used + len > budget) break;
        used += len;
        kept.push(it);
      }
      const droppedHead = kept.length === 0 && effective.length > 0;
      return {
        kind: 'ok', pos, skip, next, carry: skip > items.length ? skip - items.length : 0,
        kept, effective: effective.length, cut: kept.length < effective.length, droppedHead, skipped,
      };
    }
  } catch (e) {
    return { kind: 'failed', prior, timeout: controller?.signal.aborted === true && !(e instanceof BridgeError), err: e };
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (controller !== null) base.signal.removeEventListener('abort', stop);
  }
}

// ----- merge -----

let collator: Intl.Collator | null = null;
function collate(a: string, b: string): number {
  collator ??= new Intl.Collator('en', { sensitivity: 'base', numeric: true });
  return collator.compare(a, b);
}

/** The merge key of an item (a dotted path), as a comparable value or null (sorts last). */
function keyOf(item: unknown, m: MergeSpec): number | string | null {
  let v: unknown = item;
  for (const seg of m.key.split('.')) {
    if (v === null || typeof v !== 'object' || !hasOwn(v, seg)) return null;
    v = (v as Record<string, unknown>)[seg];
  }
  if (m.compare === 'instant') {
    // An event time object ({dateTime, timeZone} or, all-day, {date}) compares by `dateTime ?? date`.
    if (v !== null && typeof v === 'object' && !isArray(v)) {
      const o = v as Record<string, unknown>;
      v = hasOwn(o, 'dateTime') ? o.dateTime : hasOwn(o, 'date') ? o.date : null;
    }
    const t =typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : Number.NaN;
    return isFiniteNumber(t) ? t : null;
  }
  if (m.compare === 'number') return typeof v === 'number' && isFiniteNumber(v) ? v : null;
  if (m.compare === 'collated') return typeof v === 'string' ? v : null;
  return null;
}

function tieId(item: unknown): string {
  if (item === null || typeof item !== 'object') return '';
  const r = item as Record<string, unknown>;
  return typeof r.id === 'string' ? r.id : typeof r.eventId === 'string' ? r.eventId : '';
}

/** Negative when `a` (of account `aa`) goes before `b` (of account `ab`). */
function compareItems(m: MergeSpec, a: unknown, aa: string, b: unknown, ab: string): number {
  const ka = keyOf(a, m);
  const kb = keyOf(b, m);
  if (ka !== null && kb === null) return -1;
  if (ka === null && kb !== null) return 1;
  if (ka !== null && kb !== null) {
    const c = typeof ka === 'string' && typeof kb === 'string' ? collate(ka, kb) : (ka as number) - (kb as number);
    if (c !== 0) return m.dir === 'desc' ? -c : c;
  }
  if (aa !== ab) return aa < ab ? -1 : 1;
  const ia = tieId(a);
  const ib = tieId(b);
  return ia === ib ? 0 : ia < ib ? -1 : 1;
}

/** How many items each list contributes to the merged top `limit` (always a prefix of each list), and the order.
 *  `open[i]`: list i has more items past its window (a next page, not cut by the budget). Once such a list's window is used
 *  up, its next item is unknown, so the merge stops there (a short page; the next page resumes in global order). */
function merge(m: MergeSpec, lists: readonly (readonly unknown[])[], accounts: readonly string[], limit: number,
  open: readonly boolean[]):
  { readonly order: readonly (readonly [number, number])[]; readonly taken: readonly number[] } {
  const taken = lists.map(() => 0);
  const order: [number, number][] = [];
  const cap = limit > 0 ? limit : 0;
  if (m.compare === 'none') {
    for (let i = 0; i < lists.length && order.length < cap; i++) {
      const l = lists[i] ?? [];
      for (let j = 0; j < l.length && order.length < cap; j++) {
        order.push([i, j]);
        taken[i] = j + 1;
      }
    }
    return { order, taken };
  }
  while (order.length < cap) {
    let best = -1;
    let blocked = false;
    for (let i = 0; i < lists.length; i++) {
      const l = lists[i] ?? [];
      const t = taken[i] ?? 0;
      if (t >= l.length) {
        if (open[i] === true) blocked = true;
        continue;
      }
      if (best < 0) { best = i; continue; }
      const bl = lists[best] ?? [];
      if (compareItems(m, l[t], accounts[i] ?? '', bl[taken[best] ?? 0], accounts[best] ?? '') < 0) best = i;
    }
    if (best < 0 || blocked) break;
    order.push([best, taken[best] ?? 0]);
    taken[best] = (taken[best] ?? 0) + 1;
  }
  return { order, taken };
}

function detailOf(e: unknown): { code: ErrorCode; reason?: string; hint?: string } {
  if (e instanceof BridgeError) {
    const d = e.detail ?? {};
    return {
      code: e.code,
      ...(typeof d.reason === 'string' ? { reason: d.reason } : {}),
      ...(typeof d.hint === 'string' ? { hint: d.hint } : {}),
    };
  }
  return { code: 'internal' };
}

/**
 * Runs `spec.page` per target and merges (see the module header). `parts` comes from takeCursor (one per target; a
 * missing or malformed part → invalid_input{field:'cursor'}) or is null for the first page. `limit` is the caller's page
 * size (each source is asked for it; the merge keeps that many). Throws when EVERY fetched source failed: one target →
 * its error unchanged; several → the first failed source's error in target order (a timeout is
 * upstream_unavailable{reason:'source_timeout'}). Otherwise returns the merged items, each with `account` appended as its
 * last key (the wrapper's label step reorders), one SourceStatus per target in target order, the new parts (nextCursor
 * null iff hasMore(parts) is false) and the summed `skipped`.
 */
export async function runFanout<I, Item>(spec: FanoutSpec<I, Item>, input: I, targets: readonly VisibleBinding[],
  parts: Readonly<Record<AccountId, CursorPart>> | null, limit: number, mk: (vb: VisibleBinding, sctx: ServiceContext) => ToolCall,
  base: ServiceContext, opts: FanoutOptions<I> = {}): Promise<FanoutOutcome<Item>> {
  const n = targets.length;
  const priors: CursorPart[] = targets.map((vb) => {
    if (parts === null) return FIRST;
    const p = hasOwn(parts, vb.account) ? parts[vb.account] : undefined;
    if (!validPart(p)) throw new BridgeError('invalid_input', { field: 'cursor' });
    return p;
  });
  const several = n > 1;
  // One target: no structural budget (one account behaves as today; its own caps, e.g. too_large, still apply).
  const budget = n > 1 ? floor(FANOUT_ITEM_BUDGET / n) : Number.POSITIVE_INFINITY;
  const results: SourceResult[] = new Array<SourceResult>(n);
  let nextIndex = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const i = nextIndex++;
      if (i >= n) return;
      const vb = targets[i]!;
      const srcInput = opts.inputFor !== undefined ? opts.inputFor(vb) : input;
      results[i] = await runSource(spec, vb, srcInput, priors[i]!, limit, mk, base, several, budget);
    }
  };
  const workers: Promise<void>[] = [];
  for (let w = 0; w < min(FANOUT_CONCURRENCY, n); w++) workers.push(worker());
  await Promise.all(workers);

  // The all-failed rule.
  const fetched = results.filter((r) => r.kind !== 'done');
  if (fetched.length > 0 && fetched.every((r) => r.kind === 'failed')) {
    const first = fetched[0] as Extract<SourceResult, { kind: 'failed' }>;
    throw first.err;
  }

  const lists = results.map((r) => (r.kind === 'ok' ? r.kept : []));
  const accounts = targets.map((t) => t.account);
  // A source cut by the structural budget never blocks the others (SEC-87: a hostile source cannot hold them back); its
  // remaining items come on later pages, best effort in order.
  const open = results.map((r) => r.kind === 'ok' && r.kept.length > 0 && !r.cut && r.next !== null);
  const { order, taken } = merge(spec.merge, lists, accounts, limit, open);
  const items = order.map(([i, j]) => ({ ...(lists[i]![j] as Record<string, unknown>), account: accounts[i]! }) as unknown as Item & { account: AccountId });

  const sources: SourceStatus[] = [];
  const outParts: Record<AccountId, CursorPart> = {};
  let skipped = 0;
  for (let i = 0; i < n; i++) {
    const vb = targets[i]!;
    const r = results[i]!;
    const head = { account: vb.account, label: vb.label, tags: vb.tags };
    if (r.kind === 'done') {
      sources.push({ ...head, status: 'ok', returned: 0, more: false });
      outParts[vb.account] = r.prior;
      continue;
    }
    if (r.kind === 'failed') {
      const d = r.timeout ? { code: 'upstream_unavailable' as ErrorCode, reason: 'source_timeout' } : detailOf(r.err);
      sources.push({ ...head, status: r.timeout ? 'timeout' : 'error', ...d, returned: 0, more: true });
      outParts[vb.account] = freeze({ pos: r.prior.pos, skip: r.prior.skip, done: false, lastError: d.code });
      continue;
    }
    skipped += r.skipped;
    const returned = taken[i] ?? 0;
    const consumed = returned + (r.droppedHead ? 1 : 0);
    let part: CursorPart;
    if (consumed >= r.effective) {
      part = r.next === null ? { pos: null, skip: 0, done: true } : { pos: r.next, skip: r.carry, done: false };
    } else {
      part = { pos: r.pos, skip: r.skip + consumed, done: false };
    }
    const truncated = r.cut || r.droppedHead;
    if (part.pos !== null && part.pos.length > MAX_POSITION_CHARS) {
      outParts[vb.account] = freeze({ pos: null, skip: 0, done: true, lastError: 'too_large' as ErrorCode });
      sources.push({ ...head, status: 'truncated', code: 'too_large', reason: 'position_too_long', returned, more: true });
      continue;
    }
    outParts[vb.account] = freeze(part);
    if ((base.notes?.undecided.get(vb.account) ?? 0) > 0) {
      sources.push({
        ...head, status: 'truncated', code: 'upstream_unavailable', reason: 'mail_filter_unavailable', hint: MAIL_FILTER_SOURCE_HINT, returned, more: true,
      });
      continue;
    }
    sources.push({
      ...head, status: truncated ? 'truncated' : 'ok', ...(truncated ? { code: 'too_large' as ErrorCode, reason: 'source_budget' } : {}),
      returned, more: !part.done,
    });
  }
  return { items, sources, parts: outParts, skipped };
}

/** True when some part is not done (the page then gets a new p2 handle; else nextCursor is null). */
export function hasMore(parts: Readonly<Record<AccountId, CursorPart>>): boolean {
  for (const k of keys(parts)) if (parts[k]?.done !== true) return true;
  return false;
}
