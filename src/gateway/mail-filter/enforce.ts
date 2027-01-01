// The ONE place where the owner's mail filter is applied. Core.
//
// An operation of a mail tool gets its connector only through mailConnectorFor (the two call sites of
// src/gateway/call-context.ts): the checked connector ITSELF when no filter applies to the account, else a filtered one
// with the same methods, under which a message or folder the owner's rules catch does not exist:
//
//  listContainers    hidden folders left out; every count null (a count would say how much is hidden), so none is asked for
//  resolveContainer  a hidden folder answers what a missing one answers (missing.ts)
//  search            only visible messages. A page the filter shortened is refilled from the following provider pages, at most
//                    MAX_RAW_PAGES in all, and fewer where the connector's request ceiling would refuse one (missing.ts
//                    rawPageBound). EVERY visible message of the pages read is returned, possibly more than the limit, with
//                    the last page's `next`: the fan-out core keeps the page's position and how many of its items it gave
//                    out (src/gateway/fanout.ts), so nothing is lost and nothing comes twice
//  fetchMessage      the connector's `describe` is asked first. Visible: the real method runs. Hidden or absent: the answer
//  threadRef         a missing message gets, without the real method, so both take the same path
//  update            one `describe` of every id before any write; hidden and absent ids are taken out and put back as what a
//                    missing id gets; one that cannot be judged fails the call before any write
//  saveDraft         passed through: they name no stored message
//  saveSentCopy
//  describe          never handed on
//
// WHAT CANNOT BE JUDGED IS HIDDEN, and the caller is told that something could not be checked, never what: a search counts
// it in `sctx.notes` (the fan-out marks the source), a by-id call answers upstream_unavailable{mail_filter_unavailable}.
//
// ANSWERS THAT WOULD GIVE A HIDDEN THING AWAY, closed here:
//  - an IMAP id naming a hidden MAILBOX, or one the listing does not hold, always answers as if that mailbox did not exist,
//    whether such a message exists or not ("no such message" or "stale" would confirm the mailbox), and the connector is not
//    asked: an id spells its mailbox itself, and a server may open a hidden one under another spelling;
//  - with a policy that must know a message's folder (needsKnownFolder) a message in a folder the listing does not hold is
//    hidden, and a search folder (a view of other folders) shows nothing, whatever it holds. Not where containers are labels:
//    there a message carries labels no listing shows, and those that matter are all in its envelope;
//  - the listing a folder rule needs is read BEFORE a folder is resolved, so a hidden folder and a missing one cost the same
//    requests; on IMAP a hidden one also costs the refresh a missing one costs;
//  - while the model is known to be unavailable and the policy uses it, every id that is not known to be visible answers
//    "could not be checked": a hidden one and a missing one alike; and every search is marked as not fully checked, and ends
//    its paging where the shown messages end, whether an unchecked message matched it or not;
//  - the facts of a folder always come from the listing too when a folder rule exists, because a connector may resolve a
//    folder named by its path without saying which role it holds.
//
// Drafts and sends: mail_draft and mail_send resolve the `drafts` and `sent` roles even when the filter hides those folders.
// Nothing stored is read or shown; the draft or the Sent copy is only saved there.
//
// A filter that CANNOT BE APPLIED (the view is unreadable) refuses every method that reads or names stored mail; a draft or
// send that names none still works. The tool layer refuses such calls before they reach a connector (src/gateway/tools.ts);
// this is the second line.
//
// LOG. One `mail_filter` line per filtered call, when it ends: counts and closed reasons only, never mail text, an
// address, a subject, a folder or label name, a message id or a rule's value.
import { BridgeError } from '../../core/errors';
import type { Env } from '../../core/env';
import type { BridgeStateApi } from '../../core/state';
import type {
  MailConnector, MailContainerDto, MailContainerRef, MailEnvelopeDto, MailListOptions, MailPageRequest, MailQuery, MailSearchPageDto,
  MailUpdateOutcomeDto,
} from '../../categories/mail/dto';
import { accountFilter, policyAsksModel, type FilterAi, type FrozenFilterPolicy, type MailFilterView } from '../../settings/mail-filter-doc';
import type { Checked, LocalId } from '../contract';
import { mailboxLocalOfMessage } from '../../protocols/imap/local-id';
import { createClassifier } from './classifier';
import { classifyInputOf, factsOf, folderFactOf, listingFactsOf } from './facts';
import { isImapConnector, missingContainer, missingFolder, missingMessage, rawPageBound } from './missing';
import { decideFacts, folderVisible, needsFolderFacts, needsKnownFolder, needsPreview } from './rules';
import type {
  AiBinding, DescribeMiss, DescribeMode, FailReason, FilterCallCtx, FilterLogReason, FolderFact, MailFilterRuntime, ModelJudge, OriginalField, Verdict,
} from './types';
import { countWithheld, createModelJudge, JUDGE_RESERVE_MS, judgeCallsLeft } from './verdicts';

// =====================================================================================================================
// Texts and bounds

/** The reason of every "the filter could not be applied" answer. */
export const MAIL_FILTER_REASON = 'mail_filter_unavailable';
/** The hint when the stored filter cannot be read by this code. */
export const MAIL_FILTER_HINT = 'The owner\'s mail filter cannot be applied by this version of the server, so mail is not available. Tell the owner.';
/** The hint when the server's settings could not be read, so whether a filter is stored is not known. */
export const MAIL_FILTER_UNKNOWN_HINT = 'The server\'s settings could not be read just now, so mail is not available. Try again shortly; if it persists, tell the owner.';
/** The hint of a by-id call that could not be judged; the same for a message that exists and one that does not. */
export const MAIL_FILTER_UNCHECKED_HINT = 'The owner\'s mail filter could not check this right now, so nothing was read or changed. Try again later, or tell the owner.';

/** Provider pages one search reads at most, the first included. */
export const MAX_RAW_PAGES = 5;
/** A refill page asks for at least this many messages, whatever the caller's limit. An empty page with a next page says that
 *  hidden matches exist; with refills of the caller's size, a limit of 1 would say it for five of them, for any words the
 *  caller searches for. */
export const REFILL_PAGE_MIN = 25;
/** No further provider page is read with less than this left before the call's deadline (ms). */
export const REFILL_RESERVE_MS = 15_000;

/** A folder name no mailbox can have (IMAP lists none with a NUL): resolving it runs the connector's own miss. */
const NO_SUCH_FOLDER = '\u0000';

const unavailable = (hint: string): BridgeError => new BridgeError('upstream_unavailable', { reason: MAIL_FILTER_REASON, hint });
/** The refusal of a call under a filter that cannot be applied. */
export function unreadableRefusal(cause: 'section' | 'settings'): BridgeError {
  return unavailable(cause === 'settings' ? MAIL_FILTER_UNKNOWN_HINT : MAIL_FILTER_HINT);
}

/** The tools that only save what they compose; the roles they resolve to save it. */
const COMPOSE_TOOLS: readonly string[] = ['mail_draft', 'mail_send'];
function savesInto(tool: string, ref: MailContainerRef): boolean {
  return COMPOSE_TOOLS.includes(tool) && 'role' in ref && (ref.role === 'drafts' || ref.role === 'sent');
}

// =====================================================================================================================
// The runtime and the two call sites' function

/** AppDeps.mailFilter for one request: null exactly when the view is null (no filter is stored). No I/O. */
export function createMailFilterRuntime(view: MailFilterView | null, d: { readonly env: Env; readonly state: BridgeStateApi; now(): number }): MailFilterRuntime | null {
  if (view === null) return null;
  return Object.freeze({
    view,
    classifier: view.state === 'ready' ? createClassifier(d.env.AI as unknown as AiBinding | undefined, view.ai.model) : null,
    state: d.state,
    now: (): number => d.now(),
  });
}

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/** True when a call finds no filter member at all (`undefined`, not null) outside test mode: a plumbing fault. */
export function filterUnwired(runtime: MailFilterRuntime | null | undefined, testMode: boolean): boolean {
  return runtime === undefined && !testMode;
}

/** The end of each filtered connector's life (its counters, its cache row and its log line), by the connector handed out. */
const ENDINGS = new WeakMap<object, () => Promise<void>>();

/**
 * The connector an operation receives. The checked connector ITSELF when no filter is stored or the account's policy
 * catches nothing; else the filtered one. Without the request's filter member outside test mode → internal, one log line:
 * a missing wire must never show unfiltered mail.
 */
export function mailConnectorFor(conn: Checked<MailConnector>, runtime: MailFilterRuntime | null | undefined, ctx: Omit<FilterCallCtx, 'runtime'>): Checked<MailConnector> {
  if (filterUnwired(runtime, isTestMode())) {
    ctx.log.error('internal_error', { cid: ctx.sctx.correlationId, tool: ctx.tool, reason: 'mail_filter_unwired' });
    throw new BridgeError('internal', { reason: 'mail_filter_unwired' });
  }
  if (runtime === null || runtime === undefined) return conn;
  if (accountFilter(runtime.view, ctx.account).state === 'off') return conn;
  return withMailFilter(conn, { ...ctx, runtime });
}

/** Ends a connector mailConnectorFor handed out: undefined when it was not a filtered one. The promise never rejects. */
export function endMailFilter(conn: Checked<MailConnector>): Promise<void> | undefined {
  return ENDINGS.get(conn)?.();
}

// =====================================================================================================================
// The filtered connector

/** What a filtered call counts for its log line. */
interface Tally { examined: number; hidden: number; undecided: number; rawPages: number; reason: FilterLogReason | null }

/** What the filter says of one id. */
type Access = { readonly kind: 'visible' } | { readonly kind: 'missing'; readonly miss: DescribeMiss | null } | { readonly kind: 'undecided' };

const NO_FOLDERS: ReadonlyMap<string, FolderFact> = new Map<string, FolderFact>();
const VISIBLE: Access = Object.freeze({ kind: 'visible' as const });
const MAILBOX_GONE: DescribeMiss = Object.freeze({ error: 'not_found' as const, reason: 'mailbox' as const });

/** The connector with every method the table allows and nothing inherited (as the checked connector itself is built). */
function finished(methods: Partial<MailConnector>, end: () => Promise<void>): Checked<MailConnector> {
  const out = Object.assign(Object.create(null) as object, methods);
  for (const v of Object.values(out)) Object.freeze(v);
  Object.freeze(out);
  ENDINGS.set(out, end);
  return out as unknown as Checked<MailConnector>;
}

/** The filtered connector of an account whose filter is on or cannot be read. (An account whose filter is off never gets
 *  here: mailConnectorFor answers the connector itself.) */
export function withMailFilter(conn: Checked<MailConnector>, ctx: FilterCallCtx): Checked<MailConnector> {
  const filter = accountFilter(ctx.runtime.view, ctx.account);
  if (filter.state === 'off') return conn;
  const tally: Tally = { examined: 0, hidden: 0, undecided: 0, rawPages: 0, reason: null };
  if (filter.state === 'unreadable') {
    tally.reason = 'section_unreadable';
    return refusedConnector(conn, ctx, unreadableRefusal(filter.cause), ending(ctx, tally, () => null));
  }
  return filteredConnector(conn, ctx, filter.policy, filter.ai, tally);
}

/** Once, at the end of the call: the withheld counter (hidden and undecided messages alike: both were kept back) and the
 *  verdict cache, then the log line. Never throws. */
function ending(ctx: FilterCallCtx, tally: Tally, model: () => ModelJudge | null): () => Promise<void> {
  let ended = false;
  return async (): Promise<void> => {
    if (ended) return;
    ended = true;
    const judge = model();
    const withheld = tally.hidden + tally.undecided;
    try {
      if (judge !== null) await judge.finish(withheld, tally.undecided);
      else if (withheld > 0) await countWithheld(ctx.runtime.state, ctx.account, withheld, tally.undecided);
    } catch {
      // Counting and caching never change an answer.
    }
    try {
      const s = judge?.stats;
      const reason = tally.reason ?? s?.reason ?? null;
      ctx.log.info('mail_filter', {
        cid: ctx.sctx.correlationId, tool: ctx.tool, account: ctx.account, examined: tally.examined, hidden: tally.hidden,
        undecided: tally.undecided, ai: { asked: s?.asked ?? 0, cached: s?.cached ?? 0, failed: s?.failed ?? 0 }, rawPages: tally.rawPages,
        ...(reason !== null ? { reason } : {}),
      });
    } catch {
      // Logging never breaks a call.
    }
  };
}

/** Under a filter that cannot be applied: only what a draft or send without a stored message needs. */
function refusedConnector(conn: Checked<MailConnector>, ctx: FilterCallCtx, refusal: BridgeError, end: () => Promise<void>): Checked<MailConnector> {
  const refuse = async (): Promise<never> => { throw refusal; };
  const c = conn as MailConnector;
  const methods: Partial<MailConnector> = {
    // mail_send reads the folder view before it resolves its folders (the session keeps it); it uses nothing of the answer.
    listContainers: async (o) => {
      if (!COMPOSE_TOOLS.includes(ctx.tool)) throw refusal;
      await c.listContainers({ ...(o?.fresh === true ? { fresh: true } : {}), counts: false });
      return [];
    },
    resolveContainer: async (ref) => {
      if (!savesInto(ctx.tool, ref)) throw refusal;
      return c.resolveContainer(ref);
    },
    search: refuse,
    fetchMessage: refuse,
  };
  if (c.update !== undefined) methods.update = refuse;
  if (c.threadRef !== undefined) methods.threadRef = refuse;
  if (c.saveDraft !== undefined) methods.saveDraft = (m, o) => c.saveDraft!(m, o);
  if (c.saveSentCopy !== undefined) methods.saveSentCopy = (m, o) => c.saveSentCopy!(m, o);
  return finished(methods, end);
}

/** A resolved container's fact joined with the listing's: the same local, or (a role container has a local of its own on
 *  Graph) the listed folder that holds its role. The listing knows the full path and every role. Null: it is not listed. */
function joinedFact(c: MailContainerDto, listing: readonly MailContainerDto[], facts: ReadonlyMap<string, FolderFact>): FolderFact | null {
  const listed = listing.find((x) => x.local === c.local) ?? (c.role === null ? undefined : listing.find((x) => x.role === c.role || x.roleHints.includes(c.role!)));
  const fact = listed === undefined ? undefined : facts.get(listed.local);
  if (fact === undefined) return null;
  const own = folderFactOf(c);
  const role = fact.role ?? own.role;
  const hints = [own.role, fact.role, ...own.roleHints, ...fact.roleHints].filter((r, i, all) => r !== null && r !== role && all.indexOf(r) === i);
  return { ...fact, role, roleHints: hints as FolderFact['roleHints'] };
}

/** A container that is a view: it holds no message of its own, so it says nothing about the folder of one listed from it.
 *  Gmail's All Mail and Archive (`virtual`), and Graph's search folders.
 *  BEFORE A GENERIC IMAP ACCOUNT IS WIRED: its mailboxes with the flags \All and \Flagged (RFC 6154) are such views too and
 *  must be marked by the IMAP connector as `searchFolder` is by Graph's, or a search of them shows mail from a blocked folder.
 *  iCloud has neither. */
const isView = (c: MailContainerDto): boolean => c.kind === 'virtual' || c.searchFolder === true;

function filteredConnector(conn: Checked<MailConnector>, ctx: FilterCallCtx, policy: FrozenFilterPolicy, ai: Readonly<FilterAi>, tally: Tally): Checked<MailConnector> {
  const c = conn as MailConnector;
  const imap = isImapConnector(ctx.connector);
  // An allow-only policy with no allow rule hides every folder, so which mailbox an id names matters there too.
  const folderRules = needsFolderFacts(policy) || (policy.mode === 'allow' && !policy.rules.some((r) => r.effect === 'allow'));
  /** A message whose folder is not known is hidden. The declaration says whether containers are labels; where nothing says so
   *  they are folders, which hides more. */
  const knownOnly = ctx.labels !== true && needsKnownFolder(policy);
  const snippets = needsPreview(policy);
  const readsHeaders = policy.categories.length > 0 || policy.rules.some((r) => r.kind !== 'folder');
  const left = (): number => ctx.sctx.deadlineAt - Date.now();

  // ----- the model (one judge per call, only for a policy that asks it) -----

  let judge: ModelJudge | null = null;
  const model = (): ModelJudge | null => {
    if (judge === null && policyAsksModel(policy)) {
      judge = createModelJudge({ account: ctx.account, policy, ai, runtime: ctx.runtime, deadlineAt: ctx.sctx.deadlineAt });
    }
    return judge;
  };
  /** Why the model is known to be out before any message is looked at; null when it can be asked, or never is. Too little time
   *  left to ask is an outage too: a message that needs the model could not be told from a missing one. */
  const knownOutage = async (): Promise<FailReason | null> => {
    const m = model();
    if (m === null) return null;
    return left() < JUDGE_RESERVE_MS ? 'timeout' : m.unavailable();
  };

  // ----- folders: what the call resolved, joined with one listing when a folder rule exists -----

  const resolved = new Map<string, MailContainerDto>();
  let listing: readonly MailContainerDto[] | null = null;
  let listed: ReadonlyMap<string, FolderFact> = NO_FOLDERS;
  let facts: ReadonlyMap<string, FolderFact> | null = null;

  const list = async (o: MailListOptions): Promise<readonly MailContainerDto[]> => {
    const all = await c.listContainers({ ...(o.fresh === true ? { fresh: true } : {}), counts: false });
    listing = all;
    listed = listingFactsOf(all);
    facts = null;
    return all;
  };
  /** The fact of every folder known in this call, by local; empty when no folder rule needs them. With `knownOnly` a resolved
   *  container counts only when it is listed: IMAP describes any name it is asked about, listed or not. */
  const folders = async (): Promise<ReadonlyMap<string, FolderFact>> => {
    if (!folderRules) return NO_FOLDERS;
    const all = listing ?? await list({});
    if (facts === null) {
      const m = new Map<string, FolderFact>();
      // A view (Gmail's All Mail) is named only by a search of it, so it is no fact of a message: a folder rule judges a
      // listed message as it judges one read by id.
      for (const x of all) if (!isView(x)) m.set(x.local, listed.get(x.local) ?? folderFactOf(x));
      for (const x of resolved.values()) {
        const fact = isView(x) ? null : joinedFact(x, all, listed) ?? (knownOnly ? null : folderFactOf(x));
        if (fact !== null) m.set(x.local, fact);
      }
      facts = m;
    }
    return facts;
  };
  /** The container of that local, as this call resolved or listed it. */
  const containerAt = (local: string): MailContainerDto | undefined => resolved.get(local) ?? listing?.find((x) => x.local === local);
  /** IMAP: whether the id names a mailbox that must answer as one that does not exist: hidden, or not listed. */
  const inGoneMailbox = (id: LocalId, known: ReadonlyMap<string, FolderFact>): boolean => {
    const mailbox = imap && knownOnly ? mailboxLocalOfMessage(id) : null;
    if (mailbox === null) return false;
    const folder = known.get(mailbox);
    return folder === undefined || !folderVisible(policy, folder);
  };

  // ----- messages -----

  /** One verdict per envelope: rules and categories, then the model for what they leave open. */
  const judgeAll = async (envelopes: readonly MailEnvelopeDto[]): Promise<Verdict[]> => {
    if (envelopes.length === 0) return [];
    const known = await folders();
    const out: Verdict[] = [];
    const open: number[] = [];
    const inputs: ReturnType<typeof classifyInputOf>[] = [];
    for (const [i, e] of envelopes.entries()) {
      // Its folder may be a blocked one: below the depth or past the end of the folder walk, made since the listing was cached,
      // or not named at all because the message was listed from a view.
      if (knownOnly && e.containers.some((c) => !known.has(c))) {
        out.push({ kind: 'hidden', by: 'rule' });
        continue;
      }
      const f = await factsOf(e, known);
      const d = decideFacts(policy, f);
      if (d.kind === 'hidden') out.push({ kind: 'hidden', by: d.by });
      // No headers, or headers that cannot be parsed: a rule or category that reads them could not see what it should catch.
      else if (readsHeaders && f.headersUnread === true) out.push({ kind: 'undecided', reason: 'malformed' });
      else if (d.kind === 'visible') out.push({ kind: 'visible' });
      else {
        // Undecided until the model has answered, whatever happens in between.
        out.push({ kind: 'undecided', reason: 'model' });
        open.push(i);
        inputs.push(classifyInputOf(f, policy.categories));
      }
    }
    const m = open.length > 0 ? model() : null;
    if (m !== null) {
      const answers = await m.judge(inputs);
      for (const [n, i] of open.entries()) out[i] = answers[n] ?? { kind: 'undecided', reason: 'model' };
    }
    tally.examined += envelopes.length;
    for (const v of out) {
      if (v.kind === 'hidden') tally.hidden += 1;
      else if (v.kind !== 'visible') {
        tally.undecided += 1;
        tally.reason ??= v.reason;
      }
    }
    return out;
  };

  /** Ids found visible in this call (a reply reads the original, then its thread): never described twice. */
  const seen = new Set<string>();

  /**
   * What each id is to the caller, in order. The same steps run for an id that exists and one that does not: the model's
   * availability, the listing (with a folder rule), one `describe`. An id in a mailbox that is hidden or not listed is never
   * described, so the two cost the same down to the commands and leave the folder cache as it is.
   */
  const access = async (ids: readonly LocalId[], mode: DescribeMode, field: OriginalField | null): Promise<Access[]> => {
    const ask = ids.filter((id, i) => !seen.has(id) && ids.indexOf(id) === i);
    const answers = new Map<string, Access>();
    if (ask.length > 0) {
      if (c.describe === undefined) {
        tally.undecided += ask.length;
        tally.reason ??= 'describe_missing';
        return ids.map((id): Access => (seen.has(id) ? VISIBLE : { kind: 'undecided' }));
      }
      const outage = await knownOutage();
      const known = await folders();
      const asked: LocalId[] = [];
      for (const id of ask) {
        if (!inGoneMailbox(id, known)) {
          asked.push(id);
          continue;
        }
        // For the owner's count only: an id in a listed, hidden folder counts as withheld, whether or not a message has it.
        if (known.has(mailboxLocalOfMessage(id) ?? '')) tally.hidden += 1;
        if (outage !== null) tally.reason ??= outage;
        answers.set(id, outage !== null ? { kind: 'undecided' } : { kind: 'missing', miss: MAILBOX_GONE });
      }
      const items = asked.length === 0 ? [] : (await c.describe(asked, { snippets, mode, ...(field !== null ? { field } : {}) })).items;
      if (items.length !== asked.length || items.some((x, i) => x.local !== asked[i])) {
        throw new BridgeError('upstream_unavailable', { reason: 'connector_output_invalid' });
      }
      const envelopes: MailEnvelopeDto[] = [];
      for (const x of items) if (x.found) envelopes.push(x.envelope);
      const verdicts = await judgeAll(envelopes);
      let next = 0;
      for (const x of items) {
        const v = x.found ? verdicts[next++] : undefined;
        if (v?.kind === 'visible') {
          seen.add(x.local);
          continue;
        }
        if (v?.kind === 'undecided' || outage !== null) {
          tally.reason ??= outage;
          answers.set(x.local, { kind: 'undecided' });
          continue;
        }
        answers.set(x.local, { kind: 'missing', miss: x.found ? null : { error: x.error, ...(x.reason !== undefined ? { reason: x.reason } : {}) } });
      }
    }
    return ids.map((id): Access => (seen.has(id) ? VISIBLE : answers.get(id) ?? { kind: 'undecided' }));
  };

  /** Runs `then` for a visible id; anything else is thrown without it. */
  const guarded = async <T>(id: LocalId, mode: DescribeMode, field: OriginalField | null, then: () => Promise<T>): Promise<T> => {
    const [a] = await access([id], mode, field);
    if (a?.kind === 'visible') return then();
    if (a?.kind === 'missing') throw missingMessage(ctx.connector, mode, field, a.miss);
    throw unavailable(MAIL_FILTER_UNCHECKED_HINT);
  };

  // ----- the methods -----

  const methods: Partial<MailConnector> = {
    listContainers: async (o) => {
      const all = await list(o ?? {});
      return all.filter((x) => folderVisible(policy, listed.get(x.local) ?? folderFactOf(x))).map((x) => ({ ...x, messages: null, unseen: null }));
    },

    resolveContainer: async (ref) => {
      if (savesInto(ctx.tool, ref)) return c.resolveContainer(ref);
      // The listing first: read only once a folder is found, it would tell a hidden folder from a missing one by its requests.
      await folders();
      const x = await c.resolveContainer(ref);
      // IMAP: a name missing from the cached view was looked up in a fresh one, which the session holds now: no request.
      if (imap && knownOnly && !('local' in ref) && !listed.has(x.local)) await list({});
      resolved.set(x.local, x);
      facts = null;
      const known = (await folders()).get(x.local);
      // Not listed: with `knownOnly` it is a folder that does not exist, but for a view, which has no messages of its own.
      const fact = known ?? (knownOnly && !isView(x) ? null : listed.get(x.local) ?? folderFactOf(x));
      if (fact !== null && folderVisible(policy, fact)) return { ...x, messages: null, unseen: null };
      const unlisted = missingContainer(ctx.connector, ref);
      if (unlisted !== null) return unlisted;
      if (imap) await missOnce(c);
      throw missingFolder(ctx.connector, ref);
    },

    search: async (q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> => {
      const fact = (await folders()).get(q.container);
      const from = containerAt(q.container);
      const view = from !== undefined && isView(from);
      if (fact === undefined ? knownOnly && !view : !folderVisible(policy, fact)) throw missingFolder(ctx.connector, { local: q.container });
      // While the model is known to be out, nothing in the answer may depend on how many unchecked messages match: the source is
      // marked whatever matches, and they neither stop the refill nor leave a next page behind (below).
      const outage = await knownOutage();
      let undecided = 0;
      const mark = (): void => {
        const unchecked = Math.max(undecided, outage === null ? 0 : 1);
        const notes = ctx.sctx.notes?.undecided;
        if (unchecked > 0) notes?.set(ctx.account, (notes.get(ctx.account) ?? 0) + unchecked);
      };
      if (outage !== null) tally.reason ??= outage;
      // The real folder of every message in a view is unknown, so all of it is hidden. Not even one page is read: a next page,
      // or the pages it takes to reach the end, would tell how much there is.
      if (view && knownOnly) {
        mark();
        return { items: [], next: null };
      }
      const asked = q.includeSnippets === true;
      const query: MailQuery = asked || !snippets ? q : { ...q, includeSnippets: true };
      const items: MailEnvelopeDto[] = [];
      const refill = Math.max(page.limit, REFILL_PAGE_MIN);
      const maxPages = rawPageBound(ctx.connector, ctx.requestsPerCall, refill, MAX_RAW_PAGES);
      let position = page.position;
      let next: MailSearchPageDto['next'];
      for (let pages = 0; ;) {
        let raw: MailSearchPageDto;
        try {
          raw = await c.search(query, { limit: pages === 0 ? page.limit : refill, position });
        } catch (e) {
          // A refill that fails ends the page where the last good one ended: the next page starts there and meets the error.
          if (pages === 0 || !(e instanceof BridgeError)) throw e;
          next = outage === null ? position : null;
          break;
        }
        pages += 1;
        tally.rawPages += 1;
        const verdicts = await judgeAll(raw.items);
        const before = undecided;
        const shown: MailEnvelopeDto[] = [];
        for (const [i, e] of raw.items.entries()) {
          const v = verdicts[i];
          if (v?.kind === 'visible') shown.push(asked ? e : { ...e, snippet: null });
          else if (v?.kind !== 'hidden') undecided += 1;
        }
        const stop = pages >= maxPages || left() < REFILL_RESERVE_MS;
        if (outage !== null) {
          // In an outage a next page is promised only when a message that can be shown is known to be on it: a full page reads
          // on until it finds one, and the next page then starts with the provider page that holds it. Otherwise paging ends
          // here (the source is marked, so the caller searches again later).
          if (items.length >= page.limit && shown.length > 0) {
            next = position;
            break;
          }
          items.push(...shown);
          next = null;
          if (raw.next === null || stop) break;
          position = raw.next;
          continue;
        }
        items.push(...shown);
        next = raw.next;
        if (next === null || items.length >= page.limit || stop) break;
        // Reading on is no use while the model does not answer. And past the model calls of the request (its accounts share them)
        // the messages would be dropped as undecided, although the next page can still judge them.
        if (undecided > before || (judge !== null && judgeCallsLeft(ctx.runtime) < refill)) break;
        position = next;
      }
      mark();
      return { items, next };
    },

    fetchMessage: (id, o) => guarded(id, o.mode, o.mode === 'original' ? o.field : null, () => c.fetchMessage(id, o)),
  };

  if (c.threadRef !== undefined) {
    methods.threadRef = (id) => guarded(id, 'thread', 'replyToId', () => c.threadRef!(id));
  }
  if (c.update !== undefined) {
    methods.update = async (ids, change, o): Promise<MailUpdateOutcomeDto> => {
      const found = await access(ids, 'update', null);
      if (found.some((a) => a.kind === 'undecided')) throw unavailable(MAIL_FILTER_UNCHECKED_HINT);
      const rest = ids.filter((_, i) => found[i]?.kind === 'visible');
      const done: MailUpdateOutcomeDto = rest.length === 0 ? { results: [], firstFatal: null }
        : o === undefined ? await c.update!(rest, change) : await c.update!(rest, change, o);
      const results: MailUpdateOutcomeDto['results'] = [];
      for (const [i, id] of ids.entries()) {
        const a = found[i];
        if (a?.kind === 'missing') {
          results.push({ local: id, ok: false, newLocal: null, error: missingMessage(ctx.connector, 'update', null, a.miss).code });
          continue;
        }
        const r = done.results.find((x) => x.local === id);
        if (r !== undefined) results.push(r);   // without one, the operation reports the id as internal, as it always has
      }
      return { results, firstFatal: done.firstFatal };
    };
  }
  if (c.saveDraft !== undefined) methods.saveDraft = (m, o) => c.saveDraft!(m, o);
  if (c.saveSentCopy !== undefined) methods.saveSentCopy = (m, o) => c.saveSentCopy!(m, o);

  return finished(methods, ending(ctx, tally, () => judge));
}

/** IMAP: a folder missing from the cached view costs one fresh listing before the answer; a hidden one was found in the
 *  cache, so the connector's own miss is run for it (no listing when the view is already fresh, as for a missing one). */
async function missOnce(c: MailConnector): Promise<void> {
  try {
    await c.resolveContainer({ ref: NO_SUCH_FOLDER, field: 'folder' });
  } catch (e) {
    if (!(e instanceof BridgeError) || e.code !== 'not_found') throw e;
  }
}
