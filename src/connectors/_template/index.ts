// THE TEMPLATE'S CODE: a read-only REST mail connector that does nothing. Copy this directory to src/connectors/<your-id>/
// and fill it in (docs/CONNECTORS.md walks through it). This file is the CODE half of a connector; the declaration it runs
// under is ./manifest. Every method of the mail connector interface (src/categories/mail/dto.ts MailConnector) is here, stubbed,
// and each comment says what a real connector does there, which handle it uses and what it must never do.
//
// WHAT THE CONNECTOR RECEIVES. `create(h)` is called once per tool call with the call's handles (ConnectorHandles). It
// builds the connector object and returns it; the handles end when the call does. The connector has no other way out: no
// network (the source rules ban `fetch`, sockets and the platform's globals), no storage, no clock but `h.now()`, no
// environment, and no import of anything but the connector kit (../../gateway/kit), contract and category TYPES, the
// protocol modules under src/protocols and this connector's own files (rule C1; docs/CONNECTORS.md lists the rules).
//  - h.http({ route, method, path }): sends ONE request on a route the declaration lists, and resolves with the response
//    whatever its status (it throws only for what the core refuses or what went wrong below it: an undeclared route, a
//    timeout, a body over the cap). It never follows a redirect. Map the status yourself with `statusToError`.
//  - h.log.event(code, fields): a log line from a closed vocabulary; never a value taken from the provider.
//  - h.now() / h.deadlineAt: the clock and the call's deadline (epoch ms); read time only here.
//  - h.account / h.settings: who the call is for, and the binding's settings parsed by the declaration's schema.
// There is no handle for the token: the core adds it below `h.http` and never shows it to the connector.
//
// WHAT THE CORE DOES AROUND THIS (so the connector does not): it refuses a method of an op that is switched off, checks the
// capability a method needs, applies policy, quotas and the owner's confirmation, wraps untrusted text and renders it,
// parses every result with the category's DTO schema (so a result must be plain data of exactly that shape), and
// sanitizes every error before the model sees it. So this code carries NO policy, quota or capability check, NO untrusted
// text wrapping and NO presentation: it returns raw strings and bytes in the DTO shape, and throws BridgeError.
//
// ERRORS. Throw `new BridgeError(code, detail)` (from the kit). The detail is closed per code (a `reason` from the category's
// list, a `field` the method may name, a `retryAfterSec`): NEVER put text the provider sent into an error or a log line,
// not even a part of it (the conformance kit plants canary strings in the provider's answers and fails a connector whose
// errors or logs carry one). A provider's HTTP status becomes an error through `statusToError` (below).
//
// IDS. A LocalId (a message, a container) is a string of 1 to 1,000 printable ASCII characters without a space that this
// connector makes up and later reads back. Mint one with `asLocal(providerId)` (it refuses a malformed one), and when a
// method is GIVEN an id, check its shape before using it (`isLocalId`, then the provider's own pattern, which the route's
// path capture repeats): a malformed id is a bare `internal` error, never a request.
//
// STATE. None at module level (a module-level `let` or a mutable object is refused by the source rules). A per-call memo
// lives inside `create(h)`'s closure, as Gmail's label list does.
import { BridgeError, defineConnector, isLocalId, statusToError } from '../../gateway/kit';
import type { ConnectorHandles, ConnectorImpl, HttpResponse, LocalId, MailCapability } from '../../gateway/contract';
import type {
  MailConnector, MailContainerListDto, MailContainerRef, MailFetchedDto, MailFetchOptions, MailListOptions, MailPageRequest, MailQuery,
  MailSearchPageDto,
} from '../../categories/mail/dto';
import { templateManifest } from './manifest';

/** The most a search page may hold: the category's limit (KIT_LIMITS.mailSearchMax). A real connector reads it from the kit. */
const PAGE_LIMIT_MAX = 50;

function createTemplate(h: ConnectorHandles<unknown>): MailConnector {
  /**
   * One GET on a declared route, with the status mapped. This is the only place the template sends a request, and the
   * only place it uses `statusToError`: it turns any status that is not 2xx (and not 304) into the shared error (401
   * upstream_auth_failed, 404 not_found, 413 too_large, 429 rate_limited with the parsed Retry-After, 5xx
   * upstream_unavailable ...), and returns null for a good answer. `nowMs` lets it read an HTTP-date Retry-After. A
   * connector that knows a provider's own error bodies maps those BEFORE this call, from the body's code, never its text.
   * `notFound: 'stale_id'` is for a provider whose 404 means "that id changed" (IMAP UIDVALIDITY is the example).
   */
  async function get(route: string, path: string): Promise<HttpResponse> {
    const res = await h.http({ route, method: 'GET', path });
    const failure = statusToError(res, { nowMs: h.now() });
    if (failure !== null) throw failure;
    return res;
  }

  /**
   * A-M1: every container (a folder or a label), in the provider's order. A real connector reads each page of the
   * provider's folder list on route `folders` (follow the provider's next-page link only by building the next path itself
   * from the token, never by sending a URL the provider handed over), maps every folder to a MailContainerDto (`local`
   * from `asLocal`, `role` from the provider's well-known ids, `messages` and `unseen` null unless `o.counts` is set,
   * and then at most KIT_LIMITS.linkedFolderCountsMax counts, each only while `h.deadlineAt - h.now()` leaves time), and
   * returns them. It must not return more than the category's cap (an excess is too_large{reason:'too_many_folders'}).
   * The template sends the request, ignores the answer and returns an empty list. To read the answer use the kit's
   * `json(res)` (a body that is not a JSON object is upstream_unavailable{malformed}).
   */
  async function listContainers(_o?: MailListOptions): Promise<MailContainerListDto> {
    await get('folders', '/v1/folders?pageSize=100');
    return [];
  }

  /**
   * A-M2: one container by role, by name or by the local id this connector minted earlier.
   *  - `{ role }`: the container that plays that role (inbox, sent, drafts, trash, junk, archive); when the provider has
   *    none, `unsupported{reason:'folder_role_missing'}`.
   *  - `{ ref, field }`: a name the owner typed for the argument `field` ('folder' or 'moveTo'); an unknown name is
   *    `not_found{field}` (name the field, and only that field).
   *  - `{ local }`: a container this connector minted earlier, possibly in another call: re-read the listing (or the one
   *    folder) and describe it; never rely on what an earlier call listed; an id the provider does not have is
   *    `not_found`; a malformed one is the bare `internal`.
   * The template has no containers, so a name or an id is never found.
   */
  async function resolveContainer(ref: MailContainerRef): Promise<never> {
    const r = ref as { readonly role?: unknown; readonly ref?: unknown; readonly field?: unknown; readonly local?: unknown };
    if (typeof r.role === 'string') throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    if (typeof r.ref === 'string') {
      if (r.field !== 'folder' && r.field !== 'moveTo') throw new BridgeError('internal');
      throw new BridgeError('not_found', { field: r.field });
    }
    if (typeof r.local === 'string') {
      if (!isLocalId(r.local)) throw new BridgeError('internal');
      throw new BridgeError('not_found');
    }
    throw new BridgeError('internal');
  }

  /**
   * C§6.2 search with A-M8 positions: one page of one container's messages that match the query, newest first.
   * A real connector: checks `page.limit` (an integer from 1 to KIT_LIMITS.mailSearchMax, else internal), reads the
   * position it gave out last time (`page.position`, null for the first page: check it is the shape the connector made, else
   * internal) and sends one request on route `messages` (`/v1/folders/<container>/messages?pageSize=..&pageToken=..&q=..`,
   * every query value percent-encoded), reads each hit's envelope from the answer (or from one extra request per hit, at
   * most KIT_LIMITS.linkedConcurrency at once), and returns `items` (MailEnvelopeDto, each with the header block as raw
   * text; snippet only when `q.includeSnippets`) and `next`: a plain-data position that lets this connector fetch the next
   * page, or null when there is none. It sends no write, and it never puts the query's text into an error or a log line.
   * The template has no messages.
   */
  async function search(_q: MailQuery, page: MailPageRequest): Promise<MailSearchPageDto> {
    const limit = page.limit;
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > PAGE_LIMIT_MAX) throw new BridgeError('internal');
    return { items: [], next: null };
  }

  /**
   * A-M5 (named `fetchMessage`: the name `fetch` is banned in connector code): the bytes of one message.
   * `o.mode` is 'get' (the message, to be shown), 'attachment' (the message bytes, to read one attachment from) or
   * 'original' (compose: never asked of a read-only connector, answer the bare `internal`). A real REST connector reads the
   * message on route `message-raw` (a read, with the larger response cap), refuses one above KIT_LIMITS.fullParseMaxBytes
   * with `too_large{limit}` before reading more, and returns `{ mode: 'linked', form: 'raw', bytes, providerSize, summary }`
   * (or the `rebuilt` form for a message too large to fetch whole) and, for 'attachment', `{ mode: 'attachment', bytes,
   * sizeBytes }`. A malformed id is the bare `internal` (never a request); an id the provider no longer knows is
   * `not_found`, which `statusToError` already makes of a 404.
   * The template has no message, so a well-formed id is not found.
   */
  async function fetchMessage(id: LocalId, o: MailFetchOptions): Promise<MailFetchedDto> {
    const mode = (o as { readonly mode?: unknown }).mode;
    if (mode !== 'get' && mode !== 'attachment') throw new BridgeError('internal');
    if (!isLocalId(id)) throw new BridgeError('internal');
    throw new BridgeError('not_found');
  }

  // NOT HERE, on purpose: `update`, `saveDraft`, `saveSentCopy` and `threadRef` are the interface's optional methods, for
  // a connector that writes (moves and flags, drafts, a sent copy, a thread). A read-only connector leaves them out:
  // the declaration has no write route, and the core refuses a write call to a connector without the method. Adding one
  // is a new write path (it needs a write scope and routes in the declaration, snapshots and quotas in the category),
  // and a reviewer's decision, not a copy-and-edit.
  return Object.freeze({ listContainers, resolveContainer, search, fetchMessage });
}

/**
 * The code half of the declaration: the base capabilities (a function of the declaration alone, with no request; a
 * connector whose capabilities depend on the account probes here, through the handles it is given, and nowhere else) and
 * the per-call connector. Neither may use `this` (the kit calls them with another one).
 */
export function templateImpl(): ConnectorImpl<MailConnector, MailCapability, unknown> {
  return {
    capabilities: async (): Promise<readonly MailCapability[]> => templateManifest.baseCapabilities.slice(),
    // create() builds the connector and nothing else: no request, no log line, no timer. The conformance kit fails a
    // connector that touches a handle here (kit.create-makes-no-request).
    create: (h: ConnectorHandles<unknown>): MailConnector => createTemplate(h),
  };
}

/** The template connector: its declaration (by identity) and this code. Not registered anywhere (see ./manifest). */
export const templateConnector = defineConnector(templateManifest, templateImpl());
