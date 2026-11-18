// The body inspectors of the REST mail write routes (S2, the reviewed bearer write rule; security rule "REST writes";
// GATEWAY-CONTRACTS C§5). CORE code: registered in src/gateway/inspect.ts INSPECTORS, run by the connector handles
// (src/gateway/handles.ts) over the CHECKED request (the route match's pathname, decoded query and private body copy)
// before any credential is attached. Nothing under src/connectors may import this module.
//
// Six inspectors, each PURE and SYNCHRONOUS, each refusing everything outside its closed list:
//  - graph-flags-patch (Graph message-flags, PATCH): exactly `{"isRead"?: boolean, "flag"?: {"flagStatus": "flagged" |
//    "notFlagged" | "complete"}}`, at least one key, at most 256 bytes. The flag is NESTED as Graph's followupFlag is; any
//    other key, at either level (`dueDateTime`, `startDateTime`, `subject`, `body`, …), is refused.
//  - graph-move (Graph message-move, POST): exactly `{"destinationId": …}` naming a well-known folder of
//    GRAPH_MOVE_WELL_KNOWN (inbox, archive, deleteditems, junkemail) or an opaque folder id. Drafts, Sent Items, Outbox
//    and every other well-known name are refused: any destination made only of ASCII letters is taken for a well-known
//    name (Graph's are all letters, compared without case) and must be one of the four exactly.
//  - graph-draft-mime (Graph draft-create, POST): standard base64 (with padding, no whitespace) whose decoded bytes are,
//    byte for byte, a DRAFT-mode message ctx.compose produced in this call (cx.composedDraft). A send-mode message, a
//    message of another call or any other bytes are refused.
//  - gmail-modify (Gmail message-modify, POST): exactly `{"addLabelIds"?: […], "removeLabelIds"?: […]}`, at least one
//    label in all, each list at most 4 distinct labels from GMAIL_MODIFY_SYSTEM_LABELS (INBOX, UNREAD, STARRED) or a
//    user label `Label_<1 to 20 digits>`, and never the same label in both lists. SENT, DRAFT, TRASH, SPAM, CHAT,
//    IMPORTANT, CATEGORY_* and everything else are refused (trash is its own route; nothing is ever deleted).
//  - gmail-draft-create (Gmail draft-create, POST): exactly `{"message": {"raw": …, "threadId"?: …}}`, `raw` unpadded
//    base64url whose decoded bytes are a draft-mode message composed in this call, `threadId` a Gmail id that equals a
//    thread reference recorded in this call (cx.threadRefOk). Drafts are create-only (there is no drafts.update route).
//  - gmail-empty-body (Gmail message-trash, POST): no body at all (Gmail: "The request body must be empty").
//
// WRITE TARGETS (S2, review finding C-4). The call state records write targets (CallStateView.targets, so the inspection
// context has `targetOk`; a REST mail call's always does, from CallContext.recordWriteTargets: RestCallStateView makes the
// member non-optional), and the four update
// inspectors also tie the request to what the CATEGORY decided for this call: graph-flags-patch, graph-move, gmail-modify
// and gmail-empty-body accept only a message id (the path's segment after /messages/, percent-decoded) the category
// recorded; graph-move accepts only the destination the category resolved (`wk:<name>` or `id:<folder id>` in
// cx.resolved), so a folder id the connector read on its own (Recoverable Items, Drafts, Sent Items, Outbox) is refused
// and a flag-only call moves nothing; gmail-modify accepts a user label only when it is a resolved destination; the trash
// route needs the Trash container resolved. FAIL CLOSED (S2 fix pass, supervisor ruling 1): a context without
// `targetOk` (a call state that records no targets: NO_CALL_STATE, a test state) refuses every one of these four routes,
// so a write call whose category recorded nothing writes nothing.
//
// Every JSON body must be CANONICAL: UTF-8 (fatal decoding, no byte-order mark) whose text equals JSON.stringify of its
// own parse. That refuses duplicate keys (JSON.parse keeps the last one, a provider might keep the first), whitespace,
// escaped spellings and number spellings a provider could read differently from this inspector; the connectors' body
// builders (src/protocols/mailrest) produce exactly that form. Every inspector refuses a request that carries any query
// key. Missing call-state members (composedDraft, threadRefOk, optional in the contract type) are read as "no": fail
// closed.
//
// CAPTURED BUILT-INS (as routes.ts and inspect.ts): JSON parsing and serialization, UTF-8 decoding, descriptor reads,
// prototype and array tests and regular-expression execution use src/core/intrinsics.ts, so a connector that replaced a
// live global cannot change a verdict. Left live, deliberately: String prototype methods on the inspector's own values.
import type { InspectedRequest, InspectionContext, InspectorRefusal, InspectorSpec, InspectorVerdict } from '../contract';
import { b64urlDecode } from '../../core/crypto';
import {
  freeze, hasOwn, isArray, jsonParse, jsonStringify, keys, objectPrototype, ownDescriptor, ownSymbols, percentDecodeOrNull, protoOf, regExpTest,
  setHas, typedArrayByteLength, utf8Decode,
} from '../../core/intrinsics';

// =====================================================================================================================
// The closed lists (restated independently of the connectors' body builders in src/protocols/mailrest; a unit test ties
// them, so a builder bug cannot widen what the inspectors admit)

/** The Graph well-known destinations a move may name (archive is Graph's One-Click Archive folder). */
export const GRAPH_MOVE_WELL_KNOWN: readonly string[] = freeze(['inbox', 'archive', 'deleteditems', 'junkemail']);
/** The Graph flag states (followupFlag.flagStatus). */
export const GRAPH_FLAG_STATUSES: readonly string[] = freeze(['flagged', 'notFlagged', 'complete']);
/** Largest Graph flags body. */
export const GRAPH_FLAGS_MAX_BYTES = 256;
/** The Gmail system labels a modify may add or remove. */
export const GMAIL_MODIFY_SYSTEM_LABELS: readonly string[] = freeze(['INBOX', 'UNREAD', 'STARRED']);
/** Most labels in one list of a modify. */
export const GMAIL_MODIFY_MAX_PER_LIST = 4;
/** The inspector ids this module registers (inspect.ts INSPECTORS). */
export const REST_MAIL_INSPECTOR_IDS: readonly string[] = freeze([
  'graph-flags-patch', 'graph-move', 'graph-draft-mime', 'gmail-modify', 'gmail-draft-create', 'gmail-empty-body',
]);

/** A user label id as Gmail mints them. */
const GMAIL_USER_LABEL_RE = /^Label_[0-9]{1,20}$/;
/** A Gmail message or thread id (lowercase hex; the ThreadRefDto rule). */
const GMAIL_ID_RE = /^[0-9a-f]{6,32}$/;
/** A destination made only of ASCII letters: Graph's well-known names are all of this form. */
const LETTERS_RE = /^[A-Za-z]+$/;
/** An opaque Graph folder id: 1 to 512 printable ASCII characters without space (as the read code accepts ids). */
const GRAPH_ID_RE = /^[!-~]{1,512}$/;
/** Standard base64 with padding, nothing else. */
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** Unpadded base64url. */
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

// =====================================================================================================================
// Shared readers

const OK: InspectorVerdict = freeze({ ok: true as const });
const no = (reason: InspectorRefusal): InspectorVerdict => freeze({ ok: false as const, reason });

/** True when the request carries no query key. */
function noQuery(req: InspectedRequest): boolean {
  return keys(req.query).length === 0;
}

/** An own DATA property's value (an accessor is never run: `absent`). */
function ownValue(o: object, key: string, absent: unknown): unknown {
  const d = ownDescriptor(o, key);
  return d !== undefined && hasOwn(d, 'value') ? d.value as unknown : absent;
}

/** A plain JSON object (as JSON.parse makes them): its own string keys; else null. */
function objectKeys(v: unknown): readonly string[] | null {
  if (v === null || typeof v !== 'object' || isArray(v)) return null;
  if (protoOf(v) !== objectPrototype || ownSymbols(v).length > 0) return null;
  return keys(v);
}

/** Every key of `ks` is in `allowed`. */
function within(ks: readonly string[], allowed: readonly string[]): boolean {
  for (const k of ks) if (!allowed.includes(k)) return false;
  return true;
}

const NONE = Symbol('none');

/**
 * The body as canonical JSON: fatal UTF-8 with no byte-order mark, parsed, and its text equal to the serialization of its
 * own parse (so no duplicate key, whitespace, escape or number spelling a provider could read otherwise). Else NONE.
 */
function canonicalJson(body: Uint8Array | null, maxBytes: number): unknown {
  if (body === null || typedArrayByteLength(body) === 0 || typedArrayByteLength(body) > maxBytes) return NONE;
  let text: string;
  try {
    text = utf8Decode(body, { fatal: true, ignoreBOM: true });
  } catch {
    return NONE;
  }
  if (text.length > 0 && text.charCodeAt(0) === 0xfeff) return NONE;
  let v: unknown;
  try {
    v = jsonParse(text);
  } catch {
    return NONE;
  }
  return jsonStringify(v) === text ? v : NONE;
}

/** Strict standard base64 (padding required, no whitespace, canonical trailing bits) → bytes, else null. */
function decodeBase64(text: string): Uint8Array | null {
  if (text.length === 0 || !regExpTest(B64_RE, text)) return null;
  let s = text;
  while (s.endsWith('=')) s = s.slice(0, -1);
  let url = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    url += c === '+' ? '-' : c === '/' ? '_' : c;
  }
  try {
    return b64urlDecode(url);
  } catch {
    return null;
  }
}

/** Strict unpadded base64url → bytes, else null. */
function decodeBase64Url(text: string): Uint8Array | null {
  if (text.length === 0 || !regExpTest(B64URL_RE, text)) return null;
  try {
    return b64urlDecode(text);
  } catch {
    return null;
  }
}

/** The body as text when it is plain ASCII (base64 bodies), else null. */
function asciiText(body: Uint8Array | null, maxBytes: number): string | null {
  if (body === null || typedArrayByteLength(body) === 0 || typedArrayByteLength(body) > maxBytes) return null;
  let text: string;
  try {
    text = utf8Decode(body, { fatal: true, ignoreBOM: true });
  } catch {
    return null;
  }
  return text.length === typedArrayByteLength(body) ? text : null;
}

/** The call's composedDraft verdict; an absent member or one that does not answer exactly true is "no". */
function isComposedDraft(cx: InspectionContext, bytes: Uint8Array): boolean {
  const f = ownValue(cx, 'composedDraft', undefined);
  if (typeof f !== 'function') return false;
  try {
    return (f as (b: Uint8Array) => unknown)(bytes) === true;
  } catch {
    return false;
  }
}

/** The call's threadRefOk verdict; absent or not exactly true is "no". */
function isRecordedThread(cx: InspectionContext, id: string): boolean {
  const f = ownValue(cx, 'threadRefOk', undefined);
  if (typeof f !== 'function') return false;
  try {
    return (f as (t: string) => unknown)(id) === true;
  } catch {
    return false;
  }
}

// ---- S2 write targets (finding C-4): the messages and destinations the CATEGORY decided this call may change ----

/** The path prefix of a Graph message (message-move, message-flags). */
const GRAPH_MESSAGES_PREFIX = '/v1.0/me/messages/';
/** The path prefix of a Gmail message (message-modify, message-trash). */
const GMAIL_MESSAGES_PREFIX = '/gmail/v1/users/me/messages/';
/** The Graph container local forms (src/protocols/mailrest/graph.ts: `wk:<well-known name>` for a role resolved by its
 *  well-known read, `id:<folder id>` for a listed or path-resolved folder); restated here, a unit test ties them. */
const GRAPH_WELL_KNOWN_LOCAL_PREFIX = 'wk:';
const GRAPH_FOLDER_LOCAL_PREFIX = 'id:';
/** The Gmail Trash container's local (the TRASH system label id). */
const GMAIL_TRASH_LOCAL = 'TRASH';

/** The message id a write route's path names: the one segment after `prefix`, percent-decoded; else null. */
function messageOfPath(path: string, prefix: string): string | null {
  if (typeof path !== 'string' || !path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  const end = rest.indexOf('/');
  const seg = end < 0 ? rest : rest.slice(0, end);
  if (seg.length === 0) return null;
  return percentDecodeOrNull(seg);
}

/** The write-target rule for the message `id` names: exactly a recorded message. Fail closed: no recorded targets (no
 *  `targetOk`), a missing id, a non-function member or one that does not answer exactly true is "no". */
function targetAllowed(cx: InspectionContext, id: string | null): boolean {
  const f = ownValue(cx, 'targetOk', undefined);
  if (typeof f !== 'function' || id === null) return false;
  try {
    return (f as (t: string) => unknown)(id) === true;
  } catch {
    return false;
  }
}

/** True when the call recorded the container `local` as a destination (cx.resolved; anything malformed is "no"). */
function destinationRecorded(cx: InspectionContext, local: string): boolean {
  const r = ownValue(cx, 'resolved', undefined);
  try {
    return setHas(r as ReadonlySet<string>, local);
  } catch {
    return false;
  }
}

/** Largest base64 body of a Graph draft (the route's maxBodyBytes). */
const GRAPH_DRAFT_MAX_BYTES = 4_000_000;
/** Largest Gmail JSON body (the route's maxBodyBytes). */
const GMAIL_JSON_MAX_BYTES = 6_291_456;
/** Largest Graph move body (the route's maxBodyBytes). */
const GRAPH_MOVE_MAX_BYTES = 4_096;
/** Largest Gmail modify body (the route's maxBodyBytes). */
const GMAIL_MODIFY_MAX_BYTES = 1_024;

// =====================================================================================================================
// The checks (exported for the unit tests; the specs below wrap them)

/** graph-flags-patch. */
export function checkGraphFlagsPatch(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'PATCH' || !noQuery(req)) return no('forbidden_field');
  // S2 write targets: only a message the category asked to change.
  if (!targetAllowed(cx, messageOfPath(req.path, GRAPH_MESSAGES_PREFIX))) return no('forbidden_field');
  const v = canonicalJson(req.body, GRAPH_FLAGS_MAX_BYTES);
  if (v === NONE) return no('unparseable');
  const ks = objectKeys(v);
  if (ks === null || ks.length === 0 || !within(ks, ['isRead', 'flag'])) return no('forbidden_field');
  const o = v as object;
  if (ks.includes('isRead') && typeof ownValue(o, 'isRead', NONE) !== 'boolean') return no('forbidden_field');
  if (ks.includes('flag')) {
    const flag = ownValue(o, 'flag', NONE);
    const fks = objectKeys(flag);
    if (fks === null || fks.length !== 1 || fks[0] !== 'flagStatus') return no('forbidden_field');
    const status = ownValue(flag as object, 'flagStatus', NONE);
    if (typeof status !== 'string' || !GRAPH_FLAG_STATUSES.includes(status)) return no('forbidden_field');
  }
  return OK;
}

/** graph-move. */
export function checkGraphMove(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'POST' || !noQuery(req)) return no('forbidden_field');
  const v = canonicalJson(req.body, GRAPH_MOVE_MAX_BYTES);
  if (v === NONE) return no('unparseable');
  const ks = objectKeys(v);
  if (ks === null || ks.length !== 1 || ks[0] !== 'destinationId') return no('forbidden_field');
  const dest = ownValue(v as object, 'destinationId', NONE);
  if (typeof dest !== 'string' || !regExpTest(GRAPH_ID_RE, dest)) return no('forbidden_destination');
  // A name of letters only is a well-known name (or meant as one): only the four, and only in Graph's lowercase spelling.
  const wellKnown = regExpTest(LETTERS_RE, dest);
  if (wellKnown && !GRAPH_MOVE_WELL_KNOWN.includes(dest)) return no('forbidden_destination');
  // S2 write targets (finding C-4; fail closed): the message is one the category asked to change, and the destination is
  // exactly the container it resolved for this call (a well-known name as `wk:<name>`, an opaque id as `id:<id>`), so a
  // folder id the connector read on its own (Recoverable Items, Drafts, Sent Items, Outbox by id) is refused, and a
  // flag-only call moves nothing.
  if (!targetAllowed(cx, messageOfPath(req.path, GRAPH_MESSAGES_PREFIX))) return no('forbidden_field');
  const local = `${wellKnown ? GRAPH_WELL_KNOWN_LOCAL_PREFIX : GRAPH_FOLDER_LOCAL_PREFIX}${dest}`;
  if (!destinationRecorded(cx, local)) return no('forbidden_destination');
  return OK;
}

/** graph-draft-mime. */
export function checkGraphDraftMime(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'POST' || !noQuery(req)) return no('forbidden_field');
  const text = asciiText(req.body, GRAPH_DRAFT_MAX_BYTES);
  if (text === null) return no('unparseable');
  const bytes = decodeBase64(text);
  if (bytes === null) return no('unparseable');
  return isComposedDraft(cx, bytes) ? OK : no('body_mismatch');
}

/** One label list of a modify: a genuine array of 1 to GMAIL_MODIFY_MAX_PER_LIST distinct admitted labels, else null. */
function labelList(v: unknown): readonly string[] | null {
  if (!isArray(v)) return null;
  const n = ownValue(v, 'length', NONE);
  if (typeof n !== 'number' || n < 1 || n > GMAIL_MODIFY_MAX_PER_LIST) return null;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const x = ownValue(v, `${i}`, NONE);
    if (typeof x !== 'string') return null;
    if (!GMAIL_MODIFY_SYSTEM_LABELS.includes(x) && !regExpTest(GMAIL_USER_LABEL_RE, x)) return null;
    if (out.includes(x)) return null;
    out.push(x);
  }
  return out;
}

/** gmail-modify. */
export function checkGmailModify(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'POST' || !noQuery(req)) return no('forbidden_field');
  const v = canonicalJson(req.body, GMAIL_MODIFY_MAX_BYTES);
  if (v === NONE) return no('unparseable');
  const ks = objectKeys(v);
  if (ks === null || ks.length === 0 || !within(ks, ['addLabelIds', 'removeLabelIds'])) return no('forbidden_field');
  const o = v as object;
  const add = ks.includes('addLabelIds') ? labelList(ownValue(o, 'addLabelIds', NONE)) : [];
  const remove = ks.includes('removeLabelIds') ? labelList(ownValue(o, 'removeLabelIds', NONE)) : [];
  if (add === null || remove === null) return no('forbidden_destination');
  for (const l of add) if (remove.includes(l)) return no('forbidden_destination');
  // S2 write targets (finding C-4; fail closed): the message is one the category asked to change, and every user label is
  // a destination it resolved for this call (a Gmail label's container local is its id).
  if (!targetAllowed(cx, messageOfPath(req.path, GMAIL_MESSAGES_PREFIX))) return no('forbidden_field');
  for (const l of [...add, ...remove]) if (regExpTest(GMAIL_USER_LABEL_RE, l) && !destinationRecorded(cx, l)) return no('forbidden_destination');
  return OK;
}

/** gmail-draft-create. */
export function checkGmailDraftCreate(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'POST' || !noQuery(req)) return no('forbidden_field');
  const v = canonicalJson(req.body, GMAIL_JSON_MAX_BYTES);
  if (v === NONE) return no('unparseable');
  const ks = objectKeys(v);
  if (ks === null || ks.length !== 1 || ks[0] !== 'message') return no('forbidden_field');
  const message = ownValue(v as object, 'message', NONE);
  const mks = objectKeys(message);
  if (mks === null || !mks.includes('raw') || !within(mks, ['raw', 'threadId'])) return no('forbidden_field');
  const raw = ownValue(message as object, 'raw', NONE);
  if (typeof raw !== 'string') return no('unparseable');
  if (mks.includes('threadId')) {
    const t = ownValue(message as object, 'threadId', NONE);
    if (typeof t !== 'string' || !regExpTest(GMAIL_ID_RE, t) || !isRecordedThread(cx, t)) return no('forbidden_field');
  }
  const bytes = decodeBase64Url(raw);
  if (bytes === null) return no('unparseable');
  return isComposedDraft(cx, bytes) ? OK : no('body_mismatch');
}

/** gmail-empty-body. */
export function checkGmailEmptyBody(req: InspectedRequest, cx: InspectionContext): InspectorVerdict {
  if (req.method !== 'POST' || !noQuery(req)) return no('forbidden_field');
  if (req.body !== null && typedArrayByteLength(req.body) !== 0) return no('forbidden_field');
  // S2 write targets (finding C-4; fail closed): the trash route moves a message the category asked to change, and only
  // when it resolved Trash as the destination (Gmail purges Trash after 30 days).
  if (!targetAllowed(cx, messageOfPath(req.path, GMAIL_MESSAGES_PREFIX))) return no('forbidden_field');
  if (!destinationRecorded(cx, GMAIL_TRASH_LOCAL)) return no('forbidden_destination');
  return OK;
}

// =====================================================================================================================
// The specs

const spec = (id: string, format: InspectorSpec['format'], check: InspectorSpec['check']): InspectorSpec =>
  freeze({ id, format, needsOutbound: false, check });

export const graphFlagsPatchInspector: InspectorSpec = spec('graph-flags-patch', 'json', checkGraphFlagsPatch);
export const graphMoveInspector: InspectorSpec = spec('graph-move', 'json', checkGraphMove);
export const graphDraftMimeInspector: InspectorSpec = spec('graph-draft-mime', 'mime', checkGraphDraftMime);
export const gmailModifyInspector: InspectorSpec = spec('gmail-modify', 'json', checkGmailModify);
export const gmailDraftCreateInspector: InspectorSpec = spec('gmail-draft-create', 'json', checkGmailDraftCreate);
export const gmailEmptyBodyInspector: InspectorSpec = spec('gmail-empty-body', 'json', checkGmailEmptyBody);

/** The six, in REST_MAIL_INSPECTOR_IDS order (inspect.ts registers them). */
export const REST_MAIL_INSPECTORS: readonly InspectorSpec[] = freeze([
  graphFlagsPatchInspector, graphMoveInspector, graphDraftMimeInspector, gmailModifyInspector, gmailDraftCreateInspector,
  gmailEmptyBodyInspector,
]);
