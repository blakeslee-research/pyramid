// The core's send recipes for REST mail accounts (S2; plan §3.11; the security rule "REST writes"). Core only, imported
// only by src/gateway/call-context.ts (a source-scan rule): a connector never receives a send-mode message and never
// reaches a send endpoint, and these endpoints are not connector routes. `submitRest` runs AFTER every check the call
// context's `send` makes, in that order, before any request (the send tool only; the daily send cap asked through
// quotaAllows('send') in this call and allowing a submission; the bytes equal to a send-mode message composed in this
// call and not yet submitted; the recorded outbound decision equal to its envelope; the recipient gate run again
// against the call's policy). It is handed the core's private copy of the message.
//
// RECIPIENTS ARE THE HEADERS (review finding C-1). Neither recipe has an envelope: Graph sends to the To, Cc and Bcc
// headers of the MIME it saved, Gmail "to the recipients in the To, Cc, and Bcc headers", and both remove Bcc before
// delivery. So a REST call composes its send form WITH the Bcc header (src/protocols/mime/compose.ts sendBccHeader, set by
// the call context from the recipe), and the recorded decision that the context checks against the message's envelope is
// exactly the To, Cc and Bcc those headers name. The send form never passes as a draft (graph-draft-mime accepts only a
// draft-mode message), and only this module ever submits it.
//
// graph-sendmail (Microsoft Graph; `/sendMail` is never used):
//  1. POST /v1.0/me/messages with the MIME in standard base64 (the egress sets text/plain and the immutable-id Prefer
//     header): Graph creates the message in Drafts and answers 201 with its id.
//  2. POST /v1.0/me/messages/{id}/send with no body: 202, accepted for delivery (so `confirmed` is false: Graph does not
//     confirm delivery; it files the Sent Items copy itself).
//  A failure of step 1 sends nothing: an unknown outcome (the draft may or may not exist) is outcome_unknown with the hint
//  to check Drafts for the Message-ID; any other failure is that error, unchanged. A failure of step 2 leaves a visible
//  draft and says so: an unknown outcome is outcome_unknown with the hint "if it is still in Drafts it was not sent"; a
//  definite refusal is that error with the draft's legacy id (`mo1.`) in `ids`, its code, reason and hint unchanged.
// gmail-send (Gmail):
//  POST /gmail/v1/users/me/messages/send with {"raw": <base64url of the message>, "threadId"?: <the thread the call
//  recorded for a reply>}: 200 with the sent message's id (`confirmed` true; Gmail files the Sent copy itself). An unknown
//  outcome is outcome_unknown with a hint naming Sent; any other failure is that error, unchanged.
//
// Never retried: the vault sends a POST once (and once more only after a 401, which is answered before processing), and
// nothing here sends anything twice. Statuses are mapped by the vault (access.ts writeStatusError: 400 rejected, 401
// re-link, 403 scope / administrator / forbidden, 404, 409/412, 413, 429 throttled or gmail_send_limit, other
// outcome_unknown) with no provider text. A message whose request body would exceed the egress's cap (Graph 4,000,000
// base64 bytes, Gmail 6 MiB of JSON) is too_large before any request: a composed message has no attachments.
import type { LinkedHttpResponse } from '../core/egress';
import { BridgeError, type SafeDetail } from '../core/errors';
import { b64urlEncode } from '../core/crypto';
import { encodeM365MessageId } from '../core/ids';
import { draftMimeBody, createdIdOf, parseJsonObject } from '../protocols/mailrest/graph';
import type { SendOutcome } from './contract';
import type { RestVault } from './oauth/access';

/** The two REST recipes (ConnectorManifestDecl.send). */
export type RestSendRecipe = 'graph-sendmail' | 'gmail-send';

/** What submitRest sends: the core's private copy of a send-mode message and its Message-ID header (`<…>`). */
export interface RestSendMessage {
  readonly bytes: Uint8Array;
  readonly messageIdHeader: string;
}

/** Graph's draft-create path (step 1). */
export const GRAPH_SEND_CREATE_PATH = '/v1.0/me/messages';
/** Gmail's send path. */
export const GMAIL_SEND_PATH = '/gmail/v1/users/me/messages/send';
/** The request body caps of the egress (core/egress.ts LINKED_BODY_MAX), restated; a unit test ties them. */
export const REST_SEND_BODY_MAX: Readonly<{ graph: number; gmail: number }> = Object.freeze({ graph: 4_000_000, gmail: 6 * 1024 * 1024 });
/** Response caps: a created message's JSON (it carries the body) and the short send answers. */
const CREATED_MAX_BYTES = 4_194_304;
const SEND_ANSWER_MAX_BYTES = 65_536;
/** A Gmail thread id (src/categories/mail/dto.ts ThreadRefDto). */
const GMAIL_THREAD_RE = /^[0-9a-f]{6,32}$/;

/** Graph step 1's unknown outcome. */
export function graphCreateUnknownHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} was not sent. Saving it in Drafts may or may not have completed: check Drafts for `
    + `${messageIdHeader}. Do not retry it automatically; retrying with the same idempotencyKey keeps returning this state.`;
}

/** Graph step 2's unknown outcome: the draft exists; whether the send was accepted is unknown. */
export function graphSendUnknownHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} was saved in Drafts and may or may not have been sent: if it is still in Drafts it was `
    + 'not sent; if it is in Sent Items it was. Do not retry it automatically; retrying with the same idempotencyKey keeps '
    + 'returning this state. Tell the owner.';
}

/** Gmail's unknown outcome. */
export function gmailSendUnknownHint(messageIdHeader: string): string {
  return `The message ${messageIdHeader} may or may not have been sent. Do not retry it automatically. Gmail files sent mail `
    + `itself, so a message in Sent with that Message-ID was sent; retrying with the same idempotencyKey keeps returning this `
    + 'state. Tell the owner.';
}

const encoder = new TextEncoder();

/** The error with `hint` replaced (its other detail fields kept, in order). */
function withHint(e: BridgeError, hint: string): BridgeError {
  return new BridgeError(e.code, { ...e.detail, hint });
}

/** A definite refusal of Graph's step 2: the same error with the draft's legacy id in `ids` (nothing else changed). */
function withDraft(e: BridgeError, draftId: string | null): BridgeError {
  if (draftId === null) return e;
  const detail: SafeDetail = { ...e.detail, ids: [draftId] };
  return new BridgeError(e.code, detail);
}

function isUnknown(e: unknown): e is BridgeError {
  return e instanceof BridgeError && e.code === 'outcome_unknown';
}

async function post(api: RestVault, path: string, body: Uint8Array, bodyType: 'json' | 'mime-base64' | 'empty', maxBytes: number): Promise<LinkedHttpResponse> {
  return api.request(path, { method: 'POST', body, bodyType, maxBytes });
}

/** graph-sendmail (see the header). */
async function graphSendmail(api: RestVault, m: RestSendMessage): Promise<SendOutcome> {
  const mime = encoder.encode(draftMimeBody(m.bytes));
  if (mime.byteLength > REST_SEND_BODY_MAX.graph) throw new BridgeError('too_large');
  // Step 1: the draft.
  let created: LinkedHttpResponse;
  try {
    created = await post(api, GRAPH_SEND_CREATE_PATH, mime, 'mime-base64', CREATED_MAX_BYTES);
  } catch (e) {
    if (isUnknown(e)) throw withHint(e, graphCreateUnknownHint(m.messageIdHeader));
    throw e;
  }
  const id = createdIdOf(parseJsonObject(created.bytes));
  if (id === null) {
    // A draft was created but its id cannot be read: it is not sent, and the owner finds it in Drafts.
    throw new BridgeError('upstream_unavailable', { reason: 'graph_malformed', hint: graphCreateUnknownHint(m.messageIdHeader) });
  }
  let draftId: string | null;
  try {
    draftId = encodeM365MessageId(id);
  } catch {
    draftId = null;
  }
  // Step 2: the send (no body).
  try {
    await post(api, `/v1.0/me/messages/${encodeURIComponent(id)}/send`, new Uint8Array(0), 'empty', SEND_ANSWER_MAX_BYTES);
  } catch (e) {
    if (isUnknown(e)) throw withHint(e, graphSendUnknownHint(m.messageIdHeader));
    if (e instanceof BridgeError) throw withDraft(e, draftId);
    throw e;
  }
  return Object.freeze({ confirmed: false });
}

/** gmail-send (see the header). */
async function gmailSend(api: RestVault, m: RestSendMessage, threadRef: string | null): Promise<SendOutcome> {
  if (threadRef !== null && !GMAIL_THREAD_RE.test(threadRef)) throw new BridgeError('internal');
  const raw = b64urlEncode(m.bytes);
  const body = encoder.encode(JSON.stringify(threadRef === null ? { raw } : { raw, threadId: threadRef }));
  if (body.byteLength > REST_SEND_BODY_MAX.gmail) throw new BridgeError('too_large');
  try {
    await post(api, GMAIL_SEND_PATH, body, 'json', SEND_ANSWER_MAX_BYTES);
  } catch (e) {
    if (isUnknown(e)) throw withHint(e, gmailSendUnknownHint(m.messageIdHeader));
    throw e;
  }
  return Object.freeze({ confirmed: true });
}

/**
 * Submits `m` with `recipe` through the call's vault (whose abilities, computed by the core for this call, the egress
 * checks on every request). `threadRef`: gmail-send only (a thread the call recorded; the context checked it), else
 * null. Never retries; see the header for the outcomes.
 */
export async function submitRest(api: RestVault, recipe: RestSendRecipe, m: RestSendMessage, threadRef: string | null): Promise<SendOutcome> {
  if (!(m.bytes instanceof Uint8Array) || m.bytes.byteLength === 0 || typeof m.messageIdHeader !== 'string') throw new BridgeError('internal');
  if (recipe === 'graph-sendmail') {
    if (threadRef !== null || api.kind !== 'm365') throw new BridgeError('internal');
    return graphSendmail(api, m);
  }
  if (recipe === 'gmail-send') {
    if (api.kind !== 'gmail') throw new BridgeError('internal');
    return gmailSend(api, m, threadRef);
  }
  throw new BridgeError('internal');
}
