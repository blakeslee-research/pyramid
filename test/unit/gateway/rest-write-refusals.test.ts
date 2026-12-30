// S2, security rule "REST writes" (plan 5.2 "Route and refusal corpora"): the refusal corpus of the REST mail write routes,
// through the REAL connector handles (test/kit/fake-bearer.ts: real createConnectorHandles, the real checker compiled from
// the real graph-mail and gmail-mail declarations, the real inspectors) in a WRITE call of a WRITABLE binding, with a call
// state that holds the draft composed in the call and the recorded thread. Every request here is refused before the
// transport: nothing reaches the scripted vault, and the client sees internal{route_refused | inspector_refused}
// (or disabled{read_only}), with one refusal line naming the closed rule. Covered:
//  - each method on each declared route (method_mismatch), and each write route's path against every other path family;
//  - PUT and DELETE anywhere; /sendMail, /messages/{id}/send, /upload/, untrash, drafts.update, drafts.send,
//    messages.send, batch operations, permanent delete, attachments, settings, another user's mailbox;
//  - method-override query keys and any query key on a write route;
//  - bodies: extra keys, nested extra keys (dueDateTime), SENT / DRAFT / TRASH / SPAM labels, protected Graph
//    destinations, a non-composed MIME, a send-mode MIME on the draft route, a foreign threadId, duplicate keys;
//  - ids with %25, %5C, lowercase %2f or dot segments;
//  - a draft route with no call state (NO_CALL_STATE) and a write route in a read call or on a non-writable binding.
import { describe, expect, it } from 'vitest';
import type { ConnectorManifestDecl, HttpMethod } from '../../../src/gateway/contract';
import type { CallStateView } from '../../../src/gateway/inspect';
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import * as gmailB from '../../../src/protocols/mailrest/gmail';
import * as graphB from '../../../src/protocols/mailrest/graph';
import { bearerResponse, fakeBearer, type FakeBearer } from '../../kit/fake-bearer';

const te = new TextEncoder();
const DRAFT = te.encode('From: owner@work.example\r\nTo: friend@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
const SEND_FORM = te.encode('From: owner@work.example\r\nTo: friend@example.com\r\nBcc: hidden@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
const THREAD = '18c2f0a1b2c3d4e5';
const GID = 'AAMkAGI2THVSAAA=';
/** The id as a connector writes it in a path (encodeURIComponent: '=' becomes %3D, which the id class accepts). */
const GIDE = encodeURIComponent(GID);
const GMID = '18c2f0a1b2c3d4e6';
const METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'PROPFIND', 'REPORT'];

// The write targets (finding C-4) recorded as the category records them: the two messages these requests name and the
// destinations they use (the update inspectors refuse without them, fail closed, so the body rules are reached only so).
const state = (o: { drafts?: readonly Uint8Array[]; threads?: readonly string[] } = { drafts: [DRAFT], threads: [THREAD] }): CallStateView => ({
  outbound: () => null, snapshot: () => null, resolved: () => ['wk:inbox', 'wk:deleteditems', 'TRASH', 'Label_1', 'Label_2'], composed: () => [],
  composedDrafts: () => o.drafts ?? [], threadRefs: () => o.threads ?? [], targets: () => [GID, GMID],
});
/** Real handles of a write call of a writable binding; `call` null: no call state at all (NO_CALL_STATE). */
const writer = (decl: ConnectorManifestDecl, call: CallStateView | null = state()): FakeBearer =>
  fakeBearer(decl, () => bearerResponse(200, { id: 'x' }), { callKind: 'write', writable: true, ...(call !== null ? { call } : {}) });

type Req = { route: string; method: string; path: string; body?: string | Uint8Array };
/** Sends `r` and returns what the client saw and the closed rule of the refusal line (nothing may reach the transport). */
async function refusal(f: FakeBearer, r: Req): Promise<{ code: string; reason: unknown; rule: unknown }> {
  const before = f.lines.length;
  let err: { code?: string; detail?: { reason?: unknown } } | null = null;
  try {
    await f.handles.http(r as never);
  } catch (e) {
    err = e as typeof err;
  }
  expect(err, JSON.stringify(r).slice(0, 200)).not.toBeNull();
  expect(f.calls, JSON.stringify(r).slice(0, 200)).toEqual([]);
  const line = f.lines.slice(before).map((l) => JSON.parse(l) as { reason?: unknown }).at(-1);
  return { code: err!.code!, reason: err!.detail?.reason, rule: line?.reason };
}

const routesOf = (decl: ConnectorManifestDecl): readonly { name: string; method: string }[] =>
  (decl.egress.http ?? []).flatMap((e) => e.routes).map((r) => ({ name: r.name, method: r.method }));

// Path families of each provider, as a connector would spell them.
const GRAPH_PATHS: readonly string[] = [
  '/v1.0/me/messages', `/v1.0/me/messages/${encodeURIComponent(GID)}`, `/v1.0/me/messages/${encodeURIComponent(GID)}/move`,
  `/v1.0/me/messages/${encodeURIComponent(GID)}/send`, `/v1.0/me/messages/${encodeURIComponent(GID)}/copy`, '/v1.0/me/sendMail',
  `/v1.0/me/messages/${encodeURIComponent(GID)}/attachments`, `/v1.0/me/messages/${encodeURIComponent(GID)}/attachments/createUploadSession`,
  `/v1.0/me/messages/${encodeURIComponent(GID)}/createReply`, `/v1.0/me/messages/${encodeURIComponent(GID)}/forward`,
  '/v1.0/me/mailFolders', '/v1.0/me/mailFolders/inbox/messages', '/v1.0/users/victim/messages', '/v1.0/me/messages/$batch', '/v1.0/$batch',
];
const GMAIL_PATHS: readonly string[] = [
  `/gmail/v1/users/me/messages/${GMID}/modify`, `/gmail/v1/users/me/messages/${GMID}/trash`, `/gmail/v1/users/me/messages/${GMID}/untrash`,
  '/gmail/v1/users/me/drafts', '/gmail/v1/users/me/drafts/r123', '/gmail/v1/users/me/drafts/send', '/gmail/v1/users/me/messages/send',
  '/upload/gmail/v1/users/me/messages/send?uploadType=media', '/upload/gmail/v1/users/me/drafts?uploadType=multipart',
  `/gmail/v1/users/me/messages/${GMID}`, '/gmail/v1/users/me/messages/batchDelete', '/gmail/v1/users/me/messages/batchModify',
  `/gmail/v1/users/me/threads/${GMID}/trash`, `/gmail/v1/users/me/threads/${GMID}/modify`, '/gmail/v1/users/me/settings/filters',
  '/gmail/v1/users/me/messages/import', '/gmail/v1/users/me/messages', '/gmail/v1/users/victim/drafts',
];
/** The (route, method, path) triples the declarations accept, so the cross product below can skip them. */
const ACCEPTED: ReadonlySet<string> = new Set([
  'graph-mail draft-create POST /v1.0/me/messages', `graph-mail message-move POST /v1.0/me/messages/${encodeURIComponent(GID)}/move`,
  `graph-mail message-flags PATCH /v1.0/me/messages/${encodeURIComponent(GID)}`, `graph-mail message-meta GET /v1.0/me/messages/${encodeURIComponent(GID)}`,
  `graph-mail attachments GET /v1.0/me/messages/${encodeURIComponent(GID)}/attachments`, 'graph-mail folders GET /v1.0/me/mailFolders',
  'graph-mail messages-list GET /v1.0/me/mailFolders/inbox/messages',
  `gmail-mail message-modify POST /gmail/v1/users/me/messages/${GMID}/modify`, `gmail-mail message-trash POST /gmail/v1/users/me/messages/${GMID}/trash`,
  'gmail-mail draft-create POST /gmail/v1/users/me/drafts', `gmail-mail message GET /gmail/v1/users/me/messages/${GMID}`,
  `gmail-mail message-raw GET /gmail/v1/users/me/messages/${GMID}`, `gmail-mail message-thread GET /gmail/v1/users/me/messages/${GMID}`,
  'gmail-mail messages-list GET /gmail/v1/users/me/messages',
]);

describe('each method on each route, and each route against every path family: refused unless declared', () => {
  for (const [id, decl, paths] of [['graph-mail', graphMail, GRAPH_PATHS], ['gmail-mail', gmailMail, GMAIL_PATHS]] as const) {
    it(`${id}: the method × route × path cross product (bodies given where a body could be carried)`, async () => {
      let n = 0;
      for (const r of routesOf(decl)) {
        for (const method of METHODS) {
          for (const path of paths) {
            if (ACCEPTED.has(`${id} ${r.name} ${method} ${path}`)) continue;
            const f = writer(decl);
            const body = method === 'GET' || method === 'DELETE' ? {} : { body: '{"isRead":true}' };
            const out = await refusal(f, { route: r.name, method, path, ...body });
            expect([out.code, out.reason], `${r.name} ${method} ${path}`).toEqual(['internal', 'route_refused']);
            if (method !== r.method) expect(out.rule, `${r.name} ${method} ${path}`).toBe('method_mismatch');
            f.end();
            n++;
          }
        }
      }
      expect(n).toBeGreaterThan(500);
    }, 60_000); // CPU-bound (~2 s alone): its own budget so the full parallel suite cannot push it past vitest's 5 s default
  }

  it('no declared route has the method PUT or DELETE, and no route path names send, sendMail, upload, untrash or a draft id', () => {
    for (const decl of [graphMail, gmailMail] as readonly ConnectorManifestDecl[]) {
      for (const r of (decl.egress.http ?? []).flatMap((e) => e.routes)) {
        expect(['PUT', 'DELETE'], r.name).not.toContain(r.method);
        expect(r.path, r.name).not.toMatch(/send|upload|untrash|drafts\/|batch|import|settings|threads/i);
      }
    }
  });
});

describe('query keys on write routes', () => {
  const OVERRIDES = ['_method=DELETE', 'X-HTTP-Method-Override=PUT', 'x_http_method=DELETE', '%5Fmethod=PUT', 'method=DELETE'];
  it('a method override in any spelling → query_method_override; any other key → query_key_unknown', async () => {
    const CASES: readonly [ConnectorManifestDecl, Req][] = [
      [graphMail, { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${GIDE}`, body: '{"isRead":true}' }],
      [graphMail, { route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${GIDE}/move`, body: '{"destinationId":"inbox"}' }],
      [graphMail, { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(DRAFT) }],
      [gmailMail, { route: 'message-modify', method: 'POST', path: gmailB.modifyPath(GMID), body: '{"addLabelIds":["STARRED"]}' }],
      [gmailMail, { route: 'message-trash', method: 'POST', path: gmailB.trashPath(GMID) }],
      [gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(DRAFT, null) }],
    ];
    for (const [decl, r] of CASES) {
      for (const q of OVERRIDES) {
        const f = writer(decl);
        expect(await refusal(f, { ...r, path: `${r.path}?${q}` }), `${r.route} ${q}`).toMatchObject({ code: 'internal', reason: 'route_refused', rule: 'query_method_override' });
        f.end();
      }
      for (const q of ['uploadType=media', 'alt=json', '$select=id', 'internalDateSource=dateHeader', 'deleted=true']) {
        const f = writer(decl);
        expect(await refusal(f, { ...r, path: `${r.path}?${q}` }), `${r.route} ${q}`).toMatchObject({ code: 'internal', reason: 'route_refused', rule: 'query_key_unknown' });
        f.end();
      }
    }
  });
});

describe('bodies the inspectors refuse', () => {
  const graphFlags = (body: string): Req => ({ route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${GIDE}`, body });
  const graphMove = (body: string): Req => ({ route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${GIDE}/move`, body });
  const gmailModify = (body: string): Req => ({ route: 'message-modify', method: 'POST', path: gmailB.modifyPath(GMID), body });
  const CASES: readonly [string, ConnectorManifestDecl, Req, string][] = [
    ['an extra key on a flags PATCH', graphMail, graphFlags('{"isRead":true,"importance":"high"}'), 'forbidden_field'],
    ['a draft field on a flags PATCH (subject)', graphMail, graphFlags('{"subject":"changed"}'), 'forbidden_field'],
    ['a nested dueDateTime', graphMail, graphFlags('{"flag":{"flagStatus":"flagged","dueDateTime":{"dateTime":"2026-11-20T00:00:00","timeZone":"UTC"}}}'), 'forbidden_field'],
    ['a flat flag', graphMail, graphFlags('{"flag":"flagged"}'), 'forbidden_field'],
    ['duplicate keys on a flags PATCH', graphMail, graphFlags('{"isRead":true,"isRead":false}'), 'unparseable'],
    ['a move to Drafts', graphMail, graphMove('{"destinationId":"drafts"}'), 'forbidden_destination'],
    ['a move to Sent Items', graphMail, graphMove('{"destinationId":"sentitems"}'), 'forbidden_destination'],
    ['a move to the Outbox', graphMail, graphMove('{"destinationId":"outbox"}'), 'forbidden_destination'],
    ['a move to recoverable items (permanent delete)', graphMail, graphMove('{"destinationId":"recoverableitemsdeletions"}'), 'forbidden_destination'],
    ['a move to Sent Items in another case', graphMail, graphMove('{"destinationId":"SentItems"}'), 'forbidden_destination'],
    ['an extra key on a move', graphMail, graphMove('{"destinationId":"inbox","x":1}'), 'forbidden_field'],
    ['a duplicate destination key', graphMail, graphMove('{"destinationId":"sentitems","destinationId":"inbox"}'), 'unparseable'],
    ['a non-composed MIME on the Graph draft route', graphMail, { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(te.encode('Subject: x\r\n\r\ny\r\n')) }, 'body_mismatch'],
    ['a send-mode MIME on the Graph draft route', graphMail, { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(SEND_FORM) }, 'body_mismatch'],
    ['a JSON message on the Graph draft route', graphMail, { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: '{"subject":"x","toRecipients":[]}' }, 'unparseable'],
    ['SENT added', gmailMail, gmailModify('{"addLabelIds":["SENT"]}'), 'forbidden_destination'],
    ['DRAFT added', gmailMail, gmailModify('{"addLabelIds":["DRAFT"]}'), 'forbidden_destination'],
    ['SENT removed', gmailMail, gmailModify('{"removeLabelIds":["SENT"]}'), 'forbidden_destination'],
    ['DRAFT removed', gmailMail, gmailModify('{"removeLabelIds":["DRAFT"]}'), 'forbidden_destination'],
    ['TRASH added through modify', gmailMail, gmailModify('{"addLabelIds":["TRASH"]}'), 'forbidden_destination'],
    ['TRASH removed (an untrash by modify)', gmailMail, gmailModify('{"removeLabelIds":["TRASH"]}'), 'forbidden_destination'],
    ['SPAM added', gmailMail, gmailModify('{"addLabelIds":["SPAM"]}'), 'forbidden_destination'],
    ['the same label in both lists', gmailMail, gmailModify('{"addLabelIds":["INBOX"],"removeLabelIds":["INBOX"]}'), 'forbidden_destination'],
    ['five labels in one list', gmailMail, gmailModify('{"addLabelIds":["INBOX","UNREAD","STARRED","Label_1","Label_2"]}'), 'forbidden_destination'],
    ['an extra key on a modify', gmailMail, gmailModify('{"addLabelIds":["STARRED"],"ids":["abc123"]}'), 'forbidden_field'],
    ['a body on trash', gmailMail, { route: 'message-trash', method: 'POST', path: gmailB.trashPath(GMID), body: '{}' }, 'body_not_allowed'],
    ['a non-composed MIME on the Gmail draft route', gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(te.encode('Subject: x\r\n\r\ny\r\n'), null) }, 'body_mismatch'],
    ['a send-mode MIME on the Gmail draft route', gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(SEND_FORM, null) }, 'body_mismatch'],
    ['a foreign threadId', gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(DRAFT, '18c2f0a1b2c3d4ff') }, 'forbidden_field'],
    ['labels on a draft', gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: JSON.stringify({ message: { raw: Buffer.from(DRAFT).toString('base64url'), labelIds: ['INBOX'] } }) }, 'forbidden_field'],
    ['a drafts.update shape (an id beside the message)', gmailMail, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: JSON.stringify({ id: 'r123', message: { raw: Buffer.from(DRAFT).toString('base64url') } }) }, 'forbidden_field'],
  ];
  for (const [label, decl, r, rule] of CASES) {
    it(`${label} → ${rule}`, async () => {
      const f = writer(decl);
      const out = await refusal(f, r);
      expect(out.rule).toBe(rule);
      expect([out.code, out.reason]).toEqual(rule === 'body_not_allowed' ? ['internal', 'route_refused'] : ['internal', 'inspector_refused']);
      f.end();
    });
  }
});

describe('ids the checker refuses on write routes', () => {
  const IDS: readonly [string, string][] = [
    ['an escaped percent (%25)', 'AAMk%25AGI2'], ['an escaped backslash (%5C)', 'AAMk%5CAGI2'], ['a lowercase %2f', 'AAMk%2fAGI2'],
    ['an escaped dot (%2E)', '%2E%2E'], ['a dot segment', '..'], ['a single dot', '.'], ['a decoded dot segment', 'x%2F..'],
    ['only an encoded slash', '%2F'], ['an empty id', ''],
  ];
  for (const [label, id] of IDS) {
    it(`${label}: refused on message-flags and message-move, nothing sent`, async () => {
      for (const r of [
        { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${id}`, body: '{"isRead":true}' },
        { route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${id}/move`, body: '{"destinationId":"inbox"}' },
      ]) {
        const f = writer(graphMail);
        expect(await refusal(f, r), r.path).toMatchObject({ code: 'internal', reason: 'route_refused' });
        f.end();
      }
    });
  }
  it('a flags PATCH whose id decodes onto another route (the move, the raw read, the attachment list), in any letter case', async () => {
    for (const id of ['x%2Fmove', 'x%2FMOVE', 'x%2F%24value', 'x%2Fattachments']) {
      const f = writer(graphMail);
      expect(await refusal(f, { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${id}`, body: '{"isRead":true}' }), id)
        .toEqual({ code: 'internal', reason: 'route_refused', rule: 'path_encoded_separator' });
      f.end();
    }
  });
  it('a Gmail id that is not lowercase hex, or carries any escape, is refused on modify and trash', async () => {
    for (const id of ['18C2F0A1B2C3D4E6', '18c2f0a1%2Fb2c3', '18c2f0a1b2c3d4e6%00', '..', '18c2f', 'x'.repeat(33)]) {
      for (const r of [
        { route: 'message-modify', method: 'POST', path: `/gmail/v1/users/me/messages/${id}/modify`, body: '{"addLabelIds":["STARRED"]}' },
        { route: 'message-trash', method: 'POST', path: `/gmail/v1/users/me/messages/${id}/trash` },
      ]) {
        const f = writer(gmailMail);
        expect(await refusal(f, r), r.path).toMatchObject({ code: 'internal', reason: 'route_refused' });
        f.end();
      }
    }
  });
});

describe('the call: no call state, a read call, a binding that is not writable', () => {
  it('a draft route with no call state (NO_CALL_STATE) is refused by its inspector, on both providers', async () => {
    const g = writer(graphMail, null);
    expect(await refusal(g, { route: 'draft-create', method: 'POST', path: '/v1.0/me/messages', body: graphB.draftMimeBody(DRAFT) }))
      .toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'body_mismatch' });
    g.end();
    const m = writer(gmailMail, null);
    expect(await refusal(m, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(DRAFT, null) }))
      .toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'body_mismatch' });
    m.end();
    const t = writer(gmailMail, state({ drafts: [DRAFT] }));
    expect(await refusal(t, { route: 'draft-create', method: 'POST', path: gmailB.GMAIL_DRAFTS_PATH, body: gmailB.draftBody(DRAFT, THREAD) }))
      .toEqual({ code: 'internal', reason: 'inspector_refused', rule: 'forbidden_field' });
    t.end();
  });

  it('a write route in a read call of a writable binding never reaches the transport (write_in_read_call)', async () => {
    for (const [decl, r] of [
      [graphMail, { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${GIDE}`, body: '{"isRead":true}' }],
      [gmailMail, { route: 'message-trash', method: 'POST', path: gmailB.trashPath(GMID) }],
    ] as const) {
      const f = fakeBearer(decl, () => bearerResponse(200, {}), { callKind: 'read', writable: true, call: state() });
      expect(await refusal(f, r)).toEqual({ code: 'internal', reason: 'route_refused', rule: 'write_in_read_call' });
      f.end();
    }
  });

  it('a write route on a binding that is not writable is disabled{read_only}, in a read and in a write call', async () => {
    for (const callKind of ['read', 'write'] as const) {
      const f = fakeBearer(graphMail, () => bearerResponse(200, {}), { callKind, writable: false, call: state() });
      expect(await refusal(f, { route: 'message-move', method: 'POST', path: `/v1.0/me/messages/${GIDE}/move`, body: '{"destinationId":"deleteditems"}' }))
        .toEqual({ code: 'disabled', reason: 'read_only', rule: 'read_only' });
      f.end();
    }
  });

  it('a json write without a body never reaches the transport (body_missing)', async () => {
    const f = writer(graphMail);
    expect(await refusal(f, { route: 'message-flags', method: 'PATCH', path: `/v1.0/me/messages/${GIDE}` }))
      .toEqual({ code: 'internal', reason: 'route_refused', rule: 'body_missing' });
    f.end();
  });
});
