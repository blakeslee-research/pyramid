// S2, security rule "REST writes": the six body inspectors of the REST mail write routes
// (src/gateway/inspectors/rest-mail.ts). Every inspector's accept and refuse cases, called directly and through the
// framework's runInspector (so the verdict shape and the context members are the production ones): the closed key lists
// at each level, the closed destinations and labels, the canonical-JSON rule (duplicate keys, whitespace, escapes), the
// composed-draft rule (a draft-mode message of this call, byte for byte; a send-mode message, another message or a
// near miss refused), the recorded-thread rule, and the empty-body rule. The closed lists are tied to the connectors' body
// builders (src/protocols/mailrest), which must never admit more than the inspectors.
import { describe, expect, it } from 'vitest';
import type { HttpMethod, InspectedRequest, InspectionContext, InspectorVerdict } from '../../../src/gateway/contract';
import { createInspectorRegistry, INSPECTORS, runInspector } from '../../../src/gateway/inspect';
import {
  checkGmailDraftCreate, checkGmailEmptyBody, checkGmailModify, checkGraphDraftMime, checkGraphFlagsPatch, checkGraphMove, GMAIL_MODIFY_MAX_PER_LIST,
  GMAIL_MODIFY_SYSTEM_LABELS, GRAPH_FLAG_STATUSES, GRAPH_FLAGS_MAX_BYTES, GRAPH_MOVE_WELL_KNOWN, REST_MAIL_INSPECTOR_IDS, REST_MAIL_INSPECTORS,
} from '../../../src/gateway/inspectors/rest-mail';
import * as gmailB from '../../../src/protocols/mailrest/gmail';
import * as graphB from '../../../src/protocols/mailrest/graph';

const te = new TextEncoder();
const DRAFT = te.encode('From: owner@work.example\r\nTo: friend@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
/** The send-mode form of the same message (same Message-ID, a Bcc line the draft lacks): never a draft. */
const SEND_FORM = te.encode('From: owner@work.example\r\nTo: friend@example.com\r\nBcc: hidden@example.com\r\nSubject: Hi\r\nMessage-ID: <d1@work.example>\r\n\r\nHello\r\n');
const THREAD = '18c2f0a1b2c3d4e5';

const req = (method: HttpMethod, body: string | Uint8Array | null, query: Record<string, readonly string[]> = {}): InspectedRequest => ({
  route: 'r', method, path: '/x', query, body: body === null ? null : typeof body === 'string' ? te.encode(body) : body,
});
const cx = (o: { drafts?: readonly Uint8Array[]; threads?: readonly string[] } = {}): InspectionContext => ({
  outbound: null, self: new Set(), snapshot: null, resolved: new Set(), composed: new Set(),
  composedDraft: (b: Uint8Array) => (o.drafts ?? []).some((d) => d.length === b.length && d.every((x, i) => x === b[i])),
  threadRefOk: (t: string) => (o.threads ?? []).includes(t),
});
const OK: InspectorVerdict = { ok: true };
const no = (reason: string): InspectorVerdict => ({ ok: false, reason } as InspectorVerdict);

// S2 fix pass (ruling 1): the four update inspectors (flags, move, modify, trash) refuse without recorded write targets
// (fail closed), so their body cases run on a request naming a message and a context that recorded it and every
// destination these cases use; the write-target rules themselves are the 'write targets' block below.
const UPDATE_MESSAGE_GRAPH = 'AAMkBodyCase01';
const UPDATE_MESSAGE_GMAIL = '18c2f0a1b2c3d4e9';
const RECORDED_DESTINATIONS = [
  'wk:inbox', 'wk:archive', 'wk:deleteditems', 'wk:junkemail', 'id:AAMkAGI2THVSAAA=', 'id:AQMk/Odd+Id==', 'id:AAMkAD.x-y_z',
  'TRASH', 'Label_1', 'Label_7', 'Label_12345678901234567890',
];
const withPath = (path: string) => (method: HttpMethod, body: string | Uint8Array | null, query: Record<string, readonly string[]> = {}): InspectedRequest =>
  ({ ...req(method, body, query), path });
const reqGraph = withPath(`/v1.0/me/messages/${UPDATE_MESSAGE_GRAPH}`);
const reqModify = withPath(gmailB.modifyPath(UPDATE_MESSAGE_GMAIL));
const reqTrash = withPath(gmailB.trashPath(UPDATE_MESSAGE_GMAIL));
const rcx = (): InspectionContext => ({
  ...cx(), resolved: new Set(RECORDED_DESTINATIONS), targetOk: (id: string) => id === UPDATE_MESSAGE_GRAPH || id === UPDATE_MESSAGE_GMAIL,
});

describe('the registry', () => {
  it('six inspectors, registered in production, JSON or MIME, none needing an outbound decision', () => {
    expect(REST_MAIL_INSPECTORS.map((s) => s.id)).toEqual([...REST_MAIL_INSPECTOR_IDS]);
    for (const s of REST_MAIL_INSPECTORS) {
      expect(INSPECTORS.ids, s.id).toContain(s.id);
      expect(s.needsOutbound, s.id).toBe(false);
      expect(Object.isFrozen(s), s.id).toBe(true);
    }
    expect(REST_MAIL_INSPECTORS.find((s) => s.id === 'graph-draft-mime')!.format).toBe('mime');
    expect(() => createInspectorRegistry([...REST_MAIL_INSPECTORS])).not.toThrow();
  });
});

describe('graph-flags-patch', () => {
  const ACCEPT = [
    '{"isRead":true}', '{"isRead":false}', '{"flag":{"flagStatus":"flagged"}}', '{"flag":{"flagStatus":"notFlagged"}}',
    '{"flag":{"flagStatus":"complete"}}', '{"isRead":true,"flag":{"flagStatus":"flagged"}}', '{"flag":{"flagStatus":"notFlagged"},"isRead":false}',
  ];
  it.each(ACCEPT)('accepts %s', (b) => expect(checkGraphFlagsPatch(reqGraph('PATCH', b), rcx())).toEqual(OK));

  it('the builder produces only accepted bodies', () => {
    for (const c of [{ markRead: true }, { markRead: false }, { flagged: true }, { flagged: false }, { markRead: true, flagged: false }]) {
      expect(checkGraphFlagsPatch(reqGraph('PATCH', graphB.flagsBody(c)!), rcx()), JSON.stringify(c)).toEqual(OK);
    }
    expect(graphB.flagsBody({})).toBeNull();
  });

  it.each([
    ['an empty object', '{}', 'forbidden_field'],
    ['an extra top-level key', '{"isRead":true,"subject":"x"}', 'forbidden_field'],
    ['the body of a draft', '{"body":{"content":"x"}}', 'forbidden_field'],
    ['a nested due date', '{"flag":{"flagStatus":"flagged","dueDateTime":{"dateTime":"2026-11-20T00:00:00","timeZone":"UTC"}}}', 'forbidden_field'],
    ['a nested start date', '{"flag":{"flagStatus":"flagged","startDateTime":{"dateTime":"x","timeZone":"UTC"}}}', 'forbidden_field'],
    ['a flat flag', '{"flag":"flagged"}', 'forbidden_field'],
    ['the flat flagStatus', '{"flagStatus":"flagged"}', 'forbidden_field'],
    ['an empty flag', '{"flag":{}}', 'forbidden_field'],
    ['an unknown status', '{"flag":{"flagStatus":"urgent"}}', 'forbidden_field'],
    ['a status in another case', '{"flag":{"flagStatus":"Flagged"}}', 'forbidden_field'],
    ['isRead as a string', '{"isRead":"true"}', 'forbidden_field'],
    ['isRead as a number', '{"isRead":1}', 'forbidden_field'],
    ['an array', '[{"isRead":true}]', 'forbidden_field'],
    ['a categories change', '{"categories":["x"]}', 'forbidden_field'],
    ['a duplicate key', '{"isRead":true,"isRead":false}', 'unparseable'],
    ['whitespace', '{ "isRead": true }', 'unparseable'],
    ['an escaped key spelling', '{"is\\u0052ead":true}', 'unparseable'],
    ['a trailing newline', '{"isRead":true}\n', 'unparseable'],
    ['not JSON', 'isRead=true', 'unparseable'],
    ['a byte-order mark', '\uFEFF{"isRead":true}', 'unparseable'],
    ['empty', '', 'unparseable'],
  ])('refuses %s', (_n, b, reason) => expect(checkGraphFlagsPatch(reqGraph('PATCH', b), rcx())).toEqual(no(reason)));

  it('refuses a body over 256 bytes, invalid UTF-8, no body, a query key and another method', () => {
    expect(GRAPH_FLAGS_MAX_BYTES).toBe(256);
    const padded = `{"isRead":true,"flag":{"flagStatus":"${'f'.repeat(240)}"}}`;
    expect(checkGraphFlagsPatch(reqGraph('PATCH', padded), rcx())).toEqual(no('unparseable'));
    expect(checkGraphFlagsPatch(reqGraph('PATCH', new Uint8Array([0x7b, 0xff, 0x7d])), rcx())).toEqual(no('unparseable'));
    expect(checkGraphFlagsPatch(reqGraph('PATCH', null), rcx())).toEqual(no('unparseable'));
    expect(checkGraphFlagsPatch(reqGraph('PATCH', '{"isRead":true}', { $select: ['id'] }), rcx())).toEqual(no('forbidden_field'));
    for (const m of ['POST', 'PUT', 'GET'] as const) expect(checkGraphFlagsPatch(reqGraph(m, '{"isRead":true}'), rcx()), m).toEqual(no('forbidden_field'));
  });
});

describe('graph-move', () => {
  it.each([...GRAPH_MOVE_WELL_KNOWN, 'AAMkAGI2THVSAAA=', 'AQMk/Odd+Id==', 'AAMkAD.x-y_z'])('accepts the destination %s', (d) => {
    expect(checkGraphMove(reqGraph('POST', JSON.stringify({ destinationId: d })), rcx())).toEqual(OK);
  });

  it.each([
    'drafts', 'sentitems', 'outbox', 'msgfolderroot', 'recoverableitemsdeletions', 'searchfolders', 'scheduled', 'clutter', 'conflicts',
    'conversationhistory', 'localfailures', 'serverfailures', 'syncissues',
    // Graph names are case-insensitive: any letters-only spelling must be one of the four exactly.
    'Inbox', 'INBOX', 'DeletedItems', 'Archive', 'SentItems', 'Drafts', 'trash', 'sent', 'junk',
    '', ' inbox', 'inbox ', 'a b', 'x'.repeat(513), 'é',
  ])('refuses the destination %j', (d) => {
    expect(checkGraphMove(reqGraph('POST', JSON.stringify({ destinationId: d })), rcx())).toEqual(no('forbidden_destination'));
  });

  it.each([
    ['an extra key', '{"destinationId":"inbox","copy":true}', 'forbidden_field'],
    ['the copy action\'s body shape', '{"DestinationId":"inbox"}', 'forbidden_field'],
    ['an empty object', '{}', 'forbidden_field'],
    ['a nested destination', '{"destinationId":{"id":"inbox"}}', 'forbidden_destination'],
    ['a number', '{"destinationId":1}', 'forbidden_destination'],
    ['a duplicate key (first protected)', '{"destinationId":"drafts","destinationId":"inbox"}', 'unparseable'],
    ['whitespace', '{"destinationId": "inbox"}', 'unparseable'],
    ['an escaped value', '{"destinationId":"\\u0069nbox"}', 'unparseable'],
  ])('refuses %s', (_n, b, reason) => expect(checkGraphMove(reqGraph('POST', b), rcx())).toEqual(no(reason)));

  it('the builder: moveDestinationOf maps only the four well-known names and opaque ids; its bodies are accepted', () => {
    for (const d of GRAPH_MOVE_WELL_KNOWN) {
      expect(graphB.moveDestinationOf(`wk:${d}`)).toBe(d);
      expect(checkGraphMove(reqGraph('POST', graphB.moveBody(d)), rcx())).toEqual(OK);
    }
    for (const d of graphB.GRAPH_PROTECTED_WELL_KNOWN) expect(graphB.moveDestinationOf(`wk:${d}`), d).toBeNull();
    expect(graphB.moveDestinationOf('id:AQMk/Odd+Id==')).toBe('AQMk/Odd+Id==');
    expect(graphB.moveDestinationOf('id:sentitems')).toBeNull();   // letters only: never sent as an opaque id
    expect(graphB.moveDestinationOf('ix:abc')).toBeNull();
    expect(graphB.moveDestinationOf('inbox')).toBeNull();
    expect([...graphB.GRAPH_MOVE_WELL_KNOWN]).toEqual([...GRAPH_MOVE_WELL_KNOWN]);
  });

  it('refuses a query key and another method', () => {
    expect(checkGraphMove(reqGraph('POST', '{"destinationId":"inbox"}', { _method: ['PUT'] }), rcx())).toEqual(no('forbidden_field'));
    expect(checkGraphMove(reqGraph('PATCH', '{"destinationId":"inbox"}'), rcx())).toEqual(no('forbidden_field'));
  });
});

describe('graph-draft-mime', () => {
  const b64 = (bytes: Uint8Array): string => graphB.draftMimeBody(bytes);

  it('accepts the standard base64 of the draft composed in this call', () => {
    expect(checkGraphDraftMime(req('POST', b64(DRAFT)), cx({ drafts: [DRAFT] }))).toEqual(OK);
    expect(b64(DRAFT)).toBe(Buffer.from(DRAFT).toString('base64'));
  });

  it.each([
    ['no draft composed in the call', (): string => b64(DRAFT), {}, 'body_mismatch'],
    ['the send-mode form of the message', (): string => b64(SEND_FORM), { drafts: [DRAFT] }, 'body_mismatch'],
    ['a draft one byte longer', (): string => b64(new Uint8Array([...DRAFT, 0x0a])), { drafts: [DRAFT] }, 'body_mismatch'],
    ['another message', (): string => b64(te.encode('Subject: other\r\n\r\nx\r\n')), { drafts: [DRAFT] }, 'body_mismatch'],
    ['base64url instead of base64', (): string => b64(DRAFT).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), { drafts: [DRAFT] }, 'unparseable'],
    ['base64 without its padding', (): string => b64(DRAFT).replace(/=+$/, ''), { drafts: [DRAFT] }, 'unparseable'],
    ['base64 with line breaks', (): string => b64(DRAFT).replace(/(.{76})/g, '$1\r\n'), { drafts: [DRAFT] }, 'unparseable'],
    ['the raw MIME, not base64', (): string => new TextDecoder().decode(DRAFT), { drafts: [DRAFT] }, 'unparseable'],
    ['non-canonical trailing bits', (): string => 'QR==', { drafts: [te.encode('A')] }, 'unparseable'],
    ['empty', (): string => '', { drafts: [DRAFT] }, 'unparseable'],
  ] as const)('refuses %s', (_n, body, o, reason) => {
    expect(checkGraphDraftMime(req('POST', body()), cx(o))).toEqual(no(reason));
  });

  it('a context without composedDraft (another category\'s context) refuses: fail closed', () => {
    const bare: InspectionContext = { outbound: null, self: new Set(), snapshot: null, resolved: new Set(), composed: new Set() };
    expect(checkGraphDraftMime(req('POST', b64(DRAFT)), bare)).toEqual(no('body_mismatch'));
    const lying = { ...cx({ drafts: [DRAFT] }), composedDraft: () => 'yes' as unknown as boolean };
    expect(checkGraphDraftMime(req('POST', b64(DRAFT)), lying)).toEqual(no('body_mismatch'));
    const throwing = { ...cx(), composedDraft: (): boolean => { throw new Error('x'); } };
    expect(checkGraphDraftMime(req('POST', b64(DRAFT)), throwing)).toEqual(no('body_mismatch'));
  });

  it('refuses a query key and another method', () => {
    expect(checkGraphDraftMime(req('POST', b64(DRAFT), { $select: ['id'] }), cx({ drafts: [DRAFT] }))).toEqual(no('forbidden_field'));
    expect(checkGraphDraftMime(req('PATCH', b64(DRAFT)), cx({ drafts: [DRAFT] }))).toEqual(no('forbidden_field'));
  });
});

describe('gmail-modify', () => {
  const body = (o: Record<string, unknown>): string => JSON.stringify(o);
  it.each([
    { addLabelIds: ['STARRED'] }, { removeLabelIds: ['UNREAD'] }, { addLabelIds: ['UNREAD'] }, { removeLabelIds: ['INBOX'] },
    { addLabelIds: ['Label_7'], removeLabelIds: ['INBOX'] }, { addLabelIds: ['INBOX'] },
    { addLabelIds: ['INBOX', 'UNREAD', 'STARRED', 'Label_12345678901234567890'] }, { removeLabelIds: ['STARRED', 'UNREAD', 'INBOX', 'Label_1'] },
  ])('accepts %j', (o) => expect(checkGmailModify(reqModify('POST', body(o)), rcx())).toEqual(OK));

  it.each([
    ...['SENT', 'DRAFT', 'TRASH', 'SPAM', 'CHAT', 'IMPORTANT', 'CATEGORY_PERSONAL', 'CATEGORY_UPDATES', 'inbox', 'Label_', 'Label_x', 'Label_123456789012345678901', 'label_1', '../x']
      .flatMap((l) => [{ addLabelIds: [l] }, { removeLabelIds: [l] }, { addLabelIds: ['STARRED', l] }]),
    { addLabelIds: ['INBOX'], removeLabelIds: ['INBOX'] },
    { addLabelIds: ['UNREAD', 'STARRED'], removeLabelIds: ['STARRED'] },
    { addLabelIds: ['INBOX', 'INBOX'] },
    { addLabelIds: [] }, { removeLabelIds: [] },
    { addLabelIds: ['INBOX', 'UNREAD', 'STARRED', 'Label_1', 'Label_2'] },
    { addLabelIds: 'INBOX' }, { addLabelIds: [1] }, { addLabelIds: [['INBOX']] }, { addLabelIds: null },
  ])('refuses the labels %j', (o) => expect(checkGmailModify(reqModify('POST', body(o)), rcx())).toEqual(no('forbidden_destination')));

  it.each([
    ['an extra key', '{"addLabelIds":["STARRED"],"ids":["abc"]}', 'forbidden_field'],
    ['an empty object', '{}', 'forbidden_field'],
    ['a duplicate key (the second list wins in a parser)', '{"addLabelIds":["SENT"],"addLabelIds":["STARRED"]}', 'unparseable'],
    ['whitespace', '{"addLabelIds": ["STARRED"]}', 'unparseable'],
  ])('refuses %s', (_n, b, reason) => expect(checkGmailModify(reqModify('POST', b), rcx())).toEqual(no(reason)));

  it('the builder: modifyBody admits exactly what the inspector admits, and the lists are tied', () => {
    expect([...gmailB.GMAIL_MODIFY_SYSTEM_LABELS]).toEqual([...GMAIL_MODIFY_SYSTEM_LABELS]);
    expect(gmailB.GMAIL_MODIFY_MAX_PER_LIST).toBe(GMAIL_MODIFY_MAX_PER_LIST);
    for (const l of gmailB.GMAIL_NEVER_MODIFIED_LABELS) {
      expect(gmailB.isModifiableLabel(l), l).toBe(false);
      expect(gmailB.modifyBody([l], []), l).toBeNull();
      expect(gmailB.modifyBody([], [l]), l).toBeNull();
    }
    expect(gmailB.modifyBody(['INBOX'], ['INBOX'])).toBeNull();
    expect(gmailB.modifyBody([], [])).toBeNull();
    expect(gmailB.modifyBody(['INBOX', 'UNREAD', 'STARRED', 'Label_1', 'Label_2'], [])).toBeNull();
    for (const [a, r] of [[['Label_7'], ['INBOX']], [[], ['UNREAD']], [['STARRED', 'UNREAD'], ['INBOX']]] as const) {
      const b = gmailB.modifyBody(a, r)!;
      expect(checkGmailModify(reqModify('POST', b), rcx()), b).toEqual(OK);
    }
    expect(gmailB.modifyBody([], ['UNREAD'])).toBe('{"removeLabelIds":["UNREAD"]}');
  });
});

describe('gmail-draft-create', () => {
  const raw = gmailB.draftBody;
  it('accepts the draft of this call, with no thread or with a recorded thread', () => {
    expect(checkGmailDraftCreate(req('POST', raw(DRAFT, null)), cx({ drafts: [DRAFT] }))).toEqual(OK);
    expect(checkGmailDraftCreate(req('POST', raw(DRAFT, THREAD)), cx({ drafts: [DRAFT], threads: [THREAD] }))).toEqual(OK);
  });

  it.each([
    ['a foreign threadId', () => raw(DRAFT, '18c2f0a1b2c3d4ff'), { drafts: [DRAFT], threads: [THREAD] }, 'forbidden_field'],
    ['a threadId without any recorded thread', () => raw(DRAFT, THREAD), { drafts: [DRAFT] }, 'forbidden_field'],
    ['a threadId that is not a Gmail id', () => JSON.stringify({ message: { raw: Buffer.from(DRAFT).toString('base64url'), threadId: 'THREAD' } }), { drafts: [DRAFT], threads: ['THREAD'] }, 'forbidden_field'],
    ['an extra message key (labelIds)', () => JSON.stringify({ message: { raw: Buffer.from(DRAFT).toString('base64url'), labelIds: ['INBOX'] } }), { drafts: [DRAFT] }, 'forbidden_field'],
    ['an extra top-level key (id: a drafts.update shape)', () => JSON.stringify({ id: 'r1', message: { raw: Buffer.from(DRAFT).toString('base64url') } }), { drafts: [DRAFT] }, 'forbidden_field'],
    ['no raw', () => JSON.stringify({ message: { threadId: THREAD } }), { drafts: [DRAFT], threads: [THREAD] }, 'forbidden_field'],
    ['the send-mode form', () => raw(SEND_FORM, null), { drafts: [DRAFT] }, 'body_mismatch'],
    ['no draft composed', () => raw(DRAFT, null), {}, 'body_mismatch'],
    ['padded base64url', () => JSON.stringify({ message: { raw: `${Buffer.from(DRAFT).toString('base64url')}=` } }), { drafts: [DRAFT] }, 'unparseable'],
    ['standard base64', () => JSON.stringify({ message: { raw: Buffer.from(DRAFT).toString('base64') } }), { drafts: [DRAFT] }, 'unparseable'],
    ['raw not a string', () => JSON.stringify({ message: { raw: 1 } }), { drafts: [DRAFT] }, 'unparseable'],
    ['a duplicate raw key', () => `{"message":{"raw":"${Buffer.from(SEND_FORM).toString('base64url')}","raw":"${Buffer.from(DRAFT).toString('base64url')}"}}`, { drafts: [DRAFT] }, 'unparseable'],
    ['whitespace', () => ` ${raw(DRAFT, null)}`, { drafts: [DRAFT] }, 'unparseable'],
  ] as const)('refuses %s', (_n, body, o, reason) => {
    expect(checkGmailDraftCreate(req('POST', body()), cx(o))).toEqual(no(reason));
  });

  it('a context without threadRefOk refuses a threadId (fail closed); without composedDraft refuses every draft', () => {
    const { threadRefOk: _t, ...noThreads } = cx({ drafts: [DRAFT], threads: [THREAD] });
    expect(checkGmailDraftCreate(req('POST', raw(DRAFT, THREAD)), noThreads)).toEqual(no('forbidden_field'));
    expect(checkGmailDraftCreate(req('POST', raw(DRAFT, null)), noThreads)).toEqual(OK);
    const { composedDraft: _c, ...noDrafts } = cx({ drafts: [DRAFT] });
    expect(checkGmailDraftCreate(req('POST', raw(DRAFT, null)), noDrafts)).toEqual(no('body_mismatch'));
  });
});

describe('gmail-empty-body', () => {
  it('accepts no body and a zero-length body, refuses any byte, a query key and another method', () => {
    expect(checkGmailEmptyBody(reqTrash('POST', null), rcx())).toEqual(OK);
    expect(checkGmailEmptyBody(reqTrash('POST', new Uint8Array(0)), rcx())).toEqual(OK);
    for (const b of ['{}', ' ', '\n']) expect(checkGmailEmptyBody(reqTrash('POST', b), rcx()), JSON.stringify(b)).toEqual(no('forbidden_field'));
    expect(checkGmailEmptyBody(reqTrash('POST', null, { untrash: ['1'] }), rcx())).toEqual(no('forbidden_field'));
    expect(checkGmailEmptyBody(reqTrash('DELETE', null), rcx())).toEqual(no('forbidden_field'));
  });
});

describe('through runInspector (the production framework)', () => {
  const inputs = { outbound: null, self: [], snapshot: null, resolved: [], composed: [] };
  const checked = (route: string, method: HttpMethod, body: string | null) => ({
    route, method, pathname: '/x', query: {}, body: body === null ? null : te.encode(body),
  });

  it('a draft passes only with the call\'s drafts in the inputs; a refusal is internal{inspector_refused} with the closed rule', () => {
    const b = graphB.draftMimeBody(DRAFT);
    expect(runInspector(INSPECTORS, 'graph-draft-mime', checked('draft-create', 'POST', b), { ...inputs, composedDrafts: [DRAFT] }, () => 0).ok).toBe(true);
    const r = runInspector(INSPECTORS, 'graph-draft-mime', checked('draft-create', 'POST', b), inputs, () => 0);
    expect(r.ok ? null : [r.error.code, r.error.detail.reason, r.rule]).toEqual(['internal', 'inspector_refused', 'body_mismatch']);
    const g = gmailB.draftBody(DRAFT, THREAD);
    expect(runInspector(INSPECTORS, 'gmail-draft-create', checked('draft-create', 'POST', g), { ...inputs, composedDrafts: [DRAFT], threadRefs: [THREAD] }, () => 0).ok).toBe(true);
    const t = runInspector(INSPECTORS, 'gmail-draft-create', checked('draft-create', 'POST', g), { ...inputs, composedDrafts: [DRAFT] }, () => 0);
    expect(t.ok ? null : t.rule).toBe('forbidden_field');
  });

  it('every inspector refuses a protected change with a closed rule, never a throw', () => {
    const CASES: readonly [string, HttpMethod, string | null, string][] = [
      ['graph-flags-patch', 'PATCH', '{"flag":{"flagStatus":"flagged","dueDateTime":{}}}', 'forbidden_field'],
      ['graph-move', 'POST', '{"destinationId":"sentitems"}', 'forbidden_destination'],
      ['gmail-modify', 'POST', '{"addLabelIds":["SENT"]}', 'forbidden_destination'],
      ['gmail-modify', 'POST', '{"removeLabelIds":["DRAFT"]}', 'forbidden_destination'],
      ['gmail-empty-body', 'POST', '{}', 'forbidden_field'],
    ];
    for (const [id, method, body, rule] of CASES) {
      const r = runInspector(INSPECTORS, id, checked('r', method, body), inputs, () => 0);
      expect(r.ok ? null : r.rule, `${id} ${body}`).toBe(rule);
    }
  });

  it('the flag statuses and well-known names are closed, frozen lists', () => {
    expect([...GRAPH_FLAG_STATUSES]).toEqual(['flagged', 'notFlagged', 'complete']);
    expect([...GRAPH_MOVE_WELL_KNOWN]).toEqual(['inbox', 'archive', 'deleteditems', 'junkemail']);
    for (const l of [GRAPH_FLAG_STATUSES, GRAPH_MOVE_WELL_KNOWN, GMAIL_MODIFY_SYSTEM_LABELS, REST_MAIL_INSPECTOR_IDS]) expect(Object.isFrozen(l)).toBe(true);
  });
});

// =====================================================================================================================
// S2, review finding C-4: the write targets (fail closed without them, ruling 1). When the call state records them (the inspection context then has
// `targetOk`; a REST mail call's always does), the update inspectors accept a request only for a message the category
// recorded and only into the destination it resolved (cx.resolved): a hidden folder's id the connector read on its own
// (Recoverable Items), and Drafts, Sent Items or Outbox named by their opaque ids, are refused at the inspector.

describe('write targets (finding C-4)', () => {
  const GID = 'AAMk/Slash+Id=';
  const OTHER = 'AAMkOtherMessage=';
  const PROJECTS = 'AQMkProjectsFolder01==';
  const HIDDEN: Readonly<Record<string, string>> = {
    'Recoverable Items (Deletions)': 'AQMkRecoverableItemsDeletions0001',
    Drafts: 'AQMkDraftsFolderId0002', 'Sent Items': 'AQMkSentItemsFolderId0003', Outbox: 'AQMkOutboxFolderId0004',
  };
  const HEX = '18c2f0a1b2c3d4e5';
  const HEX_OTHER = '18c2f0a1b2c3d4e6';
  /** A context that records targets: `messages` (targetOk) and `resolved` (the destinations' container locals). */
  const tx = (messages: readonly string[], resolved: readonly string[]): InspectionContext => ({
    ...cx(), resolved: new Set(resolved), targetOk: (id: string) => messages.includes(id),
  });
  const at = (method: HttpMethod, path: string, body: string | null): InspectedRequest => ({
    route: 'r', method, path, query: {}, body: body === null ? null : te.encode(body),
  });
  const move = (id: string, dest: string): InspectedRequest => at('POST', graphB.messageMovePath(id), graphB.moveBody(dest));

  it('graph-move: the destination the category resolved passes (opaque id and well-known name, as the connector builds them)', () => {
    for (const local of [`id:${PROJECTS}`, 'wk:archive', 'wk:deleteditems', 'wk:inbox', 'wk:junkemail']) {
      const dest = graphB.moveDestinationOf(local)!;
      expect(dest, local).not.toBeNull();
      expect(checkGraphMove(move(GID, dest), tx([GID], [local])), local).toEqual(OK);
    }
  });

  it('graph-move: a hidden folder, Drafts, Sent Items and Outbox named by opaque id are refused unless resolved, even with the message recorded', () => {
    for (const [name, id] of Object.entries(HIDDEN)) {
      expect(checkGraphMove(move(GID, id), tx([GID], [`id:${PROJECTS}`, 'wk:deleteditems'])), name).toEqual(no('forbidden_destination'));
    }
    // A well-known name of the four that the category did not resolve (a flag-only call resolves nothing): refused too.
    expect(checkGraphMove(move(GID, 'deleteditems'), tx([GID], []))).toEqual(no('forbidden_destination'));
    expect(checkGraphMove(move(GID, 'archive'), tx([GID], ['wk:deleteditems']))).toEqual(no('forbidden_destination'));
    // An opaque id is never taken for the same well-known name's local, nor the reverse.
    expect(checkGraphMove(move(GID, PROJECTS), tx([GID], [`wk:${PROJECTS}`]))).toEqual(no('forbidden_destination'));
  });

  it('graph-move and graph-flags-patch: a message the category did not record is refused', () => {
    expect(checkGraphMove(move(OTHER, PROJECTS), tx([GID], [`id:${PROJECTS}`]))).toEqual(no('forbidden_field'));
    expect(checkGraphMove(move(GID, PROJECTS), tx([], [`id:${PROJECTS}`]))).toEqual(no('forbidden_field'));
    const flags = (id: string): InspectedRequest => at('PATCH', graphB.messageFlagsPath(id), '{"isRead":true}');
    expect(checkGraphFlagsPatch(flags(GID), tx([GID], []))).toEqual(OK);
    expect(checkGraphFlagsPatch(flags(OTHER), tx([GID], []))).toEqual(no('forbidden_field'));
    // The id is compared decoded: the recorded id with '/' and '+' matches its encodeURIComponent spelling only.
    expect(checkGraphFlagsPatch(at('PATCH', `/v1.0/me/messages/${GID}`, '{"isRead":true}'), tx([GID], []))).toEqual(no('forbidden_field'));
    expect(checkGraphFlagsPatch(at('PATCH', '/v1.0/me/messages/%E0%A4%A', '{"isRead":true}'), tx([GID], []))).toEqual(no('forbidden_field'));
  });

  it('gmail-modify: a user label must be a resolved destination; the message must be recorded; system labels need no record', () => {
    const modify = (id: string, add: readonly string[], remove: readonly string[]): InspectedRequest => at('POST', gmailB.modifyPath(id), gmailB.modifyBody(add, remove)!);
    expect(checkGmailModify(modify(HEX, ['Label_7'], ['INBOX']), tx([HEX], ['Label_7']))).toEqual(OK);
    expect(checkGmailModify(modify(HEX, ['Label_8'], ['INBOX']), tx([HEX], ['Label_7']))).toEqual(no('forbidden_destination'));
    expect(checkGmailModify(modify(HEX, ['STARRED'], ['UNREAD']), tx([HEX], []))).toEqual(OK);
    expect(checkGmailModify(modify(HEX, [], ['INBOX']), tx([HEX], ['~archive']))).toEqual(OK);
    expect(checkGmailModify(modify(HEX_OTHER, ['STARRED'], []), tx([HEX], []))).toEqual(no('forbidden_field'));
  });

  it('gmail-empty-body (trash): only a recorded message, and only when the category resolved Trash', () => {
    const trash = (id: string): InspectedRequest => at('POST', gmailB.trashPath(id), null);
    expect(checkGmailEmptyBody(trash(HEX), tx([HEX], ['TRASH']))).toEqual(OK);
    expect(checkGmailEmptyBody(trash(HEX), tx([HEX], []))).toEqual(no('forbidden_destination'));
    expect(checkGmailEmptyBody(trash(HEX_OTHER), tx([HEX], ['TRASH']))).toEqual(no('forbidden_field'));
  });

  it('without recorded targets (no targetOk: NO_CALL_STATE, a test state) all four refuse every request: fail closed (ruling 1)', () => {
    // A move the category would have allowed, into a destination it "resolved", is still refused without targetOk.
    const resolvedOnly: InspectionContext = { ...cx(), resolved: new Set([`id:${PROJECTS}`, 'TRASH', 'Label_7']) };
    expect(checkGraphMove(move(GID, PROJECTS), resolvedOnly)).toEqual(no('forbidden_field'));
    expect(checkGraphMove(move(OTHER, HIDDEN['Recoverable Items (Deletions)']!), cx())).toEqual(no('forbidden_field'));
    expect(checkGraphMove(move(OTHER, 'recoverableitemsdeletions'), cx())).toEqual(no('forbidden_destination'));
    expect(checkGraphFlagsPatch(at('PATCH', graphB.messageFlagsPath(GID), '{"isRead":true}'), resolvedOnly)).toEqual(no('forbidden_field'));
    expect(checkGmailModify(at('POST', gmailB.modifyPath(HEX), gmailB.modifyBody(['STARRED'], [])!), resolvedOnly)).toEqual(no('forbidden_field'));
    expect(checkGmailEmptyBody(at('POST', gmailB.trashPath(HEX), null), resolvedOnly)).toEqual(no('forbidden_field'));
    // A targetOk that is not a function, throws or answers anything but true is "no".
    for (const targetOk of [true, () => { throw new Error('x'); }, () => 1]) {
      const odd = { ...resolvedOnly, targetOk } as unknown as InspectionContext;
      expect(checkGraphFlagsPatch(at('PATCH', graphB.messageFlagsPath(GID), '{"isRead":true}'), odd)).toEqual(no('forbidden_field'));
    }
  });

  it('through runInspector: the targets reach the context only from the call state\'s inputs; a refusal is internal{inspector_refused}', () => {
    const inputs = { outbound: null, self: [], snapshot: null, resolved: [`id:${PROJECTS}`], composed: [] };
    const checked = { route: 'message-move', method: 'POST' as HttpMethod, pathname: graphB.messageMovePath(GID), query: {}, body: te.encode(graphB.moveBody(PROJECTS)) };
    expect(runInspector(INSPECTORS, 'graph-move', checked, { ...inputs, targets: [GID] }, () => 0).ok).toBe(true);
    const r = runInspector(INSPECTORS, 'graph-move', checked, { ...inputs, targets: [OTHER] }, () => 0);
    expect(r.ok ? null : [r.error.code, r.error.detail.reason, r.rule]).toEqual(['internal', 'inspector_refused', 'forbidden_field']);
    const h = runInspector(INSPECTORS, 'graph-move', { ...checked, body: te.encode(graphB.moveBody(HIDDEN.Outbox!)) }, { ...inputs, targets: [GID] }, () => 0);
    expect(h.ok ? null : h.rule).toBe('forbidden_destination');
    // An empty target list still records targets: nothing may be moved.
    const none = runInspector(INSPECTORS, 'graph-move', checked, { ...inputs, targets: [] }, () => 0);
    expect(none.ok ? null : none.rule).toBe('forbidden_field');
    // No `targets` input at all (the view of a call state that records none): refused, fail closed (ruling 1).
    const absent = runInspector(INSPECTORS, 'graph-move', checked, inputs, () => 0);
    expect(absent.ok ? null : [absent.error.code, absent.error.detail.reason, absent.rule]).toEqual(['internal', 'inspector_refused', 'forbidden_field']);
  });
});
