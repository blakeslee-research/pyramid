// The core's REST send recipes (src/gateway/rest-send.ts submitRest): graph-sendmail (create a draft, then send it) and
// gmail-send (messages/send with raw and threadId), step by step, with every failure point and its outcome and hint, and
// no retry of a POST. The vault is a stub that records each raw request and answers from a script (the real vault's
// status mapping is covered by test/unit/gateway/oauth/access.test.ts; here the errors it throws are passed in as the
// stub's answers, built with the real writeStatusError).
import { describe, expect, it } from 'vitest';
import { LINKED_BODY_MAX, type LinkedHttpResponse } from '../../../src/core/egress';
import { BridgeError } from '../../../src/core/errors';
import { b64urlDecode } from '../../../src/core/crypto';
import { encodeM365MessageId } from '../../../src/core/ids';
import {
  GMAIL_SEND_PATH, GRAPH_SEND_CREATE_PATH, graphCreateUnknownHint, graphSendUnknownHint, gmailSendUnknownHint, REST_SEND_BODY_MAX,
  submitRest,
} from '../../../src/gateway/rest-send';
import { type RestRequestOptions, type RestVault, writeStatusError } from '../../../src/gateway/oauth/access';
import { draftMimeBody } from '../../../src/protocols/mailrest/graph';

const MID = '<a1b2c3d4@mail.example>';
const MESSAGE = new TextEncoder().encode(`Message-ID: ${MID}\r\nSubject: hi\r\n\r\nbody\r\n`);
const GID = 'AAMkAGI2THVS/AAA=';
const THREAD = '18c2f0a1b2c3d4e5';

interface Sent { readonly path: string; readonly o: RestRequestOptions }
type Answer = LinkedHttpResponse | BridgeError | Error;

function res(status: number, body: unknown = {}): LinkedHttpResponse {
  return { status, headers: new Headers(), bytes: new TextEncoder().encode(typeof body === 'string' ? body : JSON.stringify(body)) };
}

/** A stub vault of `kind` answering each raw request with the next scripted answer (a thrown error for an Error). */
function vault(kind: 'm365' | 'gmail', answers: Answer[]): { api: RestVault; sent: Sent[] } {
  const sent: Sent[] = [];
  const api: RestVault = {
    account: kind === 'm365' ? 'work' : 'home', provider: kind === 'm365' ? 'microsoft' : 'google', kind, address: 'owner@example.test',
    abilities: { write: true, send: true }, granted: { read: true, write: true, send: true },
    get: async () => { throw new Error('get is never used by a send'); },
    getJson: async () => { throw new Error('getJson is never used by a send'); },
    request: async (path: string, o: RestRequestOptions = {}): Promise<LinkedHttpResponse> => {
      sent.push({ path, o });
      const a = answers.shift();
      if (a === undefined) throw new Error(`unscripted request ${path}`);
      if (a instanceof Error) throw a;
      return a;
    },
  };
  return { api, sent };
}

const status = (p: 'm365' | 'gmail', path: string, s: number, body: unknown = {}): BridgeError => writeStatusError(p, 'POST', path, res(s, body));

async function failure(run: () => Promise<unknown>): Promise<BridgeError> {
  try {
    await run();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a failure');
}

describe('graph-sendmail', () => {
  it('step 1 POSTs the MIME as a draft (base64, mime-base64), step 2 POSTs /messages/{id}/send with no body; confirmed false', async () => {
    const { api, sent } = vault('m365', [res(201, { id: GID }), res(202, '')]);
    await expect(submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null)).resolves.toEqual({ confirmed: false });
    expect(sent).toHaveLength(2);
    expect(sent[0]!.path).toBe(GRAPH_SEND_CREATE_PATH);
    expect(sent[0]!.o.method).toBe('POST');
    expect(sent[0]!.o.bodyType).toBe('mime-base64');
    expect(new TextDecoder().decode(sent[0]!.o.body)).toBe(draftMimeBody(MESSAGE));
    expect(sent[1]!.path).toBe(`/v1.0/me/messages/${encodeURIComponent(GID)}/send`);
    expect(sent[1]!.o).toMatchObject({ method: 'POST', bodyType: 'empty' });
    expect(sent[1]!.o.body?.byteLength).toBe(0);
    // Never /sendMail.
    for (const s of sent) expect(s.path).not.toMatch(/sendMail/i);
  });

  it('step 1 unknown outcome: outcome_unknown with the "check Drafts" hint; nothing else is sent (no retry)', async () => {
    const unknown = new BridgeError('outcome_unknown', { reason: 'm365_write_unknown' });
    const { api, sent } = vault('m365', [unknown]);
    const e = await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null));
    expect(e.code).toBe('outcome_unknown');
    expect(e.detail).toEqual({ reason: 'm365_write_unknown', hint: graphCreateUnknownHint(MID) });
    expect(e.detail.hint).toContain(`check Drafts for ${MID}`);
    expect(sent).toHaveLength(1);
  });

  it('step 1 definite refusals pass unchanged (400, 403 scope, 403 administrator, 413, 429): nothing sent, no draft id', async () => {
    for (const s of [400, 403, 413, 429]) {
      const body = s === 403 ? { error: { code: 'ErrorAccessDenied' } } : {};
      const refusal = status('m365', GRAPH_SEND_CREATE_PATH, s, body);
      const { api, sent } = vault('m365', [refusal]);
      const e = await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null));
      expect(e).toBe(refusal);
      expect(e.detail.ids).toBeUndefined();
      expect(sent).toHaveLength(1);
    }
    const domain = status('m365', GRAPH_SEND_CREATE_PATH, 403, { error: { errors: [{ reason: 'domainPolicy' }] } });
    expect(domain.detail.reason).toBe('admin_blocked');
    const { api } = vault('m365', [domain]);
    expect(await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null))).toBe(domain);
  });

  it('step 1 answered without a usable id: not sent (upstream_unavailable{graph_malformed}, the Drafts hint), no step 2', async () => {
    const { api, sent } = vault('m365', [res(201, { nope: true })]);
    const e = await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null));
    expect(e.code).toBe('upstream_unavailable');
    expect(e.detail).toEqual({ reason: 'graph_malformed', hint: graphCreateUnknownHint(MID) });
    expect(sent).toHaveLength(1);
  });

  it('step 2 unknown outcome: outcome_unknown with "if it is still in Drafts it was not sent"; no retry', async () => {
    const { api, sent } = vault('m365', [res(201, { id: GID }), new BridgeError('outcome_unknown', { reason: 'm365_write_unknown' })]);
    const e = await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null));
    expect(e.code).toBe('outcome_unknown');
    expect(e.detail).toEqual({ reason: 'm365_write_unknown', hint: graphSendUnknownHint(MID) });
    expect(e.detail.hint).toContain('if it is still in Drafts it was not sent');
    expect(sent).toHaveLength(2);
  });

  it('step 2 definite refusal: the same code, reason and hint, plus the visible draft\'s id in `ids`', async () => {
    for (const s of [400, 403, 404, 409, 429]) {
      const refusal = status('m365', `/v1.0/me/messages/${encodeURIComponent(GID)}/send`, s);
      const { api, sent } = vault('m365', [res(201, { id: GID }), refusal]);
      const e = await failure(() => submitRest(api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null));
      expect(e.code).toBe(refusal.code);
      expect(e.detail).toEqual({ ...refusal.detail, ids: [encodeM365MessageId(GID)] });
      expect(sent).toHaveLength(2);
    }
  });

  it('a message whose base64 would exceed the Graph body cap is too_large before any request', async () => {
    expect(REST_SEND_BODY_MAX.graph).toBe(LINKED_BODY_MAX['mime-base64']);
    const big = new Uint8Array(Math.ceil((REST_SEND_BODY_MAX.graph / 4) * 3) + 3).fill(0x61);
    const { api, sent } = vault('m365', []);
    expect((await failure(() => submitRest(api, 'graph-sendmail', { bytes: big, messageIdHeader: MID }, null))).code).toBe('too_large');
    expect(sent).toHaveLength(0);
  });

  it('a thread reference or a Gmail vault is refused (internal) before any request', async () => {
    const a = vault('m365', []);
    expect((await failure(() => submitRest(a.api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, THREAD))).code).toBe('internal');
    const b = vault('gmail', []);
    expect((await failure(() => submitRest(b.api, 'graph-sendmail', { bytes: MESSAGE, messageIdHeader: MID }, null))).code).toBe('internal');
    expect(a.sent.length + b.sent.length).toBe(0);
  });
});

describe('gmail-send', () => {
  it('POSTs messages/send with {raw} (base64url of the bytes), json; confirmed true', async () => {
    const { api, sent } = vault('gmail', [res(200, { id: 'abcdef012345' })]);
    await expect(submitRest(api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, null)).resolves.toEqual({ confirmed: true });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.path).toBe(GMAIL_SEND_PATH);
    expect(sent[0]!.o).toMatchObject({ method: 'POST', bodyType: 'json' });
    const body = JSON.parse(new TextDecoder().decode(sent[0]!.o.body)) as Record<string, unknown>;
    expect(Object.keys(body)).toEqual(['raw']);
    expect(b64urlDecode(body.raw as string)).toEqual(MESSAGE);
  });

  it('a reply carries the recorded thread as threadId', async () => {
    const { api, sent } = vault('gmail', [res(200, { id: 'abcdef012345' })]);
    await submitRest(api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, THREAD);
    const body = JSON.parse(new TextDecoder().decode(sent[0]!.o.body)) as Record<string, unknown>;
    expect(Object.keys(body)).toEqual(['raw', 'threadId']);
    expect(body.threadId).toBe(THREAD);
  });

  it('an unknown outcome is outcome_unknown with the Sent hint; definite refusals pass unchanged; never retried', async () => {
    const a = vault('gmail', [new BridgeError('outcome_unknown', { reason: 'gmail_write_unknown' })]);
    const e = await failure(() => submitRest(a.api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, null));
    expect(e.detail).toEqual({ reason: 'gmail_write_unknown', hint: gmailSendUnknownHint(MID) });
    expect(a.sent).toHaveLength(1);
    for (const s of [400, 403, 413, 429]) {
      const refusal = status('gmail', GMAIL_SEND_PATH, s, s === 403 ? { error: { errors: [{ reason: 'insufficientPermissions' }] } } : {});
      const b = vault('gmail', [refusal]);
      expect(await failure(() => submitRest(b.api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, null))).toBe(refusal);
      expect(b.sent).toHaveLength(1);
    }
    expect(status('gmail', GMAIL_SEND_PATH, 429).detail.reason).toBe('gmail_send_limit');
  });

  it('a malformed thread, a Graph vault, an empty message or a body over the Gmail cap: refused before any request', async () => {
    const a = vault('gmail', []);
    expect((await failure(() => submitRest(a.api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, 'NOT-A-THREAD'))).code).toBe('internal');
    expect((await failure(() => submitRest(a.api, 'gmail-send', { bytes: new Uint8Array(0), messageIdHeader: MID }, null))).code).toBe('internal');
    const big = new Uint8Array(Math.ceil((REST_SEND_BODY_MAX.gmail / 4) * 3) + 3).fill(0x61);
    expect((await failure(() => submitRest(a.api, 'gmail-send', { bytes: big, messageIdHeader: MID }, null))).code).toBe('too_large');
    const b = vault('m365', []);
    expect((await failure(() => submitRest(b.api, 'gmail-send', { bytes: MESSAGE, messageIdHeader: MID }, null))).code).toBe('internal');
    expect(a.sent.length + b.sent.length).toBe(0);
    expect(REST_SEND_BODY_MAX.gmail).toBe(LINKED_BODY_MAX.json);
  });

  it('an unknown recipe is internal', async () => {
    const a = vault('gmail', []);
    expect((await failure(() => submitRest(a.api, 'smtp' as never, { bytes: MESSAGE, messageIdHeader: MID }, null))).code).toBe('internal');
  });
});
