// The web egress and the web tool key functions (S4, rules R1 to R9), over a fake service behind the REAL createWebEgress:
//  - keys: sealed and opened for one tool id AND one host, never another;
//  - R1/R2/R3/R5/R6: a request outside the rules is refused before the key is read and before anything is sent;
//  - R4: redirects are refused, not followed, and their target is not reported; R9: no-store, one attempt, a deadline;
//  - R7: how each kind of key is attached; R8: no form of the key in an answer (as received and as safe text), a type or an error;
//  - what is read: text types only, at most maxResponseBytes.
import { describe, expect, it } from 'vitest';
import {
  createWebEgress, WEB_BODY_MAX_BYTES, WEB_KEY_REMOVED, WEB_PATH_MAX_CHARS, WEB_RESPONSE_MAX_BYTES, WEB_TIMEOUT_MS, type WebHttpRequest,
} from '../../../src/core/egress';
import type { Env } from '../../../src/core/env';
import { BridgeError } from '../../../src/core/errors';
import { WEB_DENIED_HEADERS, WEB_DENIED_HOSTS } from '../../../src/core/owner-host';
import { sealPanelSecret, sealWebToolKey, WEB_KEY_RE, webKeyRefOf, webToolKey } from '../../../src/core/secrets';
import { WEB_BODY_MAX, WEB_CALL_TIMEOUT_MS, WEB_PATH_MAX, WEB_READ_MAX_BYTES } from '../../../src/gateway/web-tools/request';
import type { WebAuth } from '../../../src/settings/web-doc';
import {
  FAKE_WEB_KEY, FAKE_WEB_KEY_HARD, FakeWeb, seedWebKey, WEB_LINK_KEY, webBreakBody, webEcho, webEmpty, webFlood, webJson, webRedirect, webStall,
  webStallBody, webText,
} from '../../fakes/fake-web';
import { createTestDeps, type TestDeps } from '../../fakes/test-deps';

const ID = 'w_aaaaaaaaaa';
const HOST = 'api.example.com';

interface World { t: TestDeps; web: FakeWeb; send: (over?: Partial<WebHttpRequest>, auth?: WebAuth) => ReturnType<ReturnType<typeof createWebEgress>['send']> }

function world(env: Partial<Env> = {}): World {
  const web = new FakeWeb();
  const t = createTestDeps({ web: web.fetch, env: { LINKED_TOKEN_KEY: WEB_LINK_KEY, ...env } });
  const send: World['send'] = (over = {}, auth = { kind: 'none' }) => t.deps.webEgress!.send({
    tool: { id: ID, host: HOST, auth }, method: 'GET', path: '/v1/x?a=b', headers: {}, body: null, timeoutMs: 5_000, maxResponseBytes: WEB_RESPONSE_MAX_BYTES,
    ...over,
  });
  return { t, web, send };
}

/** A world with a stored key. */
async function keyed(key: string = FAKE_WEB_KEY): Promise<World> {
  const w = world();
  await seedWebKey(w.t.env, w.t.state, { id: ID, host: HOST }, key);
  return w;
}

async function failure(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a failure');
}

/** Refused before the key was read and before anything was sent. */
async function refusedUntouched(w: World, p: Promise<unknown>, code: string, label: string): Promise<void> {
  expect((await failure(p)).code, label).toBe(code);
  expect(w.web.requests, label).toHaveLength(0);
  expect(w.t.state.callCount('secretGet'), label).toBe(0);
}

describe('the key of a web tool', () => {
  it('opens only for the tool and the host it was sealed for', async () => {
    const { t } = await keyed();
    expect(await webToolKey(t.env, { id: ID, host: HOST })).toBe(FAKE_WEB_KEY);
    expect(await webToolKey(t.env, { id: ID, host: 'api.example.org' })).toBeNull();
    expect(await webToolKey(t.env, { id: 'w_bbbbbbbbbb', host: HOST })).toBeNull();
    // Even the very row, moved to another tool's or host's name, does not open there.
    const row = await t.state.secretGet(await webKeyRefOf({ id: ID, host: HOST }));
    for (const other of [{ id: ID, host: 'api.example.org' }, { id: 'w_bbbbbbbbbb', host: HOST }]) {
      await t.state.secretPut(await webKeyRefOf(other), row!.sealed);
      expect(await webToolKey(t.env, other)).toBeNull();
    }
  });

  it('is not interchangeable with a provider app\'s secret', async () => {
    const { t } = world();
    await t.state.secretPut(await webKeyRefOf({ id: ID, host: HOST }), await sealPanelSecret(t.env, FAKE_WEB_KEY, `app1:${ID}:google:x`));
    expect(await webToolKey(t.env, { id: ID, host: HOST })).toBeNull();
  });

  it('has a reference that names the tool and hides the host', async () => {
    expect(await webKeyRefOf({ id: ID, host: HOST })).toMatch(/^tool:w_aaaaaaaaaa:[0-9a-f]{12}$/);
    expect(await webKeyRefOf({ id: ID, host: HOST })).not.toBe(await webKeyRefOf({ id: ID, host: 'api.example.org' }));
  });

  it('refuses to seal a malformed key, a malformed owner or without a usable LINKED_TOKEN_KEY, without quoting the key', async () => {
    const { t } = world();
    const bad = ['short', 'with a space in it', `${FAKE_WEB_KEY}\n`, 'x'.repeat(2_049), 'ünicode-key-value'];
    for (const k of bad) {
      expect(WEB_KEY_RE.test(k)).toBe(false);
      const e = await failure(sealWebToolKey(t.env, k, { id: ID, host: HOST }));
      expect([e.code, e.detail]).toEqual(['internal', {}]);
    }
    for (const o of [{ id: 'W', host: HOST }, { id: ID, host: 'a:b' }, { id: ID, host: '' }]) {
      expect((await failure(sealWebToolKey(t.env, FAKE_WEB_KEY, o))).code).toBe('internal');
      expect((await failure(webToolKey(t.env, o))).code).toBe('internal');
    }
    const weak = world({ LINKED_TOKEN_KEY: 'weak' });
    const e = await failure(sealWebToolKey(weak.t.env, FAKE_WEB_KEY, { id: ID, host: HOST }));
    expect([e.code, e.detail]).toEqual(['internal', {}]);
    expect(await sealWebToolKey(t.env, 'x'.repeat(2_048), { id: ID, host: HOST })).toMatch(/^s1\./);
  });

  it('reports a failing store as state_unavailable', async () => {
    const w = await keyed();
    w.t.state.failNext('secretGet');
    const e = await failure(w.send({}, { kind: 'bearer' }));
    expect([e.code, e.detail.reason]).toEqual(['internal', 'state_unavailable']);
    expect(w.web.requests).toHaveLength(0);
  });
});

describe('what is refused before the key is read and before anything is sent', () => {
  const auth: WebAuth = { kind: 'bearer' };

  it('R1: a path that does not parse to itself', async () => {
    const w = await keyed();
    for (const path of ['', 'v1', '/a/../b', '/a/..', '/a/.', '/a/%2e%2e/b', '/a/%2E./b', '/a#f', '/a b', '/a\\b', '/a\tb', '/a\r\nX-A: b', '/é', '/a?q=\u0000',
      '/a?q="x"', '/a?q=it\'s', '@evil.example/', `/${'a'.repeat(WEB_PATH_MAX_CHARS)}`]) {
      await refusedUntouched(w, w.send({ path }, auth), 'internal', JSON.stringify(path.slice(0, 40)));
    }
  });

  it('R2 and R3: a host outside the rule, the gateway itself and every denied host', async () => {
    const w = await keyed();
    const hosts = ['127.0.0.1', '0x7f.1', '[::1]', 'localhost', 'a.local', 'metadata.google.internal', 'x.workers.dev', 'api.example.com:8443', 'u@api.example.com',
      'API.example.com', 'xn--80ak6aa92e.com', 'bridge.test', 'x.bridge.test', '', ...WEB_DENIED_HOSTS, ...WEB_DENIED_HOSTS.map((h) => `x.${h}`)];
    for (const host of hosts) {
      const p = w.send({ tool: { id: ID, host, auth } });
      const e = await failure(p);
      expect([e.code, e.detail], host).toEqual(['disabled', { reason: 'web_host_refused' }]);
    }
    expect(w.web.requests).toHaveLength(0);
    expect(w.t.state.callCount('secretGet')).toBe(0);
  });

  it('R5: a method outside the five, and a body where none belongs', async () => {
    const w = await keyed();
    for (const method of ['HEAD', 'OPTIONS', 'get', 'CONNECT', 'TRACE', 'PROPFIND', '']) {
      await refusedUntouched(w, w.send({ method: method as 'GET' }, auth), 'internal', method);
    }
    for (const method of ['GET', 'DELETE'] as const) await refusedUntouched(w, w.send({ method, body: '{}' }, auth), 'internal', method);
    await refusedUntouched(w, w.send({ method: 'POST', body: 'x'.repeat(WEB_BODY_MAX_BYTES + 1) }, auth), 'internal', 'body size');
  });

  it('R6: a denied or malformed header name, an unprintable value, the same header twice', async () => {
    const w = await keyed();
    for (const name of [...WEB_DENIED_HEADERS, 'Content-Length', 'content-type', 'X-Forwarded-For', 'Proxy-Authorization', 'Sec-Fetch-Mode', 'CF-Connecting-IP',
      'Authorization', 'x_forwarded_for', 'a b', 'a:b', '', 'ä']) {
      await refusedUntouched(w, w.send({ headers: { [name]: 'v' } }, auth), 'internal', name);
    }
    for (const value of ['a\r\nX: y', 'a\nb', 'ü', '\u0000', 'x'.repeat(2_049)]) {
      await refusedUntouched(w, w.send({ headers: { 'X-A': value } }, auth), 'internal', JSON.stringify(value.slice(0, 10)));
    }
    await refusedUntouched(w, w.send({ headers: { 'X-A': '1', 'x-a': '2' } }, auth), 'internal', 'twice');
  });

  it('a malformed tool, key kind or limit; a key that would double a header or a query pair', async () => {
    const w = await keyed();
    const auths: unknown[] = [null, {}, { kind: 'cookie' }, { kind: 'basic', username: 'a:b' }, { kind: 'header', name: 'Host' }, { kind: 'header', name: 'X-A' },
      { kind: 'query', name: 'a' }, { kind: 'query', name: '' }, { kind: 'query', name: '\ud800' }];
    for (const a of auths) await refusedUntouched(w, w.send({ headers: { 'X-A': '1' } }, a as WebAuth), 'internal', JSON.stringify(a));
    await refusedUntouched(w, w.send({ tool: { id: 'icloud', host: HOST, auth } }), 'internal', 'id');
    for (const over of [{ timeoutMs: 0 }, { timeoutMs: WEB_TIMEOUT_MS + 1 }, { timeoutMs: Number.NaN }, { maxResponseBytes: 0 },
      { maxResponseBytes: WEB_RESPONSE_MAX_BYTES + 1 }]) {
      await refusedUntouched(w, w.send(over, auth), 'internal', JSON.stringify(over));
    }
  });

  it('keeps the same bounds as the request builder', () => {
    expect([WEB_CALL_TIMEOUT_MS, WEB_READ_MAX_BYTES, WEB_PATH_MAX, WEB_BODY_MAX]).toEqual([WEB_TIMEOUT_MS, WEB_RESPONSE_MAX_BYTES, WEB_PATH_MAX_CHARS, WEB_BODY_MAX_BYTES]);
    expect(WEB_TIMEOUT_MS).toBe(15_000);
    expect(WEB_RESPONSE_MAX_BYTES).toBe(262_144);
  });
});

describe('what is sent', () => {
  it('the stored method, address, headers and body, with no-store and manual redirects, once', async () => {
    const w = world();
    const r = await w.send({ method: 'POST', headers: { 'X-Version': '2' }, body: '{"a":1}' });
    expect(r).toEqual({ status: 200, contentType: 'application/json', text: '{"ok":true}', cut: false, bodyProblem: null });
    expect(w.web.requests).toHaveLength(1);
    const q = w.web.requests[0]!;
    expect([q.method, q.url.href, q.body, q.redirect, q.cache]).toEqual(['POST', 'https://api.example.com/v1/x?a=b', '{"a":1}', 'manual', 'no-store']);
    expect(Object.fromEntries([...q.headers])).toEqual({
      'accept': 'application/json, text/*;q=0.9, */*;q=0.1', 'content-type': 'application/json', 'user-agent': 'icloud-mcp-bridge/1', 'x-version': '2',
    });
    expect(w.t.state.callCount('secretGet')).toBe(0);   // no key, none read
  });

  it('R7: attaches each kind of key in its place only', async () => {
    const w = await keyed(FAKE_WEB_KEY_HARD);
    const sent = async (auth: WebAuth, over: Partial<WebHttpRequest> = {}) => {
      await w.send(over, auth);
      return w.web.requests.at(-1)!;
    };
    expect((await sent({ kind: 'bearer' })).headers.get('authorization')).toBe(`Bearer ${FAKE_WEB_KEY_HARD}`);
    expect((await sent({ kind: 'basic', username: 'owner' })).headers.get('authorization')).toBe(`Basic ${btoa(`owner:${FAKE_WEB_KEY_HARD}`)}`);
    const byHeader = await sent({ kind: 'header', name: 'X-Api-Key' });
    expect([byHeader.headers.get('x-api-key'), byHeader.headers.get('authorization')]).toEqual([FAKE_WEB_KEY_HARD, null]);
    const byQuery = await sent({ kind: 'query', name: 'api key' });
    expect([byQuery.url.searchParams.get('api key'), byQuery.url.searchParams.get('a'), byQuery.url.pathname, byQuery.url.hostname, byQuery.url.hash])
      .toEqual([FAKE_WEB_KEY_HARD, 'b', '/v1/x', HOST, '']);
    expect((await sent({ kind: 'query', name: 'k' }, { path: '/v1' })).url.search.startsWith('?k=')).toBe(true);
  });

  it('refuses with web_key_missing when no key opens, and sends nothing', async () => {
    const w = world();
    const e = await failure(w.send({}, { kind: 'bearer' }));
    expect([e.code, e.detail]).toEqual(['disabled', { reason: 'web_key_missing' }]);
    const moved = await keyed();
    const e2 = await failure(moved.send({ tool: { id: ID, host: 'api.example.org', auth: { kind: 'bearer' } } }));
    expect([e2.code, e2.detail]).toEqual(['disabled', { reason: 'web_key_missing' }]);
    expect([...w.web.requests, ...moved.web.requests]).toHaveLength(0);
  });
});

describe('R4 and R9: redirects, time and failures', () => {
  it('refuses every 3xx, follows none and does not report the target', async () => {
    const w = await keyed();
    for (const status of [300, 301, 302, 303, 307, 308]) {
      w.web.reply(webRedirect(status, 'https://elsewhere.example/steal'));
      const e = await failure(w.send({}, { kind: 'bearer' }));
      expect([e.code, e.detail], String(status)).toEqual(['upstream_unavailable', { reason: 'redirect_rejected' }]);
      expect(e.cause).toBeUndefined();
    }
    expect(w.web.requests.map((r) => r.url.hostname)).toEqual(Array(6).fill(HOST));
    w.web.reply(webEmpty(304));
    expect((await failure(w.send())).detail.reason).toBe('redirect_rejected');
  });

  it('gives up at the deadline, before and during the answer, after one attempt', async () => {
    const w = world();
    w.web.reply(webStall);
    expect((await failure(w.send({ timeoutMs: 30 }))).detail).toEqual({ reason: 'timeout' });
    expect(w.web.requests).toHaveLength(1);
    w.web.reply(webStallBody(200, 'the beginning'));
    expect(await w.send({ timeoutMs: 30 })).toEqual({ status: 200, contentType: 'text/plain', text: '', cut: false, bodyProblem: 'timeout' });
    w.web.reply(webBreakBody(201, 'the beginning'));
    expect(await w.send()).toEqual({ status: 201, contentType: 'text/plain', text: '', cut: false, bodyProblem: 'network' });
    expect(w.web.requests).toHaveLength(3);
  });

  it('a network failure says so and nothing else: the runtime\'s message may quote the key', async () => {
    const w = await keyed();
    w.web.reply((r) => { throw new TypeError(`could not reach ${r.url.href}`); });
    const e = await failure(w.send({}, { kind: 'query', name: 'key' }));
    expect(w.web.requests[0]!.url.search).toContain(FAKE_WEB_KEY);
    expect([e.code, e.detail, e.message, e.cause]).toEqual(['upstream_unavailable', { reason: 'network' }, 'upstream_unavailable', undefined]);
    expect(`${String(e.stack)} ${w.t.logs.join('')}`).not.toContain(FAKE_WEB_KEY);
    expect(w.web.requests).toHaveLength(1);
  });
});

describe('R8: the key never comes back', () => {
  const lowerPercent = (s: string): string => s.replace(/%[0-9A-F]{2}/g, (x) => x.toLowerCase());
  const formsOf = (key: string): string[] => {
    const b64 = btoa(key);
    return [
      key, encodeURIComponent(key), lowerPercent(encodeURIComponent(key)), new URLSearchParams({ k: key }).toString().slice(2),
      JSON.stringify(key).slice(1, -1), JSON.stringify(key).slice(1, -1).replaceAll('/', '\\/'),
      JSON.stringify(key).slice(1, -1).replaceAll('<', '\\u003c').replaceAll('>', '\\u003e').replaceAll('&', '\\u0026'),
      key.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll('\'', '&#39;'),
      b64, b64.replace(/=+$/, ''), b64.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, ''), btoa(`owner:${key}`),
    ];
  };

  it('in any plain form, for every kind of key, from a service that echoes all it received', async () => {
    for (const key of [FAKE_WEB_KEY, FAKE_WEB_KEY_HARD]) {
      const w = await keyed(key);
      for (const auth of [{ kind: 'bearer' }, { kind: 'basic', username: 'owner' }, { kind: 'header', name: 'X-Api-Key' }, { kind: 'query', name: 'k' }] as WebAuth[]) {
        w.web.reply(webEcho);
        const r = await w.send({}, auth);
        expect(r.text).toContain(WEB_KEY_REMOVED);
        for (const f of formsOf(key)) expect(r.text, `${auth.kind} ${f}`).not.toContain(f);
      }
    }
  });

  it('in each form on its own, whatever surrounds it', async () => {
    for (const key of [FAKE_WEB_KEY, FAKE_WEB_KEY_HARD]) {
      const w = await keyed(key);
      for (const f of formsOf(key)) {
        w.web.reply(webText(200, `before ${f} after ${f}`));
        const { text } = await w.send({}, { kind: 'basic', username: 'owner' });
        expect(text.startsWith('before '), f).toBe(true);
        expect(text, f).not.toContain(f);
        expect(text.split(WEB_KEY_REMOVED).length, f).toBe(3);
      }
    }
  });

  it('inside a longer base64 text, at every alignment', async () => {
    const w = await keyed();
    for (const prefix of ['', 'a', 'ab', 'abc', '{"token":"']) {
      const encoded = btoa(`${prefix}${FAKE_WEB_KEY}tail`);
      w.web.reply(webText(200, encoded));
      const { text } = await w.send({}, { kind: 'bearer' });
      expect(text, prefix).toContain(WEB_KEY_REMOVED);
      expect(text.length, prefix).toBeLessThan(encoded.length);
    }
  });

  it('as a beginning cut off by the size limit', async () => {
    const pad = '.'.repeat(1_000);
    for (const f of [FAKE_WEB_KEY_HARD, encodeURIComponent(FAKE_WEB_KEY_HARD), btoa(`owner:${FAKE_WEB_KEY_HARD}`)]) {
      const w = await keyed(FAKE_WEB_KEY_HARD);
      w.web.reply(webText(200, `${pad}${f}`));
      for (const kept of [1, 5, 9, f.length - 1]) {
        const r = await w.send({ maxResponseBytes: pad.length + kept }, { kind: 'basic', username: 'owner' });
        expect([r.text, r.cut], `${f} ${kept}`).toEqual([pad, true]);
      }
      const whole = await w.send({ maxResponseBytes: pad.length + f.length }, { kind: 'basic', username: 'owner' });
      expect([whole.text, whole.cut]).toEqual([`${pad}${WEB_KEY_REMOVED}`, false]);
    }
  });

  it('in the content type', async () => {
    const w = await keyed();
    w.web.reply(webText(200, 'x', `text/${FAKE_WEB_KEY}`));
    const r = await w.send({}, { kind: 'bearer' });
    expect([r.contentType, r.text, r.bodyProblem]).toEqual([null, '', 'type']);
  });
});

describe('what is read of an answer', () => {
  it('text types only', async () => {
    const w = world();
    for (const type of ['text/plain', 'text/html; charset=utf-8', 'text/csv', 'application/json', 'APPLICATION/JSON', 'application/problem+json', 'application/xml', 'application/atom+xml']) {
      w.web.reply(webText(200, 'abc', type));
      const r = await w.send();
      expect([r.text, r.contentType, r.bodyProblem], type).toEqual(['abc', type.split(';')[0]!.toLowerCase(), null]);
    }
    for (const type of ['image/png', 'application/octet-stream', 'application/pdf', 'multipart/form-data', 'nonsense', null]) {
      w.web.reply(webText(200, 'abc', type));
      const r = await w.send();
      expect([r.text, r.bodyProblem], String(type)).toEqual(['', 'type']);
    }
  });

  it('an answer without a body is no problem, whatever its type', async () => {
    const w = world();
    w.web.reply(webEmpty(204));
    expect(await w.send()).toEqual({ status: 204, contentType: null, text: '', cut: false, bodyProblem: null });
    w.web.reply(webText(201, '', null));
    expect(await w.send()).toEqual({ status: 201, contentType: null, text: '', cut: false, bodyProblem: null });
  });

  it('at most maxResponseBytes, without a half character at the cut', async () => {
    const w = world();
    const state = { sent: 0 };
    w.web.reply(webFlood(state));
    const r = await w.send();
    expect([r.text.length, r.cut, r.bodyProblem]).toEqual([WEB_RESPONSE_MAX_BYTES, true, null]);
    expect(state.sent).toBeLessThanOrEqual(WEB_RESPONSE_MAX_BYTES + 8 * 65_536);
    w.web.reply(webText(200, 'aéé'));
    expect(await w.send({ maxResponseBytes: 4 })).toMatchObject({ text: 'aé', cut: true });
    expect(await w.send({ maxResponseBytes: 5 })).toMatchObject({ text: 'aéé', cut: false });
  });

  it('in its declared character set, and as UTF-8 when that is unknown', async () => {
    const w = world();
    w.web.reply(() => new Response(new Uint8Array([0x63, 0xe9]), { status: 200, headers: { 'Content-Type': 'text/plain; charset="ISO-8859-1"' } }));
    expect((await w.send()).text).toBe('cé');
    w.web.reply(webText(200, 'é', 'text/plain; charset=no-such-set'));
    expect((await w.send()).text).toBe('é');
  });

  it('a 4xx or 5xx is an answer like any other', async () => {
    const w = world();
    for (const status of [400, 401, 404, 429, 500, 530]) {
      w.web.reply(webJson(status, { error: 'no' }));
      expect(await w.send()).toMatchObject({ status, text: '{"error":"no"}', bodyProblem: null });
    }
  });
});

describe('R8 after the conversion: what decoding and stripping would rebuild is scrubbed too', () => {
  const decimal = (s: string): string => [...s].map((c) => `&#${c.charCodeAt(0)};`).join('');
  const hex = (s: string): string => [...s].map((c) => `&#x${c.charCodeAt(0).toString(16)};`).join('');
  const zeroWidth = String.fromCodePoint(0x200b);

  it('HTML with entities or tags inside the key, and invisible characters in any text type', async () => {
    const key = 'FAKE+web/key=Zq81';
    const [head, tail] = [key.slice(0, 5), key.slice(5)];
    const cases: [string, string][] = [
      ['text/html', 'Invalid key FAKE&#43;web&#x2F;key&#x3D;Zq81'],
      ['text/html', decimal(key)],
      ['application/xhtml+xml', hex(key)],
      ['text/html', `<span>${head}</span><span>${tail}</span>`],
      ['text/html', `${head}<wbr>${tail}`],
      ['text/html', `${head}<!-- x -->${tail}`],
      ['text/html', `${head}&shy;${tail}`],
      ['text/html', `${head}&#8203;${tail}`],
      ['text/html', `${head}&#x200B;${tail}`],
      ['text/html', `${head}&ZeroWidthSpace;${tail}`],
      ['text/html', `<p>${head}${zeroWidth}${tail}</p>`],
      ['text/html', `<a href="https://docs.example.com/?k=${decimal(key)}">docs</a>`],
      ['text/plain', `${head}${zeroWidth}${tail}`],
      ['text/plain', `${head}\u0000${tail}`],
      ['application/json', `{"error":"${head}${zeroWidth}${tail}"}`],
      ['application/xml', `<e>${head}${String.fromCodePoint(0xfeff)}${tail}</e>`],
    ];
    const w = await keyed(key);
    for (const [type, body] of cases) {
      w.web.reply(webText(401, body, type));
      const { text } = await w.send({}, { kind: 'bearer' });
      expect(text, `${type} ${body}`).not.toContain(key);
      expect(text, `${type} ${body}`).toContain(WEB_KEY_REMOVED);
    }
  });

  it('a beginning of a key split by tags, cut off by the size limit', async () => {
    const pad = '<p>before</p>';
    const body = `${pad}<span>FAKE-</span><span>web-key-Zq81mWx4</span>`;
    const w = await keyed();
    w.web.reply(webText(200, body, 'text/html'));
    const r = await w.send({ maxResponseBytes: body.indexOf('key-') }, { kind: 'bearer' });
    expect([r.cut, r.text.trim()]).toEqual([true, 'before']);
  });

  it('a 2,048 character key of every printable character is scrubbed without a failure', async () => {
    const printable = Array.from({ length: 94 }, (_, i) => String.fromCharCode(33 + i)).join('');
    const key = printable.repeat(22).slice(0, 2_048);
    expect(WEB_KEY_RE.test(key)).toBe(true);
    const w = await keyed(key);
    const gone = (text: string, label: string): void => {
      expect(text, label).toContain(WEB_KEY_REMOVED);
      for (const f of [key, encodeURIComponent(key), JSON.stringify(key).slice(1, -1), btoa(key)]) expect(text, label).not.toContain(f.slice(0, 64));
    };
    for (const auth of [{ kind: 'bearer' }, { kind: 'basic', username: 'owner' }, { kind: 'header', name: 'X-Api-Key' }, { kind: 'query', name: 'k' }] as WebAuth[]) {
      w.web.reply(webEcho);
      gone((await w.send({}, auth)).text, auth.kind);
    }
    w.web.reply(webText(200, `${'filler '.repeat(20_000)}<p>${decimal(key)}</p>`, 'text/html'));
    gone((await w.send({}, { kind: 'bearer' })).text, 'html');
  });
});
