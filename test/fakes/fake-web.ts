// A fake web service for the owner's web tools (S4): what stands behind the REAL createWebEgress in tests.
//
//   const web = new FakeWeb();                                   // answers 200 {"ok":true}
//   const t = createTestDeps({ web: web.fetch, env: { LINKED_TOKEN_KEY: WEB_LINK_KEY } });
//   await seedWebKey(t.env, t.state, tool, FAKE_WEB_KEY);
//   web.reply(webRedirect(302, 'https://elsewhere.example/'));   // every later request gets this
//   web.requests                                                 // what arrived, in order
//
// Also the definition the web tool tests start from (webToolOf). No real service, key or address: example hosts only.
import type { Env } from '../../src/core/env';
import { sealWebToolKey, webKeyRefOf } from '../../src/core/secrets';
import type { WebTool } from '../../src/settings/web-doc';
import type { FakeState } from './fake-state';

/** A LINKED_TOKEN_KEY that passes the strength rule. */
export const WEB_LINK_KEY = 'web-link-key-3d8f1b6a9c2e7f405b1a8d6c3e9f7a2b';
/** An obviously fake key; it must never appear in a result, an error, a log line or an audit row. */
export const FAKE_WEB_KEY = 'FAKE-web-key-Zq81mWx4';
/** One whose every encoding differs from itself (percent, base64, JSON, HTML). */
export const FAKE_WEB_KEY_HARD = 'FAKE+k/e=y&"q<\'z>\\end';

export interface WebRecorded {
  method: string; url: URL; headers: Headers; body: string | null;
  /** The fetch options the security rules fix. */
  redirect: string | undefined; cache: string | undefined;
}
export type WebReply = (r: WebRecorded) => Response | Promise<Response>;

export class FakeWeb {
  readonly requests: WebRecorded[] = [];
  private answer: WebReply = webJson(200, { ok: true });

  /** What every later request is answered with. */
  reply(r: WebReply): this {
    this.answer = r;
    return this;
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const r: WebRecorded = {
      method: init?.method ?? 'GET', url: new URL(input instanceof Request ? input.url : String(input)), headers: new Headers(init?.headers),
      body: typeof init?.body === 'string' ? init.body : null, redirect: init?.redirect, cache: init?.cache,
    };
    this.requests.push(r);
    return this.answer(r);
  };
}

// ----- answers -----

export function webText(status: number, text: string, type: string | null = 'text/plain; charset=utf-8'): WebReply {
  // A byte body: a string body would make the runtime add a content type of its own.
  return () => new Response(new TextEncoder().encode(text), { status, headers: type === null ? {} : { 'Content-Type': type } });
}

export function webJson(status: number, body: unknown): WebReply {
  return webText(status, JSON.stringify(body), 'application/json');
}

/** Echoes everything it received: the address, every header and the body (as debugging services do). */
export const webEcho: WebReply = (r) => webJson(200, { url: r.url.href, headers: Object.fromEntries(r.headers), body: r.body })(r);

export function webRedirect(status: number, location: string): WebReply {
  return () => new Response(null, { status, headers: { Location: location } });
}

/** An answer without a body and without a content type. */
export function webEmpty(status: number): WebReply {
  return () => new Response(null, { status });
}

/** Never answers. */
export const webStall: WebReply = () => new Promise<Response>(() => undefined);

/** Sends the status, the headers and `head`, then nothing more. */
export function webStallBody(status: number, head: string, type = 'text/plain'): WebReply {
  return () => new Response(new ReadableStream<Uint8Array>({
    start: (c) => c.enqueue(new TextEncoder().encode(head)),
    pull: () => new Promise<void>(() => undefined),
  }), { status, headers: { 'Content-Type': type } });
}

/** Sends the status and `head`, then the connection breaks. */
export function webBreakBody(status: number, head: string, type = 'text/plain'): WebReply {
  return () => {
    let sent = false;
    return new Response(new ReadableStream<Uint8Array>({
      pull: (c) => {
        if (sent) c.error(new Error('connection lost'));
        else c.enqueue(new TextEncoder().encode(head));
        sent = true;
      },
    }), { status, headers: { 'Content-Type': type } });
  };
}

/** Streams `x` for as long as it is read; `state.sent` counts the bytes handed out. */
export function webFlood(state: { sent: number }, type = 'text/plain'): WebReply {
  return () => new Response(new ReadableStream<Uint8Array>({
    pull: (c) => {
      state.sent += 65_536;
      c.enqueue(new Uint8Array(65_536).fill(0x78));
    },
  }), { status: 200, headers: { 'Content-Type': type } });
}

// ----- definitions and keys -----

/** A valid reading tool without a key; `over` replaces members. */
export function webToolOf(over: Partial<WebTool> = {}): WebTool {
  return {
    id: 'w_aaaaaaaaaa', name: 'place_info', description: 'Looks up a place.', enabled: true, effect: 'read', method: 'GET',
    host: 'api.example.com', path: '/v1/places/{city}', query: [{ name: 'units', value: 'metric' }], headers: [], body: null,
    args: [{ key: 'city', description: 'The city', required: true, type: 'text', maxLength: 200, format: 'any' }],
    auth: { kind: 'none' }, keyRef: null, dailyLimit: 100, perMinute: 10, maxChars: 20_000,
    ...over,
  };
}

/** Stores `key` sealed for `tool`, as the panel's apply does, and returns its reference (WebToolDef.keyRef). */
export async function seedWebKey(env: Env, state: FakeState, tool: { id: string; host: string }, key: string = FAKE_WEB_KEY): Promise<string> {
  const owner = { id: tool.id, host: tool.host };
  const name = await webKeyRefOf(owner);
  await state.secretPut(name, await sealWebToolKey(env, key, owner));
  return name;
}
