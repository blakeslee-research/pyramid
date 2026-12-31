// A web tool's key and the values Claude passes stay where they belong (S4; R7, R8, R11, SEC-48). The real Worker entry, owner
// panel, settings store, BridgeState Durable Object, MCP handler, run path and web egress; only the service is a fake, and a
// hostile one: it echoes what it receives, fails with errors that quote the request, redirects with the key in the address.
// Across successful, failed and refused calls, EVERYTHING the system emits or keeps is searched, each plant in its raw,
// base64, base64url and percent-encoded forms:
//   the key       in no tool answer, log line, audit row, Durable Object row (only sealed) or panel page
//   the values    in no log line, audit row, Durable Object row or panel page (an answer may hold what the service echoed,
//                 and the test button's page shows what the owner typed, so those are not searched for values)
import { runInDurableObject } from 'cloudflare:test';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { STATE_OBJECT_NAME } from '../../src/core/state';
import type { BridgeState } from '../../src/state/bridge-state';
import {
  addWebTool, captureConsole, connect, E2E_LINK_KEY, installSeam, McpClient, removeSeam, textOf, webTextArg, World,
  type ConsoleCapture, type ToolResult,
} from '../e2e/helpers';
import { FakeWeb, webEcho, webRedirect, type WebReply } from '../fakes/fake-web';
import { formFieldsFor, ownerHtml, unescapeHtml } from '../unit/auth/helpers';

let quiet: ConsoleCapture | null = null;
beforeAll(() => { installSeam(); });
afterAll(() => { removeSeam(); });
afterEach(() => {
  quiet?.restore();
  quiet = null;
});

// ---------------------------------------------------------------------------------------------------------------------
// The plants (invented; no real key or address)

const BEARER_KEY = 'FAKE-web-key-canary-Jr42vQx9';
const QUERY_KEY = 'FAKE-web-key-canary-Mt86hLp3';
const KEYS: readonly string[] = [BEARER_KEY, QUERY_KEY];
const CITY = 'argcanaryCity7731';
const NOTE = 'argcanaryNote5519';
const REFUSED = 'argcanaryRefused2846';
const VALUES: readonly string[] = [CITY, NOTE, REFUSED];

/** The raw value and its base64 (padded and not), base64url and percent-encoded forms, and base64 of it at each byte offset. */
function forms(v: string): string[] {
  const std = btoa(v);
  const url = std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const shifted = [1, 2].map((n) => btoa('x'.repeat(n) + v).slice(4).replace(/=+$/, '').slice(0, -2));
  return [...new Set([v, std, std.replace(/=+$/, ''), url, encodeURIComponent(v), ...shifted])];
}

function expectNoPlant(where: string, text: string, plants: readonly string[]): void {
  for (const p of plants) {
    for (const f of forms(p)) expect(text.includes(f), `${where} holds a form of "${p}"`).toBe(false);
  }
}

/** Every row of every table of the world's Durable Object, as one JSON text (binary values as their text). */
async function dump(w: World): Promise<string> {
  const stub = w.env.STATE.get(w.env.STATE.idFromName(STATE_OBJECT_NAME)) as unknown as DurableObjectStub<BridgeState>;
  return runInDurableObject(stub, (_instance, state) => {
    const names = [...state.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")]
      .map((r) => String(r.name));
    const rows = names.map((n) => [n, [...state.storage.sql.exec(`SELECT * FROM "${n}"`)]]);
    return JSON.stringify(rows, (_k, v: unknown) => (v instanceof ArrayBuffer ? new TextDecoder().decode(v) : v));
  });
}

/** A service (or runtime) failure whose message quotes the whole request. */
const failing: WebReply = (r) => {
  throw new Error(`connection failed: ${r.url.href} ${r.headers.get('Authorization') ?? ''} ${r.body ?? ''}`);
};

describe('a web tool\'s key and argument values', () => {
  it('are in no log line, audit row, storage row or panel page, over successful, failed and refused calls', async () => {
    quiet = captureConsole();
    const w = await World.create({ env: { LINKED_TOKEN_KEY: E2E_LINK_KEY } });
    const web = new FakeWeb();
    w.web = web;
    const c = await connect(w);
    const mcp = new McpClient(w, c.tokens.access_token);

    const read = await addWebTool(c.owner, {
      name: 'place_info', description: 'Looks up a place.', url: 'https://api.example.com/v1/places/{city}', auth: 'bearer',
      ...webTextArg('city', 'The city', { maxLength: '40' }),
    }, BEARER_KEY);
    const change = await addWebTool(c.owner, {
      name: 'add_note', description: 'Adds a note.', method: 'POST', url: 'https://tasks.example.org/api/notes', body: '{"text":"{note}"}',
      auth: 'query', authQuery: 'api_key', ...webTextArg('note', 'The note', { maxLength: '40' }),
    }, QUERY_KEY);

    const answers: ToolResult[] = [];
    const run = async (name: string, args: Record<string, unknown>, reply: WebReply): Promise<ToolResult> => {
      web.reply(reply);
      const r = await mcp.call(name, args);
      answers.push(r);
      return r;
    };

    // Successful: the service echoes the address, every header and the body.
    expect((await run('place_info', { city: CITY }, webEcho)).isError).not.toBe(true);
    expect((await run('add_note', { note: NOTE }, webEcho)).isError).not.toBe(true);
    // A refused key, echoed.
    await run('place_info', { city: CITY }, (r) => new Response(r.headers.get('Authorization'), { status: 401, headers: { 'Content-Type': 'text/plain' } }));
    // Failed: no answer, and a redirect carrying both.
    expect((await run('place_info', { city: CITY }, failing)).isError).toBe(true);
    expect((await run('add_note', { note: NOTE }, failing)).isError).toBe(true);
    expect((await run('place_info', { city: CITY }, webRedirect(302, `https://elsewhere.example/?k=${BEARER_KEY}&c=${CITY}`))).isError).toBe(true);
    const sent = web.requests.length;
    expect(sent).toBe(6);
    // The plants did travel: otherwise nothing below would prove anything.
    expect(web.requests[0]!.headers.get('Authorization')).toBe(`Bearer ${BEARER_KEY}`);
    expect(web.requests[1]!.url.searchParams.get('api_key')).toBe(QUERY_KEY);
    expect(web.requests[1]!.body).toContain(NOTE);
    // Refused before sending: too long, and a path value that would leave its place.
    expect((await run('place_info', { city: `${REFUSED}${'x'.repeat(60)}` }, webEcho)).isError).toBe(true);
    expect((await run('place_info', { city: `${REFUSED}/..` }, webEcho)).isError).toBe(true);
    expect(web.requests).toHaveLength(sent);

    // The owner's test button, against the echoing service.
    web.reply(webEcho);
    const editor = await ownerHtml(c.owner.browser, `/owner/web-tool?id=${read.id}`);
    const tested = await c.owner.browser.postForm('/owner/web-tools/test', {
      ...formFieldsFor(editor, '/owner/web-tools/test'), 'test.city': CITY,
    });
    expect(tested.status).toBe(200);
    expectNoPlant('the test result page', unescapeHtml(await tested.text()), KEYS);
    expect(web.requests).toHaveLength(sent + 1);

    for (const [i, a] of answers.entries()) expectNoPlant(`tool answer ${i}`, textOf(a), KEYS);

    const rows = await w.state().listAudit(200);
    expect(rows.filter((r) => r.tool.startsWith('web/'))).toHaveLength(9);
    expectNoPlant('the audit rows', JSON.stringify(rows), [...KEYS, ...VALUES]);
    // Newest first: the owner's test run (marked as such), then Claude's successful call.
    expect(rows.filter((r) => r.tool === 'web/place_info' && r.decision === 'http_200').map((r) => r.targets))
      .toEqual([['api.example.com', `city:${CITY.length}`, 'owner-test'], ['api.example.com', `city:${CITY.length}`]]);

    const pages = [
      '/owner', '/owner/web-tools', '/owner/web-tool?new=1', `/owner/web-tool?id=${read.id}`, `/owner/web-tool?id=${change.id}`,
      '/owner/activity', '/owner/changes', '/owner/tools', '/owner/security',
    ];
    for (const path of pages) {
      expectNoPlant(path, unescapeHtml(await ownerHtml(c.owner.browser, path)), [...KEYS, ...VALUES]);
    }
    expectNoPlant('the check pages', [read.plan.html, change.plan.html].map(unescapeHtml).join('\n'), KEYS);

    expectNoPlant('the Durable Object', await dump(w), [...KEYS, ...VALUES]);

    const lines = quiet.lines.join('\n');
    expect(lines).toContain('web_tool');
    expectNoPlant('the log', lines, [...KEYS, ...VALUES]);
  });
});
