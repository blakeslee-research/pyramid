// Workerd smoke tests (DESIGN §10.1, §13 M0): every pinned library imports and does one trivial
// operation inside workerd; cloudflare:sockets imports; the Worker entry loads and fails closed.
import { describe, expect, it } from 'vitest';
import { env, exports } from 'cloudflare:workers';
import { connect } from 'cloudflare:sockets';
import { createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import { OAuthProvider, getOAuthApi } from '@cloudflare/workers-oauth-provider';
import { generateAuthenticationOptions, generateRegistrationOptions } from '@simplewebauthn/server';
import PostalMime from 'postal-mime';
import ICAL from 'ical.js';
import { XMLParser } from 'fast-xml-parser';
import { convert } from 'html-to-text';
import { z } from 'zod';
import worker, { BridgeState } from '../../../src/index';
import { htmlToSafeText } from '../../../src/core/content';
import type { Env } from '../../../src/core/env';

describe('workerd runtime', () => {
  it('has Buffer (nodejs_compat)', () => {
    expect(Buffer.from('hi').toString('base64')).toBe('aGk=');
  });

  it('imports cloudflare:sockets', () => {
    expect(typeof connect).toBe('function');
  });

  it('runs in Vitest test mode (app.ts seams are active)', () => {
    expect((import.meta as { env?: { MODE?: string } }).env?.MODE).toBe('test');
  });

  it('provides the configured bindings', () => {
    const e = env as Env;
    expect(e.PUBLIC_HOSTNAME).toBe('bridge.test');
    expect(typeof e.OAUTH_KV.get).toBe('function');
    expect(typeof e.STATE.idFromName).toBe('function');
  });

  it('no REPLACE_ME placeholder shipped in wrangler.jsonc reaches the test env (vitest.config.ts sets the test identity)', () => {
    const e = env as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(e)) expect(v, k).not.toBe('REPLACE_ME');
    expect(e.MAIL_ADDRESS).toBe('owner@icloud.com');
    expect(e.DAV_USERNAME).toBe('owner@example.com');
    expect(e.OUTBOUND_ALLOWLIST).toBe('owner@icloud.com,friend@example.org');
  });
});

describe('pinned libraries', () => {
  it('zod validates', () => {
    expect(z.object({ a: z.string() }).strict().safeParse({ a: 'x' }).success).toBe(true);
  });

  it('@modelcontextprotocol/server serves a stateless legacy initialize', async () => {
    const handler = createMcpHandler(
      () => {
        const server = new McpServer({ name: 'smoke', version: '0.0.0' }, { capabilities: { tools: {} } });
        server.registerTool('ping', { title: 'Ping', description: 'Ping', inputSchema: z.object({}) }, async () => ({
          content: [{ type: 'text', text: 'pong' }],
        }));
        return server;
      },
      { legacy: 'stateless', responseMode: 'json' },
    );
    const res = await handler.fetch(new Request('https://bridge.test/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'initialize',
        params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke-client', version: '0' } },
      }),
    }));
    expect(res.status).toBe(200);
    const raw = await res.text();
    const json = res.headers.get('content-type')?.includes('text/event-stream')
      ? raw.split('\n').find((l) => l.startsWith('data:'))?.slice(5) ?? ''
      : raw;
    const msg = JSON.parse(json) as { result?: { serverInfo?: { name?: string } } };
    expect(msg.result?.serverInfo?.name).toBe('smoke');
  });

  it('@cloudflare/workers-oauth-provider serves metadata without a registration endpoint', async () => {
    const e = env as Env;
    const options = {
      apiRoute: '/mcp',
      apiHandler: { fetch: async () => new Response('api') },
      defaultHandler: { fetch: async () => new Response('default') },
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/token',
      scopesSupported: ['mcp', 'offline_access'],
      resourceMetadata: { resource: 'https://bridge.test/mcp', authorization_servers: ['https://bridge.test'] },
    };
    const provider = new OAuthProvider<Env>(options);
    const ctx = createExecutionContext();
    const res = await provider.fetch(new Request('https://bridge.test/.well-known/oauth-authorization-server'), e, ctx);
    await waitOnExecutionContext(ctx);
    expect(res.status).toBe(200);
    const meta = (await res.json()) as Record<string, unknown>;
    expect(meta.token_endpoint).toBe('https://bridge.test/token');
    expect(meta.registration_endpoint).toBeUndefined();
    expect(typeof getOAuthApi(options, e).createClient).toBe('function');
  });

  it('@simplewebauthn/server generates options', async () => {
    const reg = await generateRegistrationOptions({
      rpName: 'bridge', rpID: 'bridge.test', userName: 'owner', userID: new Uint8Array(32), attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    expect(reg.challenge.length).toBeGreaterThan(20);
    expect(reg.rp.id).toBe('bridge.test');
    const auth = await generateAuthenticationOptions({ rpID: 'bridge.test', userVerification: 'required' });
    expect(auth.challenge.length).toBeGreaterThan(20);
  });

  it('postal-mime parses a message', async () => {
    const raw = 'From: a@example.org\r\nTo: b@example.org\r\nSubject: =?UTF-8?B?SMOpbGxv?=\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nbody\r\n';
    const email = await PostalMime.parse(raw, { attachmentEncoding: 'arraybuffer', maxNestingDepth: 20, maxPartCount: 500 });
    expect(email.subject).toBe('Héllo');
    expect(email.text?.trim()).toBe('body');
  });

  it('ical.js parses an event and relates recurrence helpers', () => {
    const ics = [
      'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//smoke//EN', 'BEGIN:VEVENT', 'UID:1', 'DTSTAMP:20261101T000000Z',
      'DTSTART:20261102T090000Z', 'DTEND:20261102T100000Z', 'RRULE:FREQ=DAILY;COUNT=2', 'SUMMARY:Hi', 'END:VEVENT', 'END:VCALENDAR',
    ].join('\r\n');
    const comp = new ICAL.Component(ICAL.parse(ics));
    const vevent = comp.getFirstSubcomponent('vevent');
    expect(vevent).not.toBeNull();
    const event = new ICAL.Event(vevent!);
    expect(event.summary).toBe('Hi');
    expect(typeof event.relateException).toBe('function');
    const it2 = event.iterator();
    it2.next();
    const second = it2.next();
    expect(second?.toString()).toBe('2026-11-03T09:00:00Z');
    expect(event.getOccurrenceDetails(second!).startDate.toString()).toBe('2026-11-03T09:00:00Z');
  });

  it('fast-xml-parser parses with the §6.11 options', () => {
    const parser = new XMLParser({ preserveOrder: true, ignoreAttributes: false, processEntities: false, maxNestedTags: 64 });
    const out = parser.parse('<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a/</d:href></d:response></d:multistatus>') as unknown[];
    expect(Array.isArray(out)).toBe(true);
    expect(JSON.stringify(out)).toContain('/a/');
  });

  it('html-to-text converts, and the hidden-element formatter (U-11) drops hidden content', () => {
    expect(convert('<p>Hello <b>world</b></p>', { wordwrap: false })).toBe('Hello world');
    const html = '<div>Visible <a href="https://example.org/x">link</a></div>'
      + '<div style="display : none">HIDDEN1</div><span hidden>HIDDEN2</span><p aria-hidden="true">HIDDEN3</p>'
      + '<p style="color:red">Red</p><!-- HIDDEN4 --><img src="https://tracker.example/p.gif"><script>HIDDEN5</script>';
    const r = htmlToSafeText(html, 10_000);
    expect(r.text).toContain('Visible link [https://example.org/x]');
    expect(r.text).toContain('Red');
    expect(r.text).not.toMatch(/HIDDEN|tracker/);
  });
});

describe('Worker entry', () => {
  it('loads with the expected exports', () => {
    expect(typeof worker.fetch).toBe('function');
    expect(typeof worker.scheduled).toBe('function');
    expect(typeof BridgeState).toBe('function');
  });

  it('redirects an unauthenticated owner request to the login page with base headers and a correlation id', async () => {
    const res = await exports.default.fetch(new Request('https://bridge.test/owner', { redirect: 'manual' }));
    expect(res.status).toBe(303);
    const location = res.headers.get('Location');
    expect(location).not.toBeNull();
    expect(new URL(location!, 'https://bridge.test/owner').pathname.endsWith('/owner/login')).toBe(true);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(res.headers.get('X-Correlation-Id')).toMatch(/^[A-Za-z0-9_-]{12}$/);
  });
});
