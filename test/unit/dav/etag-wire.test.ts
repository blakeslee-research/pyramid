// D4c-0a: entity tags on the wire through DavClient and the REAL egress pin. Tags read from a GET or PUT response
// come back in strong form; every If-Match is sent in strong form; If-Match `*` is refused before any request;
// If-None-Match: * on create is unchanged; values that are not well-formed tags stay verbatim, as before.
import { describe, expect, it } from 'vitest';
import { secretFingerprint } from '../../../src/core/secrets';
import { BridgeError } from '../../../src/core/errors';
import { DavClient } from '../../../src/protocols/dav/client';
import { davCircuitPort, LEGACY_ACCOUNT } from '../../../src/gateway/account-state';
import { FakeDav, type FakeEtagStyle } from '../../fakes/fake-dav';
import { createTestDeps, TEST_PASSWORD, type TestDeps } from '../../fakes/test-deps';

const CAL = '/123/calendars/home/';
const EV = `${CAL}A.ics`;
const URL_EV = `https://p42-caldav.icloud.com${EV}`;
const ICS = 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n';
const TYPE = 'text/calendar; charset=utf-8';
const E_ACUTE = String.fromCharCode(0xe9);

function setup(style: FakeEtagStyle = 'strong'): { dav: FakeDav; t: TestDeps; c: DavClient } {
  const dav = FakeDav.icloud({ user: 'owner@example.com', password: TEST_PASSWORD, etagStyle: style });
  dav.addCalendar(CAL, { displayname: 'Home' });
  const t = createTestDeps({ dav });
  const c = new DavClient({ egress: t.egress, service: 'caldav', circuit: davCircuitPort(t.deps.state, LEGACY_ACCOUNT, () => secretFingerprint(t.env, 'APPLE_APP_PASSWORD')), log: t.log, sctx: t.sctx });
  return { dav, t, c };
}

async function failure(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BridgeError) return e.detail.reason === undefined ? e.code : `${e.code}:${e.detail.reason}`;
    return `non-bridge:${String(e)}`;
  }
  return 'ok';
}

const ifMatchOf = (dav: FakeDav, method: string): (string | null)[] => dav.requestsFor(method).map((r) => r.headers.get('if-match'));

/** Serves GET (and optionally PUT) of EV with a fixed ETag header value. */
function serveEtag(dav: FakeDav, etag: string, methods: ('GET' | 'PUT')[] = ['GET']): void {
  for (const m of methods) {
    dav.route(m, EV, (_r, d) => {
      if (m === 'PUT') d.putResource(EV, ICS);
      return new Response(m === 'GET' ? ICS : null, { status: m === 'GET' ? 200 : 204, headers: { ETag: etag } });
    });
  }
}

describe('reads: the ETag header in strong form', () => {
  it('get returns "e1" from a W/"e1" header', async () => {
    const { dav, c } = setup('weak-get');
    dav.putResource(EV, ICS);
    expect(await c.get(URL_EV)).toEqual({ body: ICS, etag: '"e1"' });
  });

  it('get returns a strong header unchanged and a missing header as null', async () => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    expect((await c.get(URL_EV)).etag).toBe('"e1"');
    dav.route('GET', EV, () => new Response(ICS, { status: 200 }));
    expect((await c.get(URL_EV)).etag).toBeNull();
  });

  it.each([
    ['unquoted', 'e1'], ['star', '*'], ['lowercase w/', 'w/"e1"'], ['a list', '"a", "b"'], ['weak unquoted', 'W/e1'],
    ['Latin-1 (obs-text)', `"caf${E_ACUTE}"`], ['weak Latin-1', `W/"caf${E_ACUTE}"`],
  ])('a %s header is returned verbatim', async (_n, etag) => {
    const { dav, c } = setup();
    serveEtag(dav, etag);
    expect((await c.get(URL_EV)).etag).toBe(etag);
  });

  it('put returns the response header in strong form (weak-all), and verbatim when not well-formed', async () => {
    const { dav, c } = setup('weak-all');
    expect(await c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' })).toEqual({ etag: '"e1"' });
    expect(await c.put(URL_EV, ICS, TYPE, { ifMatch: '"e1"' })).toEqual({ etag: '"e2"' });
    serveEtag(dav, 'e3', ['PUT']);
    expect(await c.put(URL_EV, ICS, TYPE, { ifMatch: '"e2"' })).toEqual({ etag: 'e3' });
  });

  it('put with no ETag header returns null', async () => {
    const { dav, c } = setup('weak-all');
    dav.omitPutEtag = true;
    expect(await c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' })).toEqual({ etag: null });
  });
});

describe('writes: If-Match in strong form', () => {
  it('put and delete with W/"e1" send "e1" (and succeed against the strong tag the server holds)', async () => {
    const { dav, c } = setup('weak-get');
    dav.putResource(EV, ICS);
    expect(await c.put(URL_EV, ICS, TYPE, { ifMatch: 'W/"e1"' })).toEqual({ etag: '"e2"' });
    await c.delete(URL_EV, 'W/"e2"');
    expect(ifMatchOf(dav, 'PUT')).toEqual(['"e1"']);
    expect(ifMatchOf(dav, 'DELETE')).toEqual(['"e2"']);
    expect(dav.getResource(EV)).toBeUndefined();
  });

  it('a strong If-Match is sent unchanged', async () => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    await c.put(URL_EV, ICS, TYPE, { ifMatch: '"e1"' });
    await c.delete(URL_EV, '"e2"');
    expect(ifMatchOf(dav, 'PUT')).toEqual(['"e1"']);
    expect(ifMatchOf(dav, 'DELETE')).toEqual(['"e2"']);
  });

  it.each([
    ['unquoted', 'e1'], ['lowercase w/', 'w/"e1"'], ['weak unquoted', 'W/e1'], ['a list', '"e1", "e2"'],
  ])('a %s If-Match is sent verbatim (and the fake refuses it with 412 → conflict)', async (_n, v) => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifMatch: v }))).toBe('conflict');
    expect(await failure(c.delete(URL_EV, v))).toBe('conflict');
    expect(ifMatchOf(dav, 'PUT')).toEqual([v]);
    expect(ifMatchOf(dav, 'DELETE')).toEqual([v]);
  });

  it('weak-only: the strong If-Match gets 412 → conflict; nothing changes', async () => {
    const { dav, c } = setup('weak-only');
    dav.putResource(EV, ICS);
    expect(await failure(c.put(URL_EV, 'changed', TYPE, { ifMatch: 'W/"e1"' }))).toBe('conflict');
    expect(await failure(c.delete(URL_EV, 'W/"e1"'))).toBe('conflict');
    expect(ifMatchOf(dav, 'PUT')).toEqual(['"e1"']);
    expect(ifMatchOf(dav, 'DELETE')).toEqual(['"e1"']);
    expect(dav.getResource(EV)!.body).toBe(ICS);
  });
});

describe('If-Match * is refused before any request', () => {
  it.each(['*', ' * ', '*\t', '  *'])('put and delete with %j → internal, zero requests, no circuit check', async (v) => {
    const { dav, t, c } = setup();
    dav.putResource(EV, ICS);
    expect(await failure(c.put(URL_EV, 'overwrite', TYPE, { ifMatch: v }))).toBe('internal');
    expect(await failure(c.delete(URL_EV, v))).toBe('internal');
    expect(dav.requests).toHaveLength(0);
    expect(t.state.calls).toEqual([]);                            // not even the circuit check ran
    expect(dav.getResource(EV)!.body).toBe(ICS);
  });

  it('a value that only contains * among other characters is not the wildcard (sent, and refused by the server)', async () => {
    const { dav, c } = setup();
    dav.putResource(EV, ICS);
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifMatch: '"*"' }))).toBe('conflict');
    expect(ifMatchOf(dav, 'PUT')).toEqual(['"*"']);
  });

  it('If-None-Match: * on create is unchanged (sent as *, no If-Match)', async () => {
    const { dav, c } = setup('weak-all');
    await c.put(URL_EV, ICS, TYPE, { ifNoneMatch: '*' });
    const put = dav.requestsFor('PUT')[0]!;
    expect(put.headers.get('if-none-match')).toBe('*');
    expect(put.headers.get('if-match')).toBeNull();
  });

  it('empty and non-string If-Match values are still internal before any request', async () => {
    const { dav, c } = setup();
    expect(await failure(c.put(URL_EV, ICS, TYPE, { ifMatch: '' }))).toBe('internal');
    expect(await failure(c.delete(URL_EV, ''))).toBe('internal');
    expect(await failure(c.delete(URL_EV, 7 as unknown as string))).toBe('internal');
    expect(dav.requests).toHaveLength(0);
  });
});
