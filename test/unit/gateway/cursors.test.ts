// src/gateway/cursors.ts (D6b; GATEWAY-DESIGN §9.5; plan §3): SEC-89. `p2.` cursors are random Durable Object handles bound
// to grant, tool and query hash (tool + input without the paging options + the sorted target set); another grant, tool,
// query or target set, an expired or unknown handle, and a malformed stored state all read as invalid_input{field:
// 'cursor'}, without telling the cases apart; taking does not consume. FakeState for the cases, the real object once.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import type { BridgeStateApi } from '../../../src/core/state';
import { cursorGrant, cursorQueryHash, putCursor, takeCursor } from '../../../src/gateway/cursors';
import type { CursorPart } from '../../../src/gateway/fanout';
import { FakeClock, FakeState } from '../../fakes/fake-state';
import { makeReal } from '../state/helpers';

const PARTS: Record<string, CursorPart> = {
  m365: { pos: 'p1.eyJrIjoiZ3JhcGgifQ', skip: 3, done: false, lastError: 'upstream_unavailable' },
  icloud: { pos: null, skip: 0, done: true },
};
const P2 = /^p2\.[A-Za-z0-9_-]{22}$/;

async function rejected(p: Promise<unknown>): Promise<BridgeError> {
  const e = await p.then(() => { throw new Error('expected a rejection'); }, (x: unknown) => x);
  expect(e).toBeInstanceOf(BridgeError);
  return e as BridgeError;
}
const expectBadCursor = async (p: Promise<unknown>): Promise<void> => {
  const e = await rejected(p);
  expect({ code: e.code, detail: e.detail }).toEqual({ code: 'invalid_input', detail: { field: 'cursor' } });
};

describe('cursorGrant', () => {
  it('the scope\'s grant id, or g:none', () => {
    expect(cursorGrant('AbCdEfGhIjKlMnOp')).toBe('AbCdEfGhIjKlMnOp');
    expect(cursorGrant(null)).toBe('g:none');
    expect(cursorGrant(undefined)).toBe('g:none');
    expect(cursorGrant('')).toBe('g:none');
  });
});

describe('cursorQueryHash', () => {
  it('16 hex; independent of key order, the paging options and the target order', async () => {
    const a = await cursorQueryHash('mail_search', { query: 'x', folder: 'inbox', accounts: ['icloud', 'm365'] }, ['m365', 'icloud']);
    expect(a).toMatch(/^[0-9a-f]{16}$/);
    expect(await cursorQueryHash('mail_search', { accounts: ['icloud', 'm365'], folder: 'inbox', query: 'x', cursor: 'p2.x', limit: 5, includeSnippets: true, maxChars: 9 },
      ['icloud', 'm365'])).toBe(a);
  });

  it('changes with the tool, any other input field, or the target set', async () => {
    const a = await cursorQueryHash('mail_search', { query: 'x' }, ['icloud']);
    expect(await cursorQueryHash('contacts_search', { query: 'x' }, ['icloud'])).not.toBe(a);
    expect(await cursorQueryHash('mail_search', { query: 'y' }, ['icloud'])).not.toBe(a);
    expect(await cursorQueryHash('mail_search', { query: 'x', unreadOnly: true }, ['icloud'])).not.toBe(a);
    expect(await cursorQueryHash('mail_search', { query: 'x' }, ['icloud', 'm365'])).not.toBe(a);
    expect(await cursorQueryHash('mail_search', { query: 'x' }, ['m365'])).not.toBe(a);
  });
});

describe('putCursor / takeCursor (FakeState)', () => {
  it('stores {v:2, tool, parts} as JSON text and returns p2.<handle>; taking gives the parts back, again and again', async () => {
    const state = new FakeState();
    const q = await cursorQueryHash('mail_search', { query: 'x' }, ['icloud', 'm365']);
    const c = await putCursor(state, 'g:none', 'mail_search', q, PARTS);
    expect(c).toMatch(P2);
    const row = state.cursors.get(c.slice(3))!;
    expect(row).toMatchObject({ grant: 'g:none', tool: 'mail_search', qhash: q });
    expect(JSON.parse(row.state)).toEqual({ v: 2, tool: 'mail_search', parts: PARTS });
    expect(Object.keys(JSON.parse(row.state).parts)).toEqual(['icloud', 'm365']);
    expect(await takeCursor(state, 'g:none', 'mail_search', q, c)).toEqual(PARTS);
    expect(await takeCursor(state, 'g:none', 'mail_search', q, c, ['m365', 'icloud'])).toEqual(PARTS);   // not consumed
  });

  it('another grant, tool, query or target set is invalid_input{cursor} (the cases are not told apart)', async () => {
    const state = new FakeState();
    const c = await putCursor(state, 'GrantAAAAAAAAAAA', 'mail_search', 'q1', PARTS);
    await expectBadCursor(takeCursor(state, 'GrantBBBBBBBBBBB', 'mail_search', 'q1', c));
    await expectBadCursor(takeCursor(state, 'g:none', 'mail_search', 'q1', c));
    await expectBadCursor(takeCursor(state, 'GrantAAAAAAAAAAA', 'contacts_search', 'q1', c));
    await expectBadCursor(takeCursor(state, 'GrantAAAAAAAAAAA', 'mail_search', 'q2', c));
    await expectBadCursor(takeCursor(state, 'GrantAAAAAAAAAAA', 'mail_search', 'q1', c, ['icloud']));
    await expectBadCursor(takeCursor(state, 'GrantAAAAAAAAAAA', 'mail_search', 'q1', c, ['icloud', 'm365', 'gmail']));
    expect(await takeCursor(state, 'GrantAAAAAAAAAAA', 'mail_search', 'q1', c)).toEqual(PARTS);
  });

  it('an expired handle is invalid_input{cursor}', async () => {
    const clock = new FakeClock();
    const state = new FakeState({ now: clock.now });
    const c = await putCursor(state, 'g:none', 't', 'q', PARTS);
    clock.advance(3_600_000);
    await expectBadCursor(takeCursor(state, 'g:none', 't', 'q', c));
  });

  it('a malformed cursor never reaches the state', async () => {
    const state = new FakeState();
    for (const bad of ['', 'p2.', 'p2.short', `p2.${'A'.repeat(23)}`, `p1.${'A'.repeat(22)}`, `P2.${'A'.repeat(22)}`, `p2.${'A'.repeat(21)}=`, ` p2.${'A'.repeat(22)}`]) {
      await expectBadCursor(takeCursor(state, 'g:none', 't', 'q', bad));
    }
    await expectBadCursor(takeCursor(state, 'g:none', 't', 'q', 5 as unknown as string));
    expect(state.callCount('cursorTake')).toBe(0);
    await expectBadCursor(takeCursor(state, 'g:none', 't', 'q', `p2.${'A'.repeat(22)}`));   // well-formed, unknown
    expect(state.callCount('cursorTake')).toBe(1);
  });

  it('a stored state not exactly of the documented shape is invalid_input{cursor}', async () => {
    const state = new FakeState();
    const good = { v: 2, tool: 't', parts: { icloud: { pos: null, skip: 0, done: false } } };
    const variants: unknown[] = [
      'not json', 'null', '[]', JSON.stringify({ ...good, v: 1 }), JSON.stringify({ ...good, tool: 'other' }), JSON.stringify({ ...good, extra: 1 }),
      JSON.stringify({ v: 2, tool: 't' }), JSON.stringify({ ...good, parts: {} }), JSON.stringify({ ...good, parts: [] }),
      JSON.stringify({ ...good, parts: { ICLOUD: { pos: null, skip: 0, done: false } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 0 } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 0, done: false, x: 1 } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 1.5, done: false } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: '', skip: 0, done: false } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: 'x'.repeat(4097), skip: 0, done: false } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 0, done: 'no' } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 0, done: false, lastError: 'nope' } } }),
      JSON.stringify({ ...good, parts: { icloud: { pos: null, skip: 0, done: false, lastError: 'toString' } } }),
    ];
    for (const s of variants) {
      const h = await state.cursorPut('g:none', 't', 'q', s as string);
      await expectBadCursor(takeCursor(state, 'g:none', 't', 'q', `p2.${h}`));
    }
    const h = await state.cursorPut('g:none', 't', 'q', JSON.stringify(good));
    expect(await takeCursor(state, 'g:none', 't', 'q', `p2.${h}`)).toEqual(good.parts);
  });

  it('putCursor refuses parts the fan-out never makes (internal), before any storage call', async () => {
    const state = new FakeState();
    for (const parts of [{}, { icloud: { pos: 'x'.repeat(4097), skip: 0, done: false } }, { icloud: { pos: null, skip: -1, done: false } }, { 'Bad Id': { pos: null, skip: 0, done: true } }]) {
      const e = await rejected(putCursor(state, 'g:none', 't', 'q', parts as Record<string, CursorPart>));
      expect(e.code).toBe('internal');
    }
    expect(state.callCount('cursorPut')).toBe(0);
  });

  it('a state object without the methods (deploy skew) is internal{state_method_missing}', async () => {
    const old = {} as unknown as BridgeStateApi;
    expect((await rejected(putCursor(old, 'g:none', 't', 'q', PARTS))).detail).toEqual({ reason: 'state_method_missing' });
    expect((await rejected(takeCursor(old, 'g:none', 't', 'q', `p2.${'A'.repeat(22)}`))).detail).toEqual({ reason: 'state_method_missing' });
  });
});

describe('putCursor / takeCursor (the real Durable Object)', () => {
  it('round trip, binding and non-consuming reads', async () => {
    const s = await makeReal();
    const c = await putCursor(s.state, 'AbCdEfGhIjKlMnOp', 'calendar_list_events', 'q', PARTS);
    expect(c).toMatch(P2);
    expect(await takeCursor(s.state, 'AbCdEfGhIjKlMnOp', 'calendar_list_events', 'q', c)).toEqual(PARTS);
    expect(await takeCursor(s.state, 'AbCdEfGhIjKlMnOp', 'calendar_list_events', 'q', c)).toEqual(PARTS);
    await expectBadCursor(takeCursor(s.state, 'g:none', 'calendar_list_events', 'q', c));
    s.clock.advance(3_600_000);
    await expectBadCursor(takeCursor(s.state, 'AbCdEfGhIjKlMnOp', 'calendar_list_events', 'q', c));
  });
});
