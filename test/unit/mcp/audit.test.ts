// Audit records (DESIGN §6.13; SEC-48): ids and decisions, never content; written on success, failure and replay.
import { afterEach, describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { encodeMessageId } from '../../../src/core/ids';
import { accountArg } from '../../../src/gateway/category-kit';
import { auditRecord, MAX_TARGET_CHARS, MAX_TARGETS } from '../../../src/mcp/audit';
import { FAKE_IDS } from '../../fakes/fake-services';
import { callTool, enveloped, errorOf, harness, ICLOUD, resetSeam, v2Of } from './helpers';

afterEach(resetSeam);

const CID = 'cid-audit-01';
/** D6b: through the tool layer, writes name their account (Δ5) and ids are second-format (Δ1); the audit rows keep
 *  today's first-format ids (the audit is written over today's input form). */
const CONTACT = v2Of(FAKE_IDS.contact);

describe('auditRecord', () => {
  it('mail_send sent: input ids plus messageIdHeader, decision send', () => {
    const rec = auditRecord('mail_send', { to: ['friend@example.org'], subject: 'Secret plans', body: 'b', replyToId: FAKE_IDS.message }, {
      result: { disposition: 'sent', gate: { decision: 'send', recipients: ['friend@example.org'] }, messageIdHeader: '<AAA@icloud.com>', draftId: null, sentCopySaved: true },
    }, CID);
    expect(rec).toEqual({ cid: CID, tool: 'mail_send', outcome: 'ok', targets: [FAKE_IDS.message, '<AAA@icloud.com>'], decision: 'send' });
  });

  it('mail_send drafted: draftId target, decision draft:<reason>', () => {
    const rec = auditRecord('mail_send', { to: ['x@evil.example'] }, {
      result: { disposition: 'draft', gate: { decision: 'draft', reason: 'not_allowlisted', notAllowlisted: ['x@evil.example'] }, messageIdHeader: '<B@icloud.com>', draftId: FAKE_IDS.draft, sentCopySaved: null },
    }, CID);
    expect(rec.decision).toBe('draft:not_allowlisted');
    expect(rec.targets).toEqual([FAKE_IDS.draft, '<B@icloud.com>']);
    expect(JSON.stringify(rec)).not.toContain('evil.example');
  });

  it('mail_update: all input ids and every newId; no folder name', () => {
    const moved = encodeMessageId('Archive', 5, 9);
    const rec = auditRecord('mail_update', { ids: [FAKE_IDS.message, FAKE_IDS.draft], moveTo: 'Private Stuff' }, {
      result: { results: [{ id: FAKE_IDS.message, ok: true, newId: moved, error: null }, { id: FAKE_IDS.draft, ok: false, newId: null, error: 'stale_id' }] },
    }, CID);
    expect(rec.targets).toEqual([FAKE_IDS.message, FAKE_IDS.draft, moved]);
    expect(rec.decision).toBeNull();
    expect(JSON.stringify(rec)).not.toContain('Private');
  });

  it('mail_update remove: decision remove:<where removed mail went>, ids and newIds as usual; nothing else changes', () => {
    const moved = encodeMessageId('Archive', 5, 9);
    const item = { id: FAKE_IDS.message, ok: true, newId: moved, error: null, removal: 'archived' };
    for (const to of ['archive', 'trash'] as const) {
      const rec = auditRecord('mail_update', { ids: [FAKE_IDS.message], remove: true }, { result: { results: [item], removeTo: to } }, CID);
      expect(rec).toEqual({ cid: CID, tool: 'mail_update', outcome: 'ok', targets: [FAKE_IDS.message, moved], decision: `remove:${to}` });
    }
    // Any other value, no value, another tool, or an error: no decision (every non-remove mail_update records null).
    for (const removeTo of ['Archive', 'junk', '', null, 1, ['archive'], { to: 'trash' }, undefined]) {
      expect(auditRecord('mail_update', { ids: [FAKE_IDS.message] }, { result: { results: [item], removeTo } }, CID).decision, JSON.stringify(removeTo)).toBeNull();
    }
    expect(auditRecord('mail_update', { ids: [FAKE_IDS.message], trash: true }, { result: { results: [item] } }, CID).decision).toBeNull();
    expect(auditRecord('mail_update', { ids: [FAKE_IDS.message] }, { result: { results: [item], gate: { decision: 'send' } } }, CID).decision).toBeNull();
    expect(auditRecord('mail_send', { to: [] }, { result: { removeTo: 'trash' } }, CID).decision).toBeNull();
    expect(auditRecord('mail_update', { ids: [FAKE_IDS.message], remove: true }, { error: new BridgeError('unsupported', { reason: 'folder_role_missing' }) }, CID))
      .toEqual({ cid: CID, tool: 'mail_update', outcome: 'unsupported', targets: [FAKE_IDS.message], decision: null });
  });

  it('calendar writes: eventId, calendarId, backup b<id>, attendee decision', () => {
    const rec = auditRecord('calendar_create_event', { calendarId: FAKE_IDS.calendar, summary: 'Doctor', attendees: [{ email: 'a@b.example' }] }, {
      result: { eventId: FAKE_IDS.event, etag: '"e"', recurrenceId: null, gate: { decision: 'stripped', removed: ['a@b.example'] }, backupId: null },
    }, CID);
    expect(rec.targets).toEqual([FAKE_IDS.calendar, FAKE_IDS.event]);
    expect(rec.decision).toBe('stripped');
    const upd = auditRecord('calendar_update_event', { eventId: FAKE_IDS.event }, {
      result: { eventId: FAKE_IDS.event, etag: null, recurrenceId: null, gate: { decision: 'allow', attendees: ['friend@example.org'] }, backupId: 12 },
    }, CID);
    expect(upd.targets).toEqual([FAKE_IDS.event, 'b12']);
    expect(upd.decision).toBe('allow');
  });

  it('a calendar gate refusal error becomes refused:<reason>; unknown reasons are not copied', () => {
    expect(auditRecord('calendar_delete_event', { eventId: FAKE_IDS.event }, { error: new BridgeError('gate_refused', { reason: 'shared_calendar' }) }, CID))
      .toMatchObject({ outcome: 'gate_refused', decision: 'refused:shared_calendar', targets: [FAKE_IDS.event] });
    expect(auditRecord('calendar_respond', {}, { error: new BridgeError('gate_refused', { reason: 'free text from upstream' }) }, CID).decision).toBe('refused');
  });

  it('failures: outcome is the error code (internal for non-BridgeErrors); no result targets', () => {
    expect(auditRecord('contacts_delete', { id: FAKE_IDS.contact }, { error: new BridgeError('conflict') }, CID))
      .toEqual({ cid: CID, tool: 'contacts_delete', outcome: 'conflict', targets: [FAKE_IDS.contact], decision: null });
    expect(auditRecord('contacts_delete', { id: FAKE_IDS.contact }, { error: new Error('boom') }, CID).outcome).toBe('internal');
  });

  it('only well-formed ids are recorded (invalid or hostile input is dropped), deduplicated, ≤ 50', () => {
    const rec = auditRecord('mail_update', { ids: ['not-an-id', 'friend@example.org', FAKE_IDS.message, FAKE_IDS.message] }, { error: new BridgeError('invalid_input') }, CID);
    expect(rec.targets).toEqual([FAKE_IDS.message]);
    const many = Array.from({ length: 60 }, (_, i) => encodeMessageId('INBOX', 1, i + 1));
    expect(auditRecord('mail_update', { ids: many }, { result: { results: [] } }, CID).targets).toHaveLength(50);
    expect(auditRecord('mail_update', 'garbage', { error: new BridgeError('invalid_input') }, CID).targets).toEqual([]);
  });

  it('contacts upsert: input id and result id plus backup', () => {
    const rec = auditRecord('contacts_upsert', { id: FAKE_IDS.contact, etag: '"c"', fields: { fullName: 'Ada', emails: [{ value: 'ada@example.org' }] } }, {
      result: { id: FAKE_IDS.contact, etag: '"d"', created: false, backupId: 4 },
    }, CID);
    expect(rec.targets).toEqual([FAKE_IDS.contact, 'b4']);
    expect(JSON.stringify(rec)).not.toMatch(/Ada|ada@/);
  });
});

describe('audit through the tool layer', () => {
  const send = { ...ICLOUD, to: ['friend@example.org'], subject: 'Quarterly numbers', body: 'see attached' };

  it('success is audited once with ids and decision only', async () => {
    const h = harness();
    enveloped(await callTool(h, 'mail_send', send));
    expect(h.state.audit).toHaveLength(1);
    const a = h.state.audit[0]!;
    expect(a).toMatchObject({ cid: h.scope.correlationId, tool: 'mail_send', outcome: 'ok', decision: 'send' });
    expect(JSON.stringify(a)).not.toMatch(/friend@|Quarterly|attached/);
  });

  it('failure is audited with the error code', async () => {
    const h = harness();
    h.fake.contacts.impl.delete = async () => { throw new BridgeError('daily_cap_reached'); };
    errorOf(await callTool(h, 'contacts_delete', { ...ICLOUD, id: CONTACT, etag: '"c1"' }));
    expect(h.state.audit.map((a) => [a.tool, a.outcome, a.targets])).toEqual([['contacts_delete', 'daily_cap_reached', [FAKE_IDS.contact]]]);
  });

  it('invalid input on a write tool is audited as invalid_input', async () => {
    const h = harness();
    errorOf(await callTool(h, 'contacts_delete', { ...ICLOUD, id: CONTACT }));
    expect(h.state.audit.map((a) => a.outcome)).toEqual(['invalid_input']);
    expect(h.fake.calls).toHaveLength(0);
  });

  it('idempotent replay is audited again and returns the stored result without a second service call', async () => {
    const h = harness();
    const args = { ...send, idempotencyKey: 'retry-key-0001' };
    const first = enveloped(await callTool(h, 'mail_send', args));
    const second = enveloped(await callTool(h, 'mail_send', args));
    expect(second.result).toEqual(first.result);
    expect(h.fake.callsTo('mail', 'send')).toHaveLength(1);
    expect(h.state.audit.map((a) => [a.tool, a.outcome, a.decision])).toEqual([['mail_send', 'ok', 'send'], ['mail_send', 'ok', 'send']]);
  });

  it('read tools are not audited', async () => {
    const h = harness();
    enveloped(await callTool(h, 'mail_search', {}));
    enveloped(await callTool(h, 'contacts_get', { id: CONTACT }));
    expect(h.state.audit).toHaveLength(0);
  });

  it('a failure to record the audit is logged and does not change the result', async () => {
    const h = harness();
    h.state.failNext('recordAudit');
    const r = enveloped(await callTool(h, 'contacts_delete', { ...ICLOUD, id: CONTACT, etag: '"c1"' }));
    expect(r.result.deleted).toBe(true);
    expect(h.records().some((x) => x.event === 'audit' && x.level === 'warn')).toBe(true);
  });
});

describe('audit rows stay small whatever the caller sends (review D-6)', () => {
  const long = (prefix: string, n: number, i = 0): string => `${prefix}.${'A'.repeat(n)}${String(i).padStart(4, '0')}`;

  it('each input key accepts only its own id type', () => {
    const rec = auditRecord('mail_update', {
      ids: [FAKE_IDS.event, FAKE_IDS.contact, FAKE_IDS.message], id: FAKE_IDS.message, eventId: FAKE_IDS.contact,
      calendarId: FAKE_IDS.event, replyToId: FAKE_IDS.calendar, forwardId: FAKE_IDS.event,
    }, { error: new BridgeError('not_found') }, CID);
    expect(rec.targets).toEqual([FAKE_IDS.message]);
    // Result keys likewise: a draftId that is not a message id, an id that is not a contact id, are dropped.
    const r = auditRecord('mail_draft', {}, { result: { draftId: FAKE_IDS.event, id: FAKE_IDS.message, eventId: FAKE_IDS.contact, results: [{ newId: FAKE_IDS.event }] } }, CID);
    expect(r.targets).toEqual([]);
  });

  it('the targets of one row are capped at MAX_TARGET_CHARS, with a "+n more" marker for what was dropped', () => {
    const ids = Array.from({ length: 50 }, (_, i) => `m1.${'A'.repeat(690)}${String(i).padStart(4, '0')}.1.${i + 1}`);
    const rec = auditRecord('mail_update', { ids }, { result: { results: ids.map((id) => ({ id, ok: true, newId: id.replace('m1.A', 'm1.B'), error: null })) } }, CID);
    const chars = rec.targets.reduce((n, t) => n + t.length, 0);
    expect(chars).toBeLessThanOrEqual(MAX_TARGET_CHARS);
    expect(rec.targets.length).toBeLessThanOrEqual(MAX_TARGETS);
    expect(rec.targets[rec.targets.length - 1]).toMatch(/^\+\d+ more$/);
    const kept = rec.targets.length - 1;
    expect(rec.targets.at(-1)).toBe(`+${100 - kept} more`);
  });

  it('long but valid ids of each kind still fit: one contact write is recorded in full', () => {
    const contact = long('c1', 1396);
    const rec = auditRecord('contacts_upsert', { id: contact }, { result: { id: contact, backupId: 7 } }, CID);
    expect(rec.targets).toEqual([contact, 'b7']);
  });

  it('through the tool layer, a call that fails validation leaves a fixed row with no targets', async () => {
    const h = harness();
    // Second-format event ids in a message field: refused by the schema (a first-format one would be stale_id since D6b).
    const bulky = Array.from({ length: 50 }, (_, i) => long('e2.icloud', 1396, i));
    errorOf(await callTool(h, 'mail_update', { ...ICLOUD, ids: bulky, trash: true }));
    errorOf(await callTool(h, 'contacts_delete', { ...ICLOUD, id: CONTACT, etag: 'x'.repeat(10_000) }));
    expect(h.state.audit.map((a) => [a.tool, a.outcome, a.targets, a.decision])).toEqual([
      ['mail_update', 'invalid_input', [], null], ['contacts_delete', 'invalid_input', [], null],
    ]);
    expect(h.fake.calls).toHaveLength(0);
  });
});

describe('auditRecord: the optional account argument (SEC-96)', () => {
  const ROW_KEYS = ['cid', 'tool', 'outcome', 'targets', 'decision'];
  const moved = encodeMessageId('Archive', 9, 77);
  /** One call of each shape: success with a decision, success with result ids, a gate refusal, an error, failed validation. */
  const CALLS: readonly (readonly [string, unknown, { result?: unknown; error?: unknown }])[] = [
    ['mail_send', { to: ['friend@example.org'], replyToId: FAKE_IDS.message },
      { result: { disposition: 'sent', gate: { decision: 'send' }, messageIdHeader: '<AAA@icloud.com>', draftId: null } }],
    ['mail_update', { ids: [FAKE_IDS.message], remove: true }, { result: { results: [{ id: FAKE_IDS.message, ok: true, newId: moved }], removeTo: 'archive' } }],
    ['calendar_create_event', { calendarId: FAKE_IDS.calendar }, { error: new BridgeError('gate_refused', { reason: 'shared_calendar' }) }],
    ['contacts_delete', { id: FAKE_IDS.contact }, { error: new BridgeError('daily_cap_reached') }],
    ['mail_update', undefined, { error: new BridgeError('invalid_input', { field: 'ids' }) }],
  ];

  it('no account, undefined, null or icloud: exactly today\'s row, with no `account` key at all (own keys, JSON bytes)', () => {
    for (const [tool, input, outcome] of CALLS) {
      const today = auditRecord(tool, input, outcome, CID);
      expect(Reflect.ownKeys(today)).toEqual(ROW_KEYS);
      for (const rec of [auditRecord(tool, input, outcome, CID, undefined), auditRecord(tool, input, outcome, CID, null),
        auditRecord(tool, input, outcome, CID, 'icloud')]) {
        expect(rec).toStrictEqual(today);
        expect(Reflect.ownKeys(rec)).toEqual(ROW_KEYS);
        expect(Object.hasOwn(rec, 'account')).toBe(false);
        expect(JSON.stringify(rec)).toBe(JSON.stringify(today));
      }
    }
    // Pinned literal for one row: the bytes stored before SEC-96.
    expect(JSON.stringify(auditRecord(...CALLS[1]!, CID, 'icloud'))).toBe(
      `{"cid":"${CID}","tool":"mail_update","outcome":"ok","targets":["${FAKE_IDS.message}","${moved}"],"decision":"remove:archive"}`);
  });

  it('another account id: exactly one extra key, `account`, last; every other field (decision included) unchanged', () => {
    for (const id of ['fastmail', 'm365', 'gmail', 'work-2', 'ab', `a${'b'.repeat(30)}`]) {
      for (const [tool, input, outcome] of CALLS) {
        const today = auditRecord(tool, input, outcome, CID);
        const rec = auditRecord(tool, input, outcome, CID, id);
        expect(Reflect.ownKeys(rec)).toEqual([...ROW_KEYS, 'account']);
        expect(rec.account).toBe(id);
        const { account: _a, ...rest } = rec;
        expect(rest).toStrictEqual(today);
      }
    }
  });

  it('an invalid account id is refused as accountArg refuses it: internal, no detail, the value never echoed; no row', () => {
    const BAD: unknown[] = ['ICloud', 'Fastmail', '', 'a', '1abc', '-abc', 'a b', 'a_b', `a${'b'.repeat(31)}`, 'icloud ', ' icloud', 'evil@example.org',
      123, {}, [], true, Symbol('s')];
    for (const bad of BAD) {
      const viaHelper = (() => { try { accountArg(bad as string); return null; } catch (e) { return e; } })();
      expect(viaHelper, String(typeof bad)).toBeInstanceOf(BridgeError);
      let got: unknown = null;
      try { auditRecord('mail_send', { to: [] }, { result: {} }, CID, bad as string); } catch (e) { got = e; }
      expect(got).toBeInstanceOf(BridgeError);
      const e = got as BridgeError;
      expect([e.code, e.detail]).toEqual([(viaHelper as BridgeError).code, (viaHelper as BridgeError).detail]);
      expect([e.code, e.detail]).toEqual(['internal', {}]);
      if (typeof bad === 'string' && bad.length > 1) expect(`${e.message} ${JSON.stringify(e.detail)}`).not.toContain(bad);
    }
  });

  it('through the tool layer (every write today is icloud\'s): the stored rows carry no account', async () => {
    const h = harness();
    enveloped(await callTool(h, 'mail_send', { ...ICLOUD, to: ['friend@example.org'], subject: 's', body: 'b' }));
    errorOf(await callTool(h, 'contacts_delete', { ...ICLOUD, id: CONTACT }));
    expect(h.state.audit).toHaveLength(2);
    for (const a of h.state.audit) expect(Reflect.ownKeys(a)).toEqual(['at', ...ROW_KEYS]);
  });
});
