// D6a "the per-method `field` restriction" (P5 owed item): a connector error may name the input that was wrong
// (`detail.field`); the declaration's errorFields (src/gateway/contract.ts ConnectorErrorFields) lists, per method, the
// fields that method may name. The checked connector (src/gateway/call-context.ts connectorErrors) handles an error naming
// a field outside its method's list EXACTLY as an error outside the closed connector vocabulary (an unknown code, a
// malformed field): the bare internal error and one `internal_error` line, reason connector_error. A method without an
// entry, and a declaration without errorFields, behave as before D6a; an error the CORE raised passes by identity whatever
// its field. defineConnector (src/gateway/kit.ts) refuses a malformed errorFields at module load.
import { describe, expect, it } from 'vitest';
import { CalendarConnectorErrorDto } from '../../../src/categories/calendar/dto';
import { CALENDAR_CONNECTOR_METHODS } from '../../../src/categories/calendar/module';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { icloudCalendar } from '../../../src/connectors/icloud-calendar/manifest';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { BridgeError } from '../../../src/core/errors';
import { createLogger } from '../../../src/core/log';
import { checkedMailConnector, type CheckedMailConnectorInput } from '../../../src/gateway/call-context';
import type { ConnectorManifestDecl } from '../../../src/gateway/contract';
import { defineConnector, defineConnectorDecl } from '../../../src/gateway/kit';
import { CATEGORIES } from '../../../src/gateway/registry';
import { createWriteGate } from '../../../src/gateway/session-scope';

const CID = 'cid-fields-0001';

/** `decl` with its errorFields replaced (`spec` undefined: removed). Shallow copies; the lists are frozen. */
function withFields(decl: ConnectorManifestDecl, spec: Readonly<Record<string, readonly string[]>> | undefined): ConnectorManifestDecl {
  const { errorFields: _dropped, ...rest } = decl as ConnectorManifestDecl & { readonly errorFields?: unknown };
  void _dropped;
  if (spec === undefined) return Object.freeze(rest) as ConnectorManifestDecl;
  const frozen = Object.freeze(Object.fromEntries(Object.entries(spec).map(([m, l]) => [m, Object.freeze([...l])])));
  return Object.freeze({ ...rest, errorFields: frozen }) as ConnectorManifestDecl;
}

type Build = Partial<CheckedMailConnectorInput> & Pick<CheckedMailConnectorInput, 'connector' | 'methods' | 'decl' | 'baseCapabilities'>;
function build(o: Build): { readonly conn: Record<string, (...a: unknown[]) => Promise<unknown>>; readonly lines: string[] } {
  const lines: string[] = [];
  const checked = checkedMailConnector({
    kind: 'read', log: createLogger((l) => { lines.push(l); }), correlationId: CID, tool: 'tool_x', coreError: () => undefined,
    writes: createWriteGate(), ...o,
  });
  return { conn: checked.conn as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>, lines };
}

async function thrown(p: Promise<unknown>): Promise<BridgeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return e as BridgeError;
  }
  throw new Error('expected a rejection');
}

// ---------------------------------------------------------------------------------------------------------------------
// Calendar (the calendar vocabulary: invalid_input may name calendarId or eventId)

const raising = (e: unknown) => async (): Promise<never> => { throw e; };
function calendarConnector(e: unknown): Record<string, unknown> {
  return {
    listCalendars: async () => [], containerOf: raising(e), probeCalendar: raising(e), queryEvents: async () => [], snapshot: async () => null,
  };
}
function calendar(spec: Readonly<Record<string, readonly string[]>> | undefined, e: unknown, o: Partial<Build> = {}) {
  const decl = withFields(icloudCalendar as ConnectorManifestDecl, spec);
  return build({
    connector: calendarConnector(e), methods: CALENDAR_CONNECTOR_METHODS, decl, baseCapabilities: icloudCalendar.baseCapabilities,
    capabilityVocabulary: CATEGORIES.calendar.capabilities, errorDto: CalendarConnectorErrorDto, tool: 'calendar_get_event', ...o,
  });
}
/** The one line the checked connector writes for an error outside the connector vocabulary (its `foreign` path). */
const foreignLine = (method: string, code: string): string =>
  `{"level":"error","event":"internal_error","cid":"${CID}","method":"${method}","tool":"calendar_get_event","code":"${code}","reason":"connector_error","errName":"bridge_error","connector":"${icloudCalendar.id}"}`;

describe('the checked connector holds each method to its declared error fields', () => {
  it('an allowed field passes through unchanged (code and detail), with no log line', async () => {
    const c = calendar({ containerOf: ['eventId'], probeCalendar: ['calendarId'] }, new BridgeError('invalid_input', { field: 'eventId' }));
    const e = await thrown(c.conn.containerOf!('/x'));
    expect([e.code, { ...e.detail }]).toEqual(['invalid_input', { field: 'eventId' }]);
    expect(c.lines).toEqual([]);
  });

  it('a field outside the method\'s list (but inside the category vocabulary) is the bare internal error and one connector_error line', async () => {
    const c = calendar({ containerOf: ['eventId'], probeCalendar: ['calendarId'] }, new BridgeError('invalid_input', { field: 'calendarId' }));
    const e = await thrown(c.conn.containerOf!('/x'));
    expect([e.code, { ...e.detail }]).toEqual(['internal', {}]);
    expect(c.lines).toEqual([foreignLine('containerOf', 'invalid_input')]);
  });

  it('an empty list refuses every field of that method; an error naming no field is untouched', async () => {
    const c = calendar({ containerOf: [] }, new BridgeError('invalid_input', { field: 'eventId' }));
    const e = await thrown(c.conn.containerOf!('/x'));
    expect([e.code, { ...e.detail }]).toEqual(['internal', {}]);
    const n = calendar({ containerOf: [] }, new BridgeError('not_found'));
    const f = await thrown(n.conn.containerOf!('/x'));
    expect([f.code, { ...f.detail }]).toEqual(['not_found', {}]);
    expect(n.lines).toEqual([]);
  });

  it('handled exactly as an error outside the vocabulary today: the same client result and the same single line', async () => {
    // A field outside the CATEGORY's vocabulary (the mail field `folder` in a calendar error): the pre-D6a path.
    const today = calendar(undefined, new BridgeError('invalid_input', { field: 'folder' }));
    const a = await thrown(today.conn.containerOf!('/x'));
    // A field of the vocabulary that the method may not name: the D6a path.
    const now = calendar({ containerOf: ['eventId'] }, new BridgeError('invalid_input', { field: 'calendarId' }));
    const b = await thrown(now.conn.containerOf!('/x'));
    expect([b.code, { ...b.detail }, Object.getPrototypeOf(b)]).toEqual([a.code, { ...a.detail }, Object.getPrototypeOf(a)]);
    expect(now.lines).toEqual(today.lines);
    expect(now.lines).toHaveLength(1);
  });

  it('a method without an entry behaves as before D6a (any field of the vocabulary that the code\'s row allows)', async () => {
    const c = calendar({ containerOf: ['eventId'] }, new BridgeError('invalid_input', { field: 'eventId' }));
    const e = await thrown(c.conn.probeCalendar!('/x/'));   // no probeCalendar entry
    expect([e.code, { ...e.detail }]).toEqual(['invalid_input', { field: 'eventId' }]);
    expect(c.lines).toEqual([]);
  });

  it('a declaration without errorFields behaves as before D6a', async () => {
    for (const field of ['eventId', 'calendarId']) {
      const c = calendar(undefined, new BridgeError('invalid_input', { field }));
      const e = await thrown(c.conn.containerOf!('/x'));
      expect([e.code, { ...e.detail }]).toEqual(['invalid_input', { field }]);
      expect(c.lines).toEqual([]);
    }
  });

  it('an error the core raised passes by identity whatever its field (the restriction is on the connector\'s own errors)', async () => {
    const core = new BridgeError('invalid_input', { field: 'folder' });
    const c = calendar({ containerOf: [] }, core, { coreError: (e: unknown) => (e === core ? core : undefined) });
    const e = await thrown(c.conn.containerOf!('/x'));
    expect(e).toBe(core);
    expect(c.lines).toEqual([]);
  });

  it('a malformed errorFields (a test seam can bypass defineConnector) refuses every field, fails closed', async () => {
    const decl = Object.freeze({ ...(icloudCalendar as ConnectorManifestDecl), errorFields: Object.freeze({ containerOf: 'eventId' }) }) as unknown as ConnectorManifestDecl;
    const c = calendar(undefined, new BridgeError('invalid_input', { field: 'eventId' }), { decl });
    const e = await thrown(c.conn.probeCalendar!('/x/'));
    expect([e.code, { ...e.detail }]).toEqual(['internal', {}]);
    expect(c.lines).toEqual([foreignLine('probeCalendar', 'invalid_input')]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Mail (the mail vocabulary: not_found and stale_id may name a field)

describe('mail: the same rule over the mail vocabulary', () => {
  const mail = (spec: Readonly<Record<string, readonly string[]>> | undefined, e: unknown) => build({
    connector: {
      listContainers: async () => [], resolveContainer: raising(e), search: async () => ({ items: [], next: null }), fetchMessage: raising(e),
    },
    methods: MAIL_CONNECTOR_METHODS, decl: withFields(icloudMail as ConnectorManifestDecl, spec), baseCapabilities: icloudMail.baseCapabilities,
    tool: 'mail_update',
  });

  it('resolveContainer may name folder and moveTo; fetchMessage only replyToId and forwardId', async () => {
    const spec = { resolveContainer: ['folder', 'moveTo'], fetchMessage: ['replyToId', 'forwardId'] };
    const ok = mail(spec, new BridgeError('not_found', { field: 'moveTo' }));
    const a = await thrown(ok.conn.resolveContainer!({ ref: 'x', field: 'moveTo' }));
    expect([a.code, { ...a.detail }]).toEqual(['not_found', { field: 'moveTo' }]);
    const refused = mail(spec, new BridgeError('not_found', { field: 'moveTo' }));
    const b = await thrown(refused.conn.fetchMessage!('INBOX/1/1', { mode: 'get' }));
    expect([b.code, { ...b.detail }]).toEqual(['internal', {}]);
    expect(refused.lines).toEqual([
      `{"level":"error","event":"internal_error","cid":"${CID}","method":"fetchMessage","tool":"mail_update","code":"not_found","reason":"connector_error","errName":"bridge_error","connector":"${icloudMail.id}"}`,
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// defineConnector carries and checks errorFields

describe('defineConnector carries the declaration\'s errorFields and refuses a malformed one at module load', () => {
  const impl = { capabilities: async () => [], create: () => ({}) };
  const base = icloudCalendar as ConnectorManifestDecl;

  it('a well-formed errorFields is carried with the declaration, by identity', () => {
    const decl = defineConnectorDecl({ ...base, errorFields: { containerOf: ['eventId'], listCalendars: [] } } as ConnectorManifestDecl);
    const m = defineConnector(decl, impl as never);
    expect(m.decl).toBe(decl);
    expect((m.decl as { readonly errorFields?: unknown }).errorFields).toEqual({ containerOf: ['eventId'], listCalendars: [] });
    expect(Object.isFrozen((m.decl as unknown as { readonly errorFields: { readonly containerOf: unknown } }).errorFields.containerOf)).toBe(true);
  });

  it('a declaration without errorFields is accepted (as before D6a)', () => {
    expect(() => defineConnector(withFields(base, undefined), impl as never)).not.toThrow();
  });

  const malformed: readonly (readonly [string, unknown])[] = [
    ['not an object', 'containerOf'],
    ['an array', Object.freeze([['containerOf', ['eventId']]])],
    ['not frozen', { containerOf: Object.freeze(['eventId']) }],
    ['a list not frozen', Object.freeze({ containerOf: ['eventId'] })],
    ['a list that is not an array', Object.freeze({ containerOf: 'eventId' })],
    ['a method key of the wrong form', Object.freeze({ 'Container-Of': Object.freeze(['eventId']) })],
    ['a field of the wrong form', Object.freeze({ containerOf: Object.freeze(['event id']) })],
    ['a field that is not a string', Object.freeze({ containerOf: Object.freeze([1]) })],
    ['a repeated field', Object.freeze({ containerOf: Object.freeze(['eventId', 'eventId']) })],
    ['an accessor', Object.freeze(Object.defineProperty({}, 'containerOf', { enumerable: true, get: () => Object.freeze(['eventId']) }))],
    ['a symbol key', Object.freeze({ [Symbol('x')]: Object.freeze(['eventId']) })],
    ['a class instance', Object.freeze(new (class Fields { readonly containerOf = Object.freeze(['eventId']); })())],
  ];
  for (const [what, spec] of malformed) {
    it(`refuses ${what} (internal)`, () => {
      const decl = Object.freeze({ ...base, errorFields: spec }) as unknown as ConnectorManifestDecl;
      expect(() => defineConnector(decl, impl as never)).toThrow(BridgeError);
    });
  }
});
