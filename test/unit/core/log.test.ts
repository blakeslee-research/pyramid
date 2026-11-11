// Allowlisted logger (DESIGN §6.4, SEC-31): only LogFields keys, typed and control-stripped, ≤ 64 chars; never a secret.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createLogger, type LogEvent, type LogFields } from '../../../src/core/log';
import { TEST_PASSWORD } from '../../fakes/test-deps';

function capture(): { lines: string[]; recs: () => Record<string, unknown>[]; log: ReturnType<typeof createLogger> } {
  const lines: string[] = [];
  return { lines, recs: () => lines.map((l) => JSON.parse(l) as Record<string, unknown>), log: createLogger((l) => lines.push(l)) };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('createLogger', () => {
  it('writes one JSON line per event with level and event', () => {
    const c = capture();
    c.log.info('request', { cid: 'abc', route: '/mcp', method: 'POST', status: 200, durMs: 12.6 });
    c.log.warn('upstream', { upstream: 'caldav', attempt: 1, reason: 'server_busy' });
    c.log.error('internal_error', { errName: 'TypeError' });
    expect(c.lines).toHaveLength(3);
    for (const l of c.lines) expect(l).not.toContain('\n');
    expect(c.recs()).toEqual([
      { level: 'info', event: 'request', cid: 'abc', route: '/mcp', method: 'POST', status: 200, durMs: 13 },
      { level: 'warn', event: 'upstream', upstream: 'caldav', reason: 'server_busy', attempt: 1 },
      { level: 'error', event: 'internal_error', errName: 'TypeError' },
    ]);
  });

  it('keeps every allowlisted field and drops everything else', () => {
    const c = capture();
    const fields = {
      cid: 'c', route: '/r', method: 'GET', status: 1, durMs: 2, tool: 't', code: 'x', upstream: 'imap', attempt: 3, count: 4, decision: 'd',
      reason: 'r', family: 'mail.read', adjust: 'a', errName: 'E',
      // not allowlisted:
      password: TEST_PASSWORD, token: TEST_PASSWORD, authorization: `Basic ${TEST_PASSWORD}`, email: 'owner@icloud.com', subject: 'Secret',
      url: 'https://x/?token=1', headers: { a: 1 }, body: 'b', message: TEST_PASSWORD, stack: 'at x', cause: TEST_PASSWORD, level: 'fatal', event: 'x',
    };
    c.log.info('tool_call', fields as unknown as LogFields);
    const rec = c.recs()[0]!;
    expect(Object.keys(rec).sort()).toEqual(['adjust', 'attempt', 'cid', 'code', 'count', 'decision', 'durMs', 'errName', 'event', 'family',
      'level', 'method', 'reason', 'route', 'status', 'tool', 'upstream'].sort());
    expect(rec.level).toBe('info');
    expect(rec.event).toBe('tool_call');
    expect(c.lines[0]).not.toContain(TEST_PASSWORD);
  });

  it('never emits a value of the wrong type', () => {
    const c = capture();
    c.log.info('request', {
      cid: { toString: () => TEST_PASSWORD }, status: '200', durMs: Number.NaN, attempt: Infinity, count: -Infinity, route: ['/x'],
      tool: 5, errName: new Error(TEST_PASSWORD),
    } as unknown as LogFields);
    expect(c.recs()[0]).toEqual({ level: 'info', event: 'request' });
  });

  it('accepts only the enumerated upstream and family values', () => {
    const c = capture();
    c.log.info('upstream', { upstream: 'evil.tld' as 'imap', family: 'mail.everything' as 'mail.read' });
    c.log.info('upstream', { upstream: 'carddav', family: 'contacts.write' });
    expect(c.recs()).toEqual([{ level: 'info', event: 'upstream' }, { level: 'info', event: 'upstream', upstream: 'carddav', family: 'contacts.write' }]);
  });

  it('maps an unknown event to internal_error', () => {
    const c = capture();
    c.log.info(`evil ${TEST_PASSWORD}` as LogEvent);
    c.log.info('__proto__' as LogEvent);
    expect(c.recs()).toEqual([{ level: 'info', event: 'internal_error' }, { level: 'info', event: 'internal_error' }]);
  });

  it('strips controls and invisible formatting characters, then truncates to 64 code points', () => {
    const c = capture();
    c.log.info('compat', { reason: 'a\r\nb\u0000c\u001b[31md\u0085e\u202Ef\u200Bg\uFEFFh', adjust: 'x'.repeat(100), tool: '🙂'.repeat(70) });
    const r = c.recs()[0]!;
    expect(r.reason).toBe('abc[31mdefgh');
    expect(r.adjust).toBe('x'.repeat(64));
    expect([...(r.tool as string)]).toHaveLength(64);
    expect(r.tool).toBe('🙂'.repeat(64));
  });

  it('drops the query and fragment from a route', () => {
    const c = capture();
    c.log.info('request', { route: '/authorize?code=SECRET&state=x#frag' });
    c.log.info('request', { route: '/owner#token=SECRET' });
    c.log.info('request', { route: '?x=SECRET' });
    expect(c.recs().map((r) => r.route)).toEqual(['/authorize', '/owner', '']);
    expect(c.lines.join('')).not.toContain('SECRET');
  });

  it('a line can never be forged into two records', () => {
    const c = capture();
    c.log.info('request', { reason: 'x"}\n{"level":"error","event":"kill_switch' });
    expect(c.lines).toHaveLength(1);
    expect(c.recs()[0]!.event).toBe('request');
  });

  it('never throws: not for hostile fields, a throwing getter, or a throwing sink', () => {
    const throwingSink = createLogger(() => { throw new Error('sink down'); });
    expect(() => throwingSink.error('internal_error', { errName: 'X' })).not.toThrow();
    const c = capture();
    const hostile = Object.defineProperty({}, 'cid', { get: () => { throw new Error(TEST_PASSWORD); }, enumerable: true });
    expect(() => c.log.info('request', hostile as LogFields)).not.toThrow();
    expect(c.lines.join('')).not.toContain(TEST_PASSWORD);
    expect(() => c.log.info('request', null as unknown as LogFields)).not.toThrow();
    expect(() => c.log.info('request', 'str' as unknown as LogFields)).not.toThrow();
  });

  it('defaults to console.log, one string argument per event', () => {
    const spy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    createLogger().info('config', { reason: 'x' });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy.mock.calls[0]).toEqual([JSON.stringify({ level: 'info', event: 'config', reason: 'x' })]);
  });
});

describe('the logger strips every character the content sanitizer removes (review D-5)', () => {
  it('LOG_STRIPPED_CODE_POINT_RANGES covers INVISIBLE_CODE_POINT_RANGES, C0/C1 and the line separators', async () => {
    const { INVISIBLE_CODE_POINT_RANGES } = await import('../../../src/core/content');
    const { LOG_STRIPPED_CODE_POINT_RANGES } = await import('../../../src/core/log');
    const covered = (cp: number): boolean => LOG_STRIPPED_CODE_POINT_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi);
    const missing: string[] = [];
    for (const [lo, hi] of [...INVISIBLE_CODE_POINT_RANGES, [0x00, 0x1f], [0x7f, 0x9f], [0x2028, 0x2029]] as const) {
      for (let cp = lo; cp <= hi; cp++) if (!covered(cp)) missing.push(cp.toString(16));
    }
    expect(missing).toEqual([]);
  });

  it('a logged string loses every such character (variation selectors, fillers, tags, line separators)', async () => {
    const { INVISIBLE_CODE_POINT_RANGES } = await import('../../../src/core/content');
    let all = '';
    for (const [lo, hi] of INVISIBLE_CODE_POINT_RANGES) for (let cp = lo; cp <= hi; cp++) all += String.fromCodePoint(cp);
    all += String.fromCodePoint(0x2028, 0x2029, 0x85, 0x1b);
    const lines: string[] = [];
    const log = createLogger((l) => lines.push(l));
    // Split across chunks shorter than the 64-character cap so every character is examined.
    const chars = Array.from(all);
    for (let i = 0; i < chars.length; i += 40) log.info('compat', { reason: `a${chars.slice(i, i + 40).join('')}b` });
    for (const l of lines) expect((JSON.parse(l) as { reason: string }).reason).toBe('ab');
  });
});
