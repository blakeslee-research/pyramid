// vtimezone.ts: Intl offsets, local → UTC (gaps and overlaps), transition search, VTIMEZONE generation (DESIGN §9.7).
import ICAL from 'ical.js';
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import {
  EMIT_TZID, findTransitions, generateVtimezone, isUtcZone, localToUtcMs, zoneOffsetMinutes,
} from '../../../src/protocols/ical/vtimezone';

const H = 3_600_000;

describe('zoneOffsetMinutes', () => {
  it('reports summer and winter offsets from Intl', () => {
    expect(zoneOffsetMinutes('Europe/Berlin', Date.UTC(2026, 6, 1))).toBe(120);
    expect(zoneOffsetMinutes('Europe/Berlin', Date.UTC(2026, 0, 1))).toBe(60);
    expect(zoneOffsetMinutes('America/New_York', Date.UTC(2026, 6, 1))).toBe(-240);
    expect(zoneOffsetMinutes('Asia/Kolkata', Date.UTC(2026, 6, 1))).toBe(330);
    expect(zoneOffsetMinutes('UTC', Date.UTC(2026, 6, 1))).toBe(0);
  });

  it('rejects an invalid zone with invalid_input{field:timeZone}', () => {
    for (const tz of ['Mars/Olympus', 'x:mailto:evil@x.com', '../etc', '']) {
      let err: unknown;
      try { zoneOffsetMinutes(tz, 0); } catch (e) { err = e; }
      expect(err).toBeInstanceOf(BridgeError);
      expect((err as BridgeError).detail.field).toBe('timeZone');
    }
  });
});

describe('localToUtcMs', () => {
  it('converts ordinary wall times', () => {
    expect(localToUtcMs('Europe/Berlin', { year: 2026, month: 10, day: 7, hour: 9, minute: 0, second: 0 })).toBe(Date.UTC(2026, 9, 7, 7));
    expect(localToUtcMs('Europe/Berlin', { year: 2026, month: 10, day: 28, hour: 9, minute: 0, second: 0 })).toBe(Date.UTC(2026, 9, 28, 8));
  });

  it('shifts a time inside the spring-forward gap forward', () => {
    // 2026-03-29 02:30 does not exist in Berlin; it becomes 03:30 CEST = 01:30Z.
    expect(localToUtcMs('Europe/Berlin', { year: 2026, month: 3, day: 29, hour: 2, minute: 30, second: 0 })).toBe(Date.UTC(2026, 2, 29, 1, 30));
  });

  it('resolves a time in the fall-back overlap to one of its instants', () => {
    const ms = localToUtcMs('Europe/Berlin', { year: 2026, month: 10, day: 25, hour: 2, minute: 30, second: 0 });
    expect([Date.UTC(2026, 9, 25, 0, 30), Date.UTC(2026, 9, 25, 1, 30)]).toContain(ms);
  });
});

describe('findTransitions', () => {
  it('finds both 2026 Berlin transitions to the minute', () => {
    const tr = findTransitions('Europe/Berlin', Date.UTC(2026, 0, 1), Date.UTC(2027, 0, 1));
    expect(tr).toEqual([
      { atMs: Date.UTC(2026, 2, 29, 1), fromMin: 60, toMin: 120 },
      { atMs: Date.UTC(2026, 9, 25, 1), fromMin: 120, toMin: 60 },
    ]);
  });

  it('finds none for a zone without DST', () => {
    expect(findTransitions('Asia/Tokyo', Date.UTC(2026, 0, 1), Date.UTC(2027, 0, 1))).toEqual([]);
  });
});

describe('generateVtimezone', () => {
  function offsetVia(vtzText: string, tz: string, local: [number, number, number, number, number]): number {
    const vtz = new ICAL.Component(ICAL.parse(vtzText) as unknown[]);
    const zone = new ICAL.Timezone({ component: vtz, tzid: tz });
    const [year, month, day, hour, minute] = local;
    const t = ICAL.Time.fromData({ year, month, day, hour, minute, second: 0 }, zone);
    return t.toUnixTime() * 1000;
  }

  it('emits STANDARD/DAYLIGHT observances with explicit RDATEs that ical.js resolves exactly like Intl', () => {
    const text = generateVtimezone('Europe/Berlin', Date.UTC(2026, 9, 7)).toString();
    expect(text).toContain('TZID:Europe/Berlin');
    expect(text).toMatch(/BEGIN:DAYLIGHT[\s\S]*TZOFFSETFROM:\+0100[\s\S]*TZOFFSETTO:\+0200/);
    expect(text).toContain('RDATE:20260329T020000');
    expect(text).toContain('RDATE:20261025T030000');
    // Coverage: one year before (2025) to 20 years after (2046).
    expect(text).toContain('RDATE:20250330T020000');
    expect(text).toContain('RDATE:20461028T030000');
    expect(text).not.toContain('RDATE:20470331T020000');
    // ical.js, using only the generated component, agrees with Intl on both sides of each change.
    for (const [local, expected] of [
      [[2026, 10, 7, 9, 0], Date.UTC(2026, 9, 7, 7)],
      [[2026, 10, 28, 9, 0], Date.UTC(2026, 9, 28, 8)],
      [[2025, 1, 15, 12, 0], Date.UTC(2025, 0, 15, 11)],
      [[2040, 7, 1, 12, 0], Date.UTC(2040, 6, 1, 10)],
    ] as const) {
      expect(offsetVia(text, 'Europe/Berlin', [...local])).toBe(expected);
    }
  });

  it('handles a zone without DST and a southern-hemisphere zone', () => {
    const tokyo = generateVtimezone('Asia/Tokyo', Date.UTC(2026, 0, 1)).toString();
    expect(tokyo).not.toContain('BEGIN:DAYLIGHT');
    expect(offsetVia(tokyo, 'Asia/Tokyo', [2026, 5, 1, 9, 0])).toBe(Date.UTC(2026, 4, 1, 0));
    const syd = generateVtimezone('Australia/Sydney', Date.UTC(2026, 0, 1)).toString();
    expect(offsetVia(syd, 'Australia/Sydney', [2026, 1, 15, 12, 0])).toBe(Date.UTC(2026, 0, 15, 1));
    expect(offsetVia(syd, 'Australia/Sydney', [2026, 7, 15, 12, 0])).toBe(Date.UTC(2026, 6, 15, 2));
  });

  it('refuses a zone that fails isValidTimeZone', () => {
    expect(() => generateVtimezone('Europe/Berlin\r\nATTENDEE:mailto:evil@x.com', 0)).toThrowError(BridgeError);
    expect(() => generateVtimezone('Nowhere/Land', 0)).toThrowError(BridgeError);
  });

  it('treats UTC aliases as UTC and keeps EMIT_TZID on by default (U-4)', () => {
    expect(isUtcZone('UTC')).toBe(true);
    expect(isUtcZone('Etc/UTC')).toBe(true);
    expect(isUtcZone('Europe/London')).toBe(false);
    expect(EMIT_TZID).toBe(true);
  });
});
