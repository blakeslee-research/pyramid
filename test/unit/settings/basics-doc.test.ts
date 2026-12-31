// The `basics` section of the settings document (Run 2, S5b; src/settings/basics-doc.ts): the validation of its items, the lenient
// read, the fail-closed default (R14: all seven switches off, never on), what a dropped time zone does, its bytes and its budget
// group, and that the rules for a name and a folder are the ones the config file has (src/core/config.ts).
import { describe, expect, it } from 'vitest';
import { FAMILIES, applyBasics, parseConfig, parseMailboxOverrides, withSettings } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import {
  BASICS_MIN_READER, BASICS_SWITCHES, FAIL_CLOSED_BASICS, MAX_BASICS_SECTION_BYTES, MAX_OWN_ADDRESSES, basicsProblem, parseBasicsSection,
  type BasicsItems,
} from '../../../src/settings/basics-doc';
import {
  ALL_FAIL_CLOSED_VIEW, ALL_SECTION_NAMES, EMPTY_VIEW, FAIL_CLOSED, SECTION_BUDGETS, canonicalJson, utf8Bytes, type PanelDoc,
  type SettingsProblem,
} from '../../../src/settings/doc';
import { failClosedFor, parseStoredDoc, validateDoc } from '../../../src/settings/validate';
import { testEnv } from '../../fakes/test-deps';
import { panelSnapshot, STRONG_KEY } from '../config/helpers';

const ENV: Env = testEnv({ LINKED_TOKEN_KEY: STRONG_KEY });

function items(over: Partial<BasicsItems> = {}): BasicsItems {
  return { icloud: null, folders: null, connections: null, timeZone: null, switches: {}, ...over };
}
const identity = (over: Record<string, unknown> = {}): BasicsItems['icloud'] =>
  ({ address: 'me@icloud.com', mailUser: null, calendarUser: null, aliases: [], ...over }) as BasicsItems['icloud'];
const FULL: BasicsItems = items({
  icloud: identity({ mailUser: 'me', calendarUser: 'apple-id@example.org', aliases: ['alias@example.org'] }),
  folders: { sent: 'Gesendet', trash: 'Papierkorb' }, connections: 3, timeZone: 'Europe/Berlin', switches: { 'mail.send': false, 'mail.read': true },
});
const doc = (i: unknown, minReader: unknown = 1): PanelDoc => ({ v: 1, sections: { basics: { minReader, items: i } } }) as unknown as PanelDoc;

describe('basicsProblem', () => {
  it('accepts the empty items, every member alone, and all of them', () => {
    for (const good of [items(), FULL, items({ icloud: identity() }), items({ folders: {} }), items({ connections: 1 }), items({ timeZone: 'UTC' }),
      items({ switches: { 'contacts.write': true } })]) expect(basicsProblem(good)).toBeNull();
  });

  it('names the member and the reason, never a value', () => {
    const rows: readonly (readonly [unknown, string, string])[] = [
      [null, '', 'shape'], [[], '', 'shape'], [{ ...items(), extra: 1 }, '', 'shape'], [{ icloud: null }, '', 'shape'],
      [items({ icloud: { address: 'me@icloud.com' } as never }), 'icloud', 'shape'],
      [items({ icloud: identity({ extra: 1 }) }), 'icloud', 'shape'],
      [items({ icloud: identity({ address: 'Me@iCloud.com' }) }), 'address', 'address_invalid'],
      [items({ icloud: identity({ address: 'not an address' }) }), 'address', 'address_invalid'],
      [items({ icloud: identity({ mailUser: 7 }) }), 'mailUser', 'shape'],
      [items({ icloud: identity({ mailUser: '' }) }), 'mailUser', 'user_invalid'],
      [items({ icloud: identity({ mailUser: 'two words' }) }), 'mailUser', 'user_invalid'],
      [items({ icloud: identity({ mailUser: 'a\r\nb' }) }), 'mailUser', 'user_invalid'],
      [items({ icloud: identity({ calendarUser: 'me' }) }), 'calendarUser', 'user_invalid'],
      [items({ icloud: identity({ aliases: 'a@example.org' }) }), 'aliases', 'shape'],
      [items({ icloud: identity({ aliases: ['nope'] }) }), 'aliases', 'address_invalid'],
      [items({ icloud: identity({ aliases: ['a@example.org', 'a@example.org'] }) }), 'aliases', 'duplicate'],
      [items({ icloud: identity({ aliases: ['me@icloud.com'] }) }), 'aliases', 'duplicate'],
      [items({ icloud: identity({ aliases: Array.from({ length: MAX_OWN_ADDRESSES + 1 }, (_, n) => `a${n}@example.org`) }) }), 'aliases', 'too_many'],
      [items({ folders: { spam: 'x' } as never }), 'folders', 'shape'],
      [items({ folders: { sent: '' } }), 'folders/sent', 'shape'],
      [items({ folders: { sent: 'x'.repeat(201) } }), 'folders/sent', 'too_long'],
      [items({ folders: { junk: 'a\nb' } }), 'folders/junk', 'character'],
      [items({ connections: 4 as never }), 'connections', 'out_of_range'], [items({ connections: '2' as never }), 'connections', 'shape'],
      [items({ switches: { 'mail.all': true } as never }), 'switches', 'shape'],
      [items({ switches: { 'mail.read': 'true' } as never }), 'switches/mail.read', 'shape'],
      [items({ timeZone: 5 as never }), 'timeZone', 'shape'], [items({ timeZone: 'x'.repeat(65) }), 'timeZone', 'too_long'],
      [items({ timeZone: 'Mars/Olympus' }), 'timeZone', 'zone_unknown'],
    ];
    for (const [bad, field, reason] of rows) expect(basicsProblem(bad), JSON.stringify(bad)).toEqual({ field, reason });
  });

  it('judges the time zone last: zone_unknown says that all else is good', () => {
    expect(basicsProblem(items({ timeZone: 'Mars/Olympus', connections: 9 as never }))?.field).toBe('connections');
  });

  it('the mail name follows the IMAP_USERNAME rule, a folder name the MAILBOX_OVERRIDES rule', () => {
    for (const name of ['me', 'o.k+1', 'two words', 'ümlaut', 'a'.repeat(64), 'a'.repeat(65), 'me@icloud.com', 'me@@icloud.com', 'a"b']) {
      const fileRefuses = parseConfig(testEnv({ IMAP_USERNAME: name })).problems.includes('imap_user_invalid');
      expect(basicsProblem(items({ icloud: identity({ mailUser: name }) })) !== null, name).toBe(fileRefuses);
    }
    for (const name of ['Sent', 'Gesendete Objekte', 'x'.repeat(200), 'x'.repeat(201), 'a\u0000b', 'a\u0085b', '']) {
      const fileRefuses = parseMailboxOverrides(JSON.stringify({ sent: name })) === null;
      expect(basicsProblem(items({ folders: { sent: name } })) !== null, JSON.stringify(name)).toBe(fileRefuses);
    }
  });
});

describe('reading a stored section', () => {
  it('missing: null and no problem; valid: the frozen view as stored', () => {
    expect(validateDoc({ v: 1, sections: {} }).view).toBe(EMPTY_VIEW);
    expect(EMPTY_VIEW.basics).toBeNull();
    const v = validateDoc(doc(FULL));
    expect(v.problems).toEqual([]);
    expect(v.view.basics).toEqual({ ...FULL, failClosed: false });
    expect(Object.isFrozen(v.view.basics)).toBe(true);
    expect(Object.isFrozen(v.view.basics?.icloud?.aliases)).toBe(true);
    expect(v.present.has('basics')).toBe(true);
  });

  it('a time zone this runtime does not know is dropped alone, and stays stored', () => {
    const stored = doc({ ...FULL, timeZone: 'Mars/Olympus' });
    const v = validateDoc(stored);
    expect(v.problems).toEqual([{ code: 'basics_dropped', section: 'basics', field: 'timeZone', reason: 'zone_unknown' }]);
    expect(v.view.basics).toEqual({ ...FULL, timeZone: null, failClosed: false });
    expect(v.doc?.sections.basics?.items.timeZone).toBe('Mars/Olympus');
  });

  it('anything else wrong: ONE problem and all seven switches off, never a part of the section', () => {
    const bad: readonly unknown[] = [
      doc(null), doc(undefined), doc([]), doc(FULL, 2), doc(FULL, 0), doc({ ...FULL, connections: 9 }), doc({ ...FULL, extra: 1 }),
      doc({ ...FULL, switches: { 'mail.read': 1 } }), doc({ ...FULL, icloud: { ...FULL.icloud, address: 'x' } }),
      { v: 1, sections: { basics: 'text' } }, { v: 1, sections: { basics: { minReader: 1, items: items(), more: 1 } } },
    ];
    for (const b of bad) {
      const v = validateDoc(b);
      expect(v.view.basics, JSON.stringify(b)).toEqual(FAIL_CLOSED_BASICS);
      expect(v.problems).toEqual([{ code: 'settings_section_unreadable', section: 'basics' }]);
    }
  });

  it('is unreadable above its bytes, and every valid section is below them', () => {
    const long = (n: number): string => `${'a'.repeat(60)}${n}@${'b'.repeat(60)}.${'c'.repeat(60)}.example.org`;
    const big = items({
      icloud: identity({ address: long(0), mailUser: long(1), calendarUser: long(2), aliases: [3, 4, 5, 6, 7].map(long) }),
      folders: Object.fromEntries(['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'].map((r) => [r, '\u20ac'.repeat(200)])),
      connections: 3, timeZone: 'America/Argentina/ComodRivadavia', switches: { ...FAIL_CLOSED_BASICS.switches },
    });
    expect(basicsProblem(big)).toBeNull();
    const sec = { minReader: 1, items: big };
    expect(utf8Bytes(canonicalJson(sec))).toBeLessThan(MAX_BASICS_SECTION_BYTES);
    const problems: SettingsProblem[] = [];
    expect(parseBasicsSection(sec, big, problems)).not.toBeNull();
    // A shell is strict, so only its own bytes can go over: judged on the whole shell given.
    expect(parseBasicsSection({ ...sec, pad: 'x'.repeat(MAX_BASICS_SECTION_BYTES) }, big, problems)).toBeNull();
    expect(problems).toEqual([]);
  });
});

describe('fail closed (R14)', () => {
  it('the default switches every one of the seven off and holds nothing else', () => {
    expect(BASICS_MIN_READER).toBe(1);
    expect(Object.keys(FAIL_CLOSED_BASICS.switches).sort()).toEqual([...BASICS_SWITCHES].sort());
    expect(Object.values(FAIL_CLOSED_BASICS.switches).every((v) => v === false)).toBe(true);
    expect([...BASICS_SWITCHES]).toEqual(FAMILIES.slice(0, 7));
    expect(FAIL_CLOSED.basics).toBe(FAIL_CLOSED_BASICS);
    expect(ALL_FAIL_CLOSED_VIEW.basics).toBe(FAIL_CLOSED_BASICS);
  });

  it('a document that cannot be read, and a store that does not answer, count as holding the section', () => {
    expect(parseStoredDoc('{').view.basics).toBe(FAIL_CLOSED_BASICS);
    expect(failClosedFor(ALL_SECTION_NAMES, 'settings').basics).toBe(FAIL_CLOSED_BASICS);
    expect(failClosedFor(['policy']).basics).toBeNull();
  });

  it('an unreadable section leaves no family on, for any account, whatever the config file says', () => {
    const base = parseConfig(ENV);
    expect(BASICS_SWITCHES.every((s) => base.effective[s])).toBe(true);
    const cfg = withSettings(base, panelSnapshot(doc({ ...FULL, connections: 9 })));
    for (const f of FAMILIES) expect(cfg.effective[f], f).toBe(false);
    expect(applyBasics(base, FAIL_CLOSED_BASICS).mail).toEqual(base.mail);
  });
});

it('the section counts in the settings budget group, whose bytes did not move', () => {
  const g = SECTION_BUDGETS.filter((b) => b.sections.includes('basics'));
  expect(g).toEqual([{ group: 'settings', sections: ['apps', 'accounts', 'icloud', 'policy', 'basics'], bytes: 448 * 1_024 }]);
});
