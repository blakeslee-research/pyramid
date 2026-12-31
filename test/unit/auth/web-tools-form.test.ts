// The web tool forms (src/auth/web-tools-form.ts): a good form becomes the planner's edit, every problem is reported beside
// its field, a placeholder without a row is answered with a row for it, and the key is never among the fields posted again.
import { describe, expect, it } from 'vitest';
import {
  KEY_AGAIN_REASON, KEY_FORM_REASON, KEY_NEEDED_REASON, KEY_UNWANTED_REASON, NAME_TAKEN_REASON, addressOf, blankForm, fieldOfProblem,
  formOfTool, newWebToolId, parseAddress, parseWebToolsEdit, rowNeededReason, type WebFormResult,
} from '../../../src/auth/web-tools-form';
import { WEB_TOOL_ID_RE } from '../../../src/settings/web-doc';
import { webToolOf } from '../../fakes/fake-web';

const ID = 'w_aaaaaaaaaa';
const KEY = 'FAKE-web-key-Zq81mWx4';
const CTX = { publicHostname: 'bridge.test', takenNames: new Set(['mail_search', 'other_tool']) };

const GOOD: Readonly<Record<string, string>> = {
  edit: 'web-put', id: ID, create: '1', name: 'place_info', description: 'Looks up a place.', method: 'GET', effect: '',
  url: 'https://api.example.com/v1/places/{city}?units=metric', body: '', auth: 'none', dailyLimit: '100', perMinute: '10',
  maxChars: '20000', enabled: '1', 'arg.city.type': 'text', 'arg.city.required': '1', 'arg.city.description': 'The city',
  'arg.city.format': 'any',
};

async function parse(over: Record<string, string> = {}, stage: 'plan' | 'apply' = 'plan', base: Readonly<Record<string, string>> = GOOD): Promise<WebFormResult> {
  const params = new URLSearchParams({ ...base, ...over });
  const r = await parseWebToolsEdit(params.get('edit') ?? '', params, CTX, stage);
  if (r === null) throw new Error('not a web form');
  return r;
}

async function refused(over: Record<string, string>): Promise<Extract<WebFormResult, { ok: false }>> {
  const r = await parse(over);
  if (r.ok) throw new Error('the form was accepted');
  return r;
}

describe('a web tool form', () => {
  it('becomes a web.put edit with the definition and no key reference; the default effect of GET is read', async () => {
    const r = await parse();
    expect(r.ok).toBe(true);
    if (!r.ok || r.edit.kind !== 'web.put') return;
    const { id: _id, keyRef: _keyRef, ...expected } = webToolOf();
    expect(r.edit).toEqual({ kind: 'web.put', id: ID, create: true, tool: expected });
    expect(r.secret).toBeNull();
    expect(r.home).toBe('/owner/web-tools');
  });

  it('POST reads as a change unless the owner says it only reads', async () => {
    const changed = await parse({ method: 'POST' });
    const read = await parse({ method: 'POST', effect: 'read' });
    expect(changed.ok && changed.edit.kind === 'web.put' && changed.edit.tool.effect).toBe('change');
    expect(read.ok && read.edit.kind === 'web.put' && read.edit.tool.effect).toBe('read');
  });

  it('a body with placeholders is read as JSON; CRLF from the browser is LF', async () => {
    const r = await parse({
      method: 'POST', url: 'https://api.example.com/v1/items', body: '{\r\n  "title": "{city}"\r\n}',
    });
    expect(r.ok && r.edit.kind === 'web.put' && r.edit.tool.body).toEqual({ title: '{city}' });
    expect(r.ok && r.fields.body).toBe('{\n  "title": "{city}"\n}');
  });

  it('the key is the edit’s, never one of the fields the confirm page posts again', async () => {
    const r = await parse({ auth: 'bearer', secret: ` ${KEY} ` });
    expect(r.ok).toBe(true);
    if (!r.ok || r.edit.kind !== 'web.put') return;
    expect(r.edit.key).toBe(KEY);
    expect(r.secret).toBe(KEY);
    expect(r.fields.secretSet).toBe('1');
    expect(r.fields.secret).toBeUndefined();
    expect(JSON.stringify(r.fields)).not.toContain(KEY);
    expect(JSON.stringify(r.form)).not.toContain(KEY);
  });

  it('the confirm step needs the key again when one was typed', async () => {
    const r = await parse({ auth: 'bearer', secretSet: '1' }, 'apply');
    expect(!r.ok && r.errors.secret).toEqual([KEY_AGAIN_REASON]);
    expect((await parse({ auth: 'bearer', secretSet: '1', secret: KEY }, 'apply')).ok).toBe(true);
  });

  it.each([
    ['name', { name: 'Bad Name' }],
    ['description', { description: '' }],
    ['method', { method: 'TRACE' }],
    ['url', { url: 'http://api.example.com/v1/places/{city}' }],
    ['url', { url: 'https://127.0.0.1/v1/places/{city}' }],
    ['url', { url: 'https://localhost/v1/places/{city}' }],
    ['url', { url: 'https://bridge.test/v1/places/{city}' }],
    ['url', { url: 'https://graph.microsoft.com/v1/places/{city}' }],
    ['url', { url: 'https://api.example.com/v1/places/{city}#part' }],
    ['url', { url: 'https://api.example.com/v1/x-{city}' , 'arg.city.type': 'text' }],
    ['effect', { method: 'DELETE', effect: 'read' }],
    ['headers', { 'h.0.name': 'Authorization', 'h.0.value': 'x' }],
    ['body', { method: 'POST', body: '{not json' }],
    ['body', { body: '{"a": "b"}' }],
    ['auth', { auth: 'digest' }],
    ['dailyLimit', { dailyLimit: 'many' }],
    ['perMinute', { perMinute: '0' }],
    ['maxChars', { maxChars: '10' }],
    ['arg.city', { 'arg.city.description': '' }],
    ['arg.city', { 'arg.city.type': 'integer', 'arg.city.min': '', 'arg.city.max': '' }],
    ['arg.city', { 'arg.city.type': 'choice', 'arg.city.choices': '' }],
  ] as const)('a problem is reported at %s', async (field, over) => {
    const r = await refused(over as Record<string, string>);
    expect(Object.keys(r.errors)).toContain(field);
    expect(r.errors[field]!.length).toBeGreaterThan(0);
  });

  it('a name another tool has, a key with a space, a key nobody sends and a missing key', async () => {
    expect((await refused({ name: 'other_tool' })).errors.name).toEqual([NAME_TAKEN_REASON]);
    expect((await refused({ auth: 'bearer', secret: 'two words here' })).errors.secret).toEqual([KEY_FORM_REASON]);
    expect((await refused({ secret: KEY })).errors.secret).toEqual([KEY_UNWANTED_REASON]);
    expect((await refused({ auth: 'bearer' })).errors.secret).toEqual([KEY_NEEDED_REASON]);
    // An existing tool may keep its stored key: nothing is asked here (the planner knows what is stored).
    expect((await parse({ auth: 'bearer', create: '0' })).ok).toBe(true);
  });

  it('a placeholder without a row is answered with a row for it, the typed values kept', async () => {
    const r = await refused({
      url: 'https://api.example.com/v1/places/{city}?days={days}', 'arg.city.type': '', 'arg.city.description': '',
    });
    const params = new URLSearchParams({ ...GOOD, url: 'https://api.example.com/v1/places/{city}?days={days}' });
    for (const k of [...params.keys()]) if (k.startsWith('arg.')) params.delete(k);
    const fresh = await parseWebToolsEdit('web-put', params, CTX, 'plan');
    expect(fresh !== null && !fresh.ok).toBe(true);
    if (fresh === null || fresh.ok) return;
    expect(fresh.errors['arg.city']).toEqual([rowNeededReason('city')]);
    expect(fresh.errors['arg.days']).toEqual([rowNeededReason('days')]);
    expect(Object.keys(fresh.errors).sort()).toEqual(['arg.city', 'arg.days']);
    expect(fresh.form?.args.map((a) => [a.key, a.requiredFixed])).toEqual([['city', true], ['days', false]]);
    expect(fresh.form?.name).toBe('place_info');
    expect(r.form?.url).toContain('{days}');
  });

  it('a row whose placeholder is gone is dropped', async () => {
    const r = await parse({ 'arg.old.type': 'text', 'arg.old.description': 'gone' });
    expect(r.ok && r.edit.kind === 'web.put' && r.edit.tool.args.map((a) => a.key)).toEqual(['city']);
  });

  it('a field sent twice, an unknown id and a form of another kind', async () => {
    const params = new URLSearchParams(GOOD);
    params.append('name', 'second');
    const twice = await parseWebToolsEdit('web-put', params, CTX, 'plan');
    expect(twice !== null && !twice.ok && twice.form).toBeNull();
    expect((await refused({ id: 'w_short' })).form).toBeNull();
    expect(await parseWebToolsEdit('tool-hide', new URLSearchParams(), CTX, 'plan')).toBeNull();
  });
});

describe('switching, removing and the limit of all together', () => {
  it.each([
    [{ edit: 'web-switch', id: ID, on: '1' }, { kind: 'web.switch', id: ID, on: true }],
    [{ edit: 'web-switch', id: ID, on: '0' }, { kind: 'web.switch', id: ID, on: false }],
    [{ edit: 'web-remove', id: ID }, { kind: 'web.remove', id: ID }],
    [{ edit: 'web-daily', dailyCalls: '250' }, { kind: 'web.global', dailyCalls: 250 }],
    [{ edit: 'web-daily', dailyCalls: '' }, { kind: 'web.global', dailyCalls: null }],
  ])('%j', async (form, edit) => {
    const r = await parse({}, 'plan', form as Record<string, string>);
    expect(r.ok && r.edit).toEqual(edit);
  });

  it('a limit that is not a number is refused', async () => {
    const r = await parse({}, 'plan', { edit: 'web-daily', dailyCalls: '-1' });
    expect(r.ok).toBe(false);
  });
});

describe('between a stored tool and the form', () => {
  it('the address is split, and written again as it was', () => {
    expect(parseAddress('https://API.example.com/v1/a?x=1&y=%26&z')).toEqual({
      host: 'api.example.com', path: '/v1/a', query: [{ name: 'x', value: '1' }, { name: 'y', value: '&' }, { name: 'z', value: '' }],
    });
    expect(parseAddress('https://api.example.com')).toEqual({ host: 'api.example.com', path: '/', query: [] });
    expect(addressOf(webToolOf())).toBe('https://api.example.com/v1/places/{city}?units=metric');
    expect(typeof parseAddress('https://api.example.com/?a=%zz')).toBe('string');
  });

  it('a stored tool’s form, posted unchanged, gives the same definition', async () => {
    const tool = webToolOf({ method: 'POST', effect: 'change', body: { note: '{city}', fixed: 1 }, path: '/v1/notes', query: [] });
    const f = formOfTool(tool);
    const params: Record<string, string> = {
      edit: 'web-put', id: tool.id, create: '0', name: f.name, description: f.description, method: f.method, effect: f.effect, url: f.url,
      body: f.body, auth: f.authKind, dailyLimit: f.dailyLimit, perMinute: f.perMinute, maxChars: f.maxChars, enabled: '1',
    };
    for (const a of f.args) {
      Object.assign(params, {
        [`arg.${a.key}.type`]: a.type, [`arg.${a.key}.required`]: a.required ? '1' : '', [`arg.${a.key}.description`]: a.description,
        [`arg.${a.key}.maxLength`]: a.maxLength, [`arg.${a.key}.format`]: a.format,
      });
    }
    const r = await parse({}, 'plan', params);
    const { id: _id, keyRef: _keyRef, ...expected } = tool;
    expect(r.ok && r.edit.kind === 'web.put' && r.edit.tool).toEqual(expected);
  });

  it('a new form has a new id and the defaults', () => {
    const id = newWebToolId();
    expect(id).toMatch(WEB_TOOL_ID_RE);
    expect(newWebToolId()).not.toBe(id);
    expect(blankForm(id)).toMatchObject({ isNew: true, method: 'GET', authKind: 'none', dailyLimit: '100', perMinute: '10', maxChars: '20000', enabled: true });
  });

  it('each problem of the definition has a field of the form, or none', () => {
    expect(['host', 'path', 'query/2', 'headers/0', 'args/city', 'args/#1', 'keyRef', 'enabled'].map(fieldOfProblem))
      .toEqual(['url', 'url', 'url', 'headers', 'arg.city', 'args', 'secret', '']);
  });
});
