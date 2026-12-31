// The test button of a web tool (src/auth/web-tools-test.ts): the saved definition, the same limits and audit row as a call
// of Claude's, the answer as Claude would get it, a tool that changes things only with the box ticked. Everything runs behind
// the real web egress; the service is a fake.
import { describe, expect, it } from 'vitest';
import { REALLY_REASON, runWebTest, testArguments } from '../../../src/auth/web-tools-test';
import type { WebTool } from '../../../src/settings/web-doc';
import { FAKE_WEB_KEY, FakeWeb, WEB_LINK_KEY, seedWebKey, webEcho, webToolOf } from '../../fakes/fake-web';
import { createTestDeps } from '../../fakes/test-deps';

const CID = 'cid-web-test-1';

function world(): { web: FakeWeb; t: ReturnType<typeof createTestDeps> } {
  const web = new FakeWeb();
  return { web, t: createTestDeps({ web: web.fetch, env: { LINKED_TOKEN_KEY: WEB_LINK_KEY } }) };
}

const press = (t: ReturnType<typeof createTestDeps>, tool: WebTool, fields: Record<string, string>) =>
  runWebTest(tool, new URLSearchParams(fields), { deps: t.deps, cid: CID, dailyCalls: 1000 });

describe('the test button', () => {
  it('sends the saved definition with the typed values and shows the answer as Claude gets it', async () => {
    const { web, t } = world();
    const box = await press(t, webToolOf(), { 'test.city': 'Zürich' });
    expect(web.requests).toHaveLength(1);
    expect(web.requests[0]!.url.href).toBe('https://api.example.com/v1/places/Z%C3%BCrich?units=metric');
    expect(box.reasons).toEqual([]);
    expect(box.result).toMatchObject({ outcome: 'answer', status: 200 });
    expect(box.result!.answer).toContain('⟦untrusted⟧');
    expect(box.result!.answer).toContain('web service outside Pyramid');
    expect(box.args[0]).toMatchObject({ key: 'city', value: 'Zürich' });
  });

  it('runs a tool that is switched off', async () => {
    const { web, t } = world();
    const box = await press(t, webToolOf({ enabled: false }), { 'test.city': 'Oslo' });
    expect(box.result?.outcome).toBe('answer');
    expect(web.requests).toHaveLength(1);
  });

  it('a tool that changes things needs the box: without it nothing is sent, counted or recorded', async () => {
    const { web, t } = world();
    const tool = webToolOf({ method: 'POST', effect: 'change' });
    const box = await press(t, tool, { 'test.city': 'Oslo' });
    expect(box.reasons).toEqual([REALLY_REASON]);
    expect(box.result).toBeNull();
    expect(web.requests).toHaveLength(0);
    expect(t.state.callCount('consumeQuota')).toBe(0);
    expect(await t.state.listAudit(10)).toEqual([]);
    expect((await press(t, tool, { 'test.city': 'Oslo', really: '1' })).result?.outcome).toBe('answer');
    expect(web.requests).toHaveLength(1);
  });

  it('counts against the tool’s own limit', async () => {
    const { web, t } = world();
    const tool = webToolOf({ dailyLimit: 1 });
    expect((await press(t, tool, { 'test.city': 'Oslo' })).result?.outcome).toBe('answer');
    const second = await press(t, tool, { 'test.city': 'Oslo' });
    expect(second.result).toMatchObject({ outcome: 'refused', status: null, answer: '' });
    expect(second.result!.headline).toContain('limit of calls for today');
    expect(web.requests).toHaveLength(1);
  });

  it('writes an audit row with the host and the lengths, never a value', async () => {
    const { t } = world();
    await press(t, webToolOf(), { 'test.city': 'Trondheim' });
    const rows = await t.state.listAudit(10);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ tool: 'web/place_info', outcome: 'ok', decision: 'http_200', targets: ['api.example.com', 'city:9', 'owner-test'] });
    expect(JSON.stringify(rows)).not.toContain('Trondheim');
    expect(t.logs.join('\n')).not.toContain('Trondheim');
  });

  it('sends the stored key and shows it nowhere, even when the service echoes it', async () => {
    const { web, t } = world();
    web.reply(webEcho);
    const plain = webToolOf({ auth: { kind: 'bearer' } });
    const tool = { ...plain, keyRef: await seedWebKey(t.env, t.state, plain) };
    const box = await press(t, tool, { 'test.city': 'Oslo' });
    expect(web.requests[0]!.headers.get('authorization')).toBe(`Bearer ${FAKE_WEB_KEY}`);
    expect(box.result?.outcome).toBe('answer');
    expect(JSON.stringify(box)).not.toContain(FAKE_WEB_KEY);
    expect(t.logs.join('\n')).not.toContain(FAKE_WEB_KEY);
  });

  it('a value that does not fit its type is refused and nothing is sent', async () => {
    const { web, t } = world();
    const tool = webToolOf({ args: [{ key: 'city', description: 'A number', required: true, type: 'integer', min: 1, max: 9 }] });
    const box = await press(t, tool, { 'test.city': 'many' });
    expect(box.result?.outcome).toBe('refused');
    expect(box.result?.headline).toContain('city');
    expect(web.requests).toHaveLength(0);
  });

  it('reads the typed strings by the argument’s type and leaves empty ones out', () => {
    const tool = webToolOf({
      args: [
        { key: 'n', description: 'n', required: false, type: 'number', min: 0, max: 9 },
        { key: 'on', description: 'on', required: false, type: 'boolean' },
        { key: 'note', description: 'note', required: false, type: 'text', maxLength: 20, format: 'any' },
      ],
    });
    expect(testArguments(tool, { n: '2.5', on: 'false', note: '' })).toEqual({ n: 2.5, on: false });
  });
});
