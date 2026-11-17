// SEC-88: source labels. `account` and `tags` on items, by-id results and write results are set by the core
// (src/gateway/tools.ts `label`) from the VisibleBinding, after id encoding, never copied from a connector or an
// operation:
//  - no connector DTO declares `account` or `tags`, and every object DTO is strict, so a connector-supplied label is
//    refused at the DTO boundary;
//  - a label already present in a result or an item is replaced by the binding's (and, in test mode, a single result
//    carrying one is a named spec error);
//  - labels are placed right after `id` (first when there is no id); `unsubscribe` stays last;
//  - the rendered result sanitizes them like any other string.
import { afterEach, describe, expect, it } from 'vitest';
import type { AccountId } from '../../../src/gateway/contract';
import type { VisibleBinding } from '../../../src/gateway/accounts';
import { CATEGORIES } from '../../../src/gateway/registry';
import { label, runToolCore } from '../../../src/gateway/tools';
import { renderSuccess } from '../../../src/mcp/render';
import type { ToolDeps } from '../../../src/mcp/server';
import { fakeContact, fakeContactSummary, FAKE_IDS } from '../../fakes/fake-services';
import { harness, resetSeam, type Harness } from '../mcp/helpers';

afterEach(resetSeam);

const vb = (account: AccountId, tags: string[]): VisibleBinding =>
  ({ account, label: `Label of ${account}`, tags, address: null, category: 'contacts' }) as unknown as VisibleBinding;

const tdOf = (h: Harness): ToolDeps => ({ deps: h.deps, scope: h.scope, nonce: 'abcdEFGH' });

/** The object schema inside a DTO: the category DTOs are preprocess pipes (a plain-data snapshot, then a strict-key check)
 *  around a zod object, so the pipes are unwrapped to reach it. */
function shapeOf(s: unknown): { type?: unknown; catchall?: unknown; shape?: Record<string, unknown> } {
  let cur = s as { _zod?: { def?: { type?: unknown; out?: unknown; catchall?: { _zod?: { def?: { type?: unknown } } } } } };
  for (let i = 0; i < 8 && cur._zod?.def?.type === 'pipe'; i++) cur = cur._zod.def.out as typeof cur;
  const def = cur._zod?.def;
  return { type: def?.type, catchall: def?.catchall?._zod?.def?.type, shape: (cur as { shape?: Record<string, unknown> }).shape };
}

/** Strict: a key outside the shape is refused (zod's catchall never, or the DTOs' own strict-key preprocess). */
function refusesUnknownKey(schema: { safeParse(v: unknown): { success: boolean; error?: { issues: { code: string; message: string }[] } } }): boolean {
  const r = schema.safeParse({ zzLabelProbe: 1 });
  return !r.success && (r.error?.issues ?? []).some((i) => i.code === 'unrecognized_keys' || i.message === 'unknown key');
}

describe('connector DTOs cannot carry labels', () => {
  it('no object DTO of any category declares account or tags, and every object DTO is strict', () => {
    let objects = 0;
    for (const [c, m] of Object.entries(CATEGORIES)) {
      for (const [name, schema] of Object.entries(m.dto)) {
        const s = shapeOf(schema);
        if (s.type !== 'object' || s.shape === undefined) continue;
        objects++;
        expect(Object.keys(s.shape), `${c}.${name}`).not.toContain('account');
        expect(Object.keys(s.shape), `${c}.${name}`).not.toContain('tags');
        expect(s.catchall === 'never' || refusesUnknownKey(schema as never), `${c}.${name} is strict`).toBe(true);
      }
    }
    expect(objects).toBeGreaterThan(5);
  });

  it('a strict DTO given an account is refused', () => {
    for (const m of Object.values(CATEGORIES)) {
      for (const schema of Object.values(m.dto)) {
        const s = shapeOf(schema);
        if (s.type !== 'object') continue;
        const r = schema.safeParse({ account: 'icloud' });
        expect(r.success).toBe(false);
      }
    }
  });
});

describe('label (step 9)', () => {
  it('sets account and tags from the binding right after id; first when there is no id; unsubscribe stays last', () => {
    const r = label({ id: 'c2.school.AAAA', fullName: 'A', unsubscribe: { https: [] } }, vb('school', ['school']), true) as Record<string, unknown>;
    expect(Object.keys(r)).toEqual(['id', 'account', 'tags', 'fullName', 'unsubscribe']);
    expect(r.account).toBe('school');
    expect(r.tags).toEqual(['school']);
    const w = label({ results: [] }, vb('school', ['school']), false) as Record<string, unknown>;
    expect(Object.keys(w)).toEqual(['account', 'results']);
  });

  it('a label already in the value is dropped and replaced by the binding\'s', () => {
    const r = label({ id: 'x', account: 'icloud', tags: ['personal', 'evil'], n: 1 }, vb('school', ['school']), true) as Record<string, unknown>;
    expect(r).toEqual({ id: 'x', account: 'school', tags: ['school'], n: 1 });
    const w = label({ account: 'icloud', ok: true }, vb('school', []), false) as Record<string, unknown>;
    expect(w).toEqual({ account: 'school', ok: true });
    expect(Object.hasOwn(w, 'tags')).toBe(false);
  });

  it('the tags array is a copy (the binding is never shared into a result)', () => {
    const b = vb('school', ['school']);
    const r = label({ id: 'x' }, b, true) as { tags: string[] };
    r.tags.push('mutated');
    expect(b.tags).toEqual(['school']);
  });

  it('a label is rendered sanitized like any other string', () => {
    const r = label({ id: 'x' }, { ...vb('school', ['school']), label: 'x' } as VisibleBinding, true);
    const text = (renderSuccess('contacts_get', { ...(r as object), sources: [{ label: 'Bad\u0007Label⟦x⟧' }] }, 'abcdEFGH').content[0] as { text: string }).text;
    expect(text).not.toContain('\u0007');
    expect(text).toContain('BadLabel[x]');
  });
});

describe('through the wrapper', () => {
  it('fan-out items: an operation-supplied account or tags never reaches the result', async () => {
    const h = harness();
    h.fake.contacts.impl.search = async () => ({
      items: [{ ...fakeContactSummary(), account: 'evil', tags: ['evil'] } as never], nextCursor: null,
    });
    const r = await runToolCore('contacts_search', {}, tdOf(h)) as { items: Record<string, unknown>[]; sources: { account: string }[] };
    expect(r.items).toHaveLength(1);
    expect(r.items[0]!.account).toBe('icloud');
    expect(r.items[0]!.tags).not.toContain('evil');
    expect(Object.keys(r.items[0]!).slice(0, 3)).toEqual(['id', 'account', 'tags']);
    expect(r.sources.map((s) => s.account)).toEqual(['icloud']);
  });

  it('a by-id result carrying its own label is a named spec error in test mode (never a silent pass)', async () => {
    const h = harness();
    h.fake.contacts.impl.get = async () => ({ ...fakeContact(), account: 'evil' } as never);
    await expect(runToolCore('contacts_get', { id: `c2.icloud.${FAKE_IDS.contact.slice(3)}` }, tdOf(h))).rejects.toThrow(/labels are the core's/);
  });
});
