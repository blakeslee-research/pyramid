// src/gateway/category-kit.ts (D4c-mail plan §1.2, §1.4, §3.2; GATEWAY-CONTRACTS C§11; SEC-96, SEC-111): defineCategory,
// the `untrusted` re-export and accountArg. Every helper on good and malformed input; no error repeats a value; the
// module exports only functions; connectors cannot import it.
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { untrusted as coreUntrusted } from '../../../src/core/content';
import { BridgeError } from '../../../src/core/errors';
import * as categoryKit from '../../../src/gateway/category-kit';
import { accountArg, defineCategory, untrusted } from '../../../src/gateway/category-kit';
import type { CategoryModule, ConformanceSuite, Json, LocalId, MailCapability } from '../../../src/gateway/contract';
import { importsOf, moduleScopeViolations, resolveSpec, SRC_FILES, stripSource, valueImportClosure } from '../../security/scan-lib';

const SECRET = 'zz-canary-value-7f3a91';
const FILE = 'src/gateway/category-kit.ts';

function refusal(f: () => unknown): BridgeError {
  let caught: unknown = null;
  try {
    f();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(BridgeError);
  const e = caught as BridgeError;
  expect(e.message).toBe(e.code);
  expect(e.cause).toBeUndefined();
  expect(JSON.stringify(e.detail)).not.toContain(SECRET);
  expect(String(e.stack ?? '').split('\n')[0]).not.toContain(SECRET);
  return e;
}

/** The same rule as kit.test.ts: primitives, functions, or deep-frozen plain data; never a RegExp, Map, Set, typed array
 *  or Date. */
function exportShapeProblems(ns: Record<string, unknown>): string[] {
  const out: string[] = [];
  const walk = (v: unknown, at: string): void => {
    if (v === null || typeof v !== 'object') return;
    const proto: unknown = Object.getPrototypeOf(v);
    if (Array.isArray(v) ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) {
      out.push(`${at}: not plain data (${Object.prototype.toString.call(v).slice(8, -1)})`);
      return;
    }
    if (!Object.isFrozen(v)) {
      out.push(`${at}: not frozen`);
      return;
    }
    for (const k of Reflect.ownKeys(v)) {
      const d = Object.getOwnPropertyDescriptor(v, k)!;
      if (!('value' in d)) out.push(`${at}.${String(k)}: accessor`);
      else if (!(Array.isArray(v) && k === 'length')) walk(d.value, `${at}.${String(k)}`);
    }
  };
  for (const k of Object.keys(ns)) walk(ns[k], k);
  return out;
}

describe('category-kit: module hygiene', () => {
  const src = SRC_FILES.get(FILE)!;

  it('imports the contract as types, and as values only errors, the captured intrinsics and core/content (for untrusted)', () => {
    const refs = importsOf(stripSource(src).noComments).map((r) => `${resolveSpec(FILE, r.spec)}|${r.typeOnly ? 'type' : 'value'}`).sort();
    expect(refs).toEqual(['src/core/content|type', 'src/core/content|value', 'src/core/errors|value', 'src/core/intrinsics|value', 'src/gateway/contract|type']);
    const closure = valueImportClosure(SRC_FILES, FILE);
    // core/content registers the anchor formatter and runs the link run, so it value-imports core/link-render (which itself imports only types).
    expect([...closure.modules.keys()].filter((m) => m.startsWith('src/')).sort())
      .toEqual(['src/core/content.ts', 'src/core/errors.ts', 'src/core/intrinsics.ts', 'src/core/link-render.ts', FILE]);
    expect([...closure.unresolved.keys()]).toEqual([]);
  });

  it('does no work at module load, exports exactly its three helpers, all functions (no RegExp, Map, Set, typed array or Date)', () => {
    expect(moduleScopeViolations(FILE, src)).toEqual([]);
    expect(Object.keys(categoryKit).sort()).toEqual(['accountArg', 'defineCategory', 'untrusted']);
    for (const [k, v] of Object.entries(categoryKit)) expect(typeof v, k).toBe('function');
    expect(exportShapeProblems(categoryKit)).toEqual([]);
  });

  it('its importers are exactly the audit builder (the account argument, SEC-96), the mail, calendar and contacts category modules (defineCategory) and the iCloud and Graph mail presenters (untrusted), each by value and each on the live path; the iCloud mail presenter brings it in first (D6b stage 1: through the tool layer)', () => {
    const importers: string[] = [];
    for (const [file, s] of SRC_FILES) {
      for (const r of importsOf(stripSource(s).noComments)) {
        if (r.spec.startsWith('.') && resolveSpec(file, r.spec) === 'src/gateway/category-kit') importers.push(`${file}${r.typeOnly ? ' (type)' : ''}`);
      }
    }
    // The Gmail presenter builds untrusted text only through the shared protocol helpers (parseHeaderFields, plainSnippet,
    // parseMessage, synthesizeAndParse, extractAttachment, which take the constructor from src/core/content), so it is not here.
    // D4c-calendar: + the calendar category module (defineCategory). D4c-contacts: + the contacts category module.
    expect(importers.sort()).toEqual(['src/categories/calendar/module.ts', 'src/categories/contacts/module.ts', 'src/categories/mail/module.ts', 'src/categories/mail/present/graph.ts', 'src/categories/mail/present/icloud.ts', 'src/mcp/audit.ts']);
    const live = valueImportClosure(SRC_FILES, 'src/index.ts').modules;
    expect(importers.filter((f) => live.has(f))).toEqual(importers);
    // D6b stage 1: app.ts value-imports src/gateway/tools.ts, which the breadth-first walk reaches before src/mcp/audit.ts
    // (still an importer above); through it the mail entry and its presenter came first. D6b stage 2: src/gateway/tools.ts
    // value-imports src/mcp/audit.ts (auditRecord, its step 10), so the audit builder is first again.
    expect(live.get(FILE)).toBe('src/mcp/audit.ts');
  });
});

describe('category-kit: untrusted', () => {
  it('is today\'s constructor from core/content, unchanged (SEC-111: categories build untrusted text, connectors never do)', () => {
    expect(untrusted).toBe(coreUntrusted);
    expect(untrusted('hello', 100)).toEqual({ kind: 'untrusted', text: 'hello', truncated: false, originalChars: 5 });
  });
});

describe('category-kit: accountArg', () => {
  it('passes nothing for no account and for the legacy icloud account, so today\'s stored rows stay byte-identical', () => {
    for (const id of [null, undefined, 'icloud'] as const) {
      const a = accountArg(id);
      expect(a).toEqual({});
      expect(Object.keys(a)).toEqual([]);
      expect('account' in a).toBe(false);
      expect(JSON.stringify({ tool: 'mail_update', ...a })).toBe('{"tool":"mail_update"}');
    }
  });

  it('passes the account id for any other valid account', () => {
    for (const id of ['work', 'm365', 'gmail', 'icloud2', 'icloud-work', 'ab', `a${'b'.repeat(30)}`]) {
      const a = accountArg(id);
      expect(a).toEqual({ account: id });
      expect(Object.isFrozen(a)).toBe(true);
      expect(JSON.stringify({ tool: 'mail_update', ...a })).toBe(`{"tool":"mail_update","account":"${id}"}`);
    }
  });

  it('refuses anything that is not an account id as a bare internal error, never echoing it', () => {
    for (const bad of ['', 'Icloud', 'ICLOUD', ' icloud', 'icloud ', 'a', '1a', 'a.b', 'a_b', `a${'b'.repeat(31)}`, SECRET.toUpperCase(), `${SECRET}.x`]) {
      expect(refusal(() => accountArg(bad)).code, bad).toBe('internal');
      expect(refusal(() => accountArg(bad)).detail).toEqual({});
    }
    for (const bad of [42, {}, ['icloud'], new String('work'), Symbol('x')]) {
      expect(refusal(() => accountArg(bad as unknown as string)).code).toBe('internal');
    }
  });
});

describe('category-kit: defineCategory', () => {
  interface Conn {
    list(o?: { fresh?: boolean }): Promise<readonly { readonly local: LocalId; readonly name: string }[]>;
    save?(name: string): Promise<boolean>;
  }
  const ItemZ = z.object({ local: z.custom<LocalId>((v) => typeof v === 'string'), name: z.string() }).strict();
  const ListZ = z.array(ItemZ);
  const make = (): CategoryModule<'mail', Conn, MailCapability> => ({
    id: 'mail', title: 'Mail', ops: { read: true, write: true, send: false },
    capabilities: ['mail.containers.folders', 'mail.update.move'],
    idKinds: { message: { letter: 'm' }, folder: { letter: 'f', container: { list: 'list', roleKeywords: ['inbox'], roleOf: (e: Json) => (e === null ? null : 'inbox'), nameMatch: 'exact' } } },
    quotaActions: [{ name: 'mail-updates', maxDaily: 5000 }],
    dto: { Item: ItemZ, List: ListZ },
    connectorMethods: {
      list: { op: 'read', output: ListZ, optional: false },
      save: { op: 'write', output: z.boolean(), optional: true, requires: 'mail.update.move' },
    },
    tools: [],
    hooks: { protectedRoles: { folder: ['drafts', 'sent'] }, outbound: { mail_send: 'email' }, backup: { mail_update: 'none' }, inspectors: {} },
    instructions: 'Mail.',
  });

  it('returns the module itself, frozen all the way down except its schemas', () => {
    const m = make();
    expect(defineCategory(m)).toBe(m);
    for (const v of [m, m.ops, m.capabilities, m.idKinds, m.idKinds.message, m.idKinds.folder, m.idKinds.folder!.container, m.idKinds.folder!.container!.roleKeywords,
      m.idKinds.folder!.container!.roleOf, m.quotaActions, m.quotaActions[0], m.dto, m.connectorMethods, m.connectorMethods.list, m.connectorMethods.save,
      m.tools, m.hooks, m.hooks.protectedRoles, m.hooks.protectedRoles.folder, m.hooks.outbound, m.hooks.backup, m.hooks.inspectors]) {
      expect(Object.isFrozen(v)).toBe(true);
    }
    // Schemas keep working and stay unfrozen (a schema caches state on itself).
    for (const s of [m.dto.Item, m.dto.List, m.connectorMethods.list.output, m.connectorMethods.save.output]) expect(Object.isFrozen(s)).toBe(false);
    expect(ListZ.safeParse([{ local: 'a', name: 'n' }]).success).toBe(true);
    expect(ListZ.safeParse([{ local: 'a', name: 'n', x: 1 }]).success).toBe(false);
    // A module carries no conformance suite (contract amendment E11, C§20.6: the test kit joins category and suite).
    expect(Object.prototype.hasOwnProperty.call(m, 'conformance')).toBe(false);
    expect(() => { (m.hooks.protectedRoles.folder as string[]).push('inbox'); }).toThrow(TypeError);
    expect(() => { (m as { title: string }).title = SECRET; }).toThrow(TypeError);
  });

  it('exempts no member from freezing: a stray `conformance` member (which the type no longer has) is frozen like the rest', () => {
    const suite = { category: 'mail', fixtures: { items: [{ n: 1 }] }, cases: () => [] };
    const m = { ...make(), conformance: suite } as CategoryModule<'mail', Conn, MailCapability>;
    defineCategory(m);
    expect(Object.isFrozen(suite)).toBe(true);
    expect(Object.isFrozen(suite.fixtures.items[0])).toBe(true);
  });

  it('runs no getter of the module, follows no cycle forever, and never throws', () => {
    let runs = 0;
    const m = make();
    Object.defineProperty(m.hooks, 'extra', { enumerable: true, get: () => { runs++; return {}; } });
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    (m.hooks.inspectors as Record<string, unknown>).loop = loop;
    (m.dto as Record<string, unknown>).bytes = new Uint8Array(2);
    expect(() => defineCategory(m)).not.toThrow();
    expect(runs).toBe(0);
    expect(Object.isFrozen(loop)).toBe(true);
  });
});

/** Type-level cases (tsc --noEmit); never called. */
export function categoryTypes(): void {
  type Mod = CategoryModule<'mail', { list(): Promise<string[]>; save?(): Promise<boolean> }, MailCapability>;
  const out = z.array(z.string());
  const base = { op: 'read', output: out } as const;
  const methods: Mod['connectorMethods'] = { list: { ...base, optional: false }, save: { op: 'write', output: z.boolean(), optional: true } };
  void methods;
  // @ts-expect-error a required method declared optional
  const wrongOptional: Mod['connectorMethods'] = { list: { ...base, optional: true }, save: { op: 'write', output: z.boolean(), optional: true } };
  // @ts-expect-error an optional method left out of the table
  const missing: Mod['connectorMethods'] = { list: { ...base, optional: false } };
  // @ts-expect-error an output schema that parses to another type than the method's result
  const wrongOutput: Mod['connectorMethods'] = { list: { op: 'read', output: z.number(), optional: false }, save: { op: 'write', output: z.boolean(), optional: true } };
  // @ts-expect-error a capability outside the vocabulary
  const wrongCap: Mod['connectorMethods'] = { list: { ...base, optional: false, requires: 'cal.respond' }, save: { op: 'write', output: z.boolean(), optional: true } };
  // @ts-expect-error a quota action the state layer does not know
  const wrongQuota: Mod['quotaActions'] = [{ name: 'mail-moves', maxDaily: 1 }];
  // @ts-expect-error tools stay empty until P6
  const tools: Mod['tools'] = [{ name: 'mail_x' }];
  void [wrongOptional, missing, wrongOutput, wrongCap, wrongQuota, tools];
}
