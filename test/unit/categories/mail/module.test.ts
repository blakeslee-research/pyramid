// src/categories/mail/module.ts and hooks.ts (GATEWAY-CONTRACTS C§2.1, C§6.2, C§9; D4c-mail plan §1.2, §2.6): the mail
// category module. Its shape; that defineCategory froze it all the way down but left its schemas working; that the
// connector method table has exactly one row per MailConnector method (a missing or an extra row fails to COMPILE: the
// type-level cases at the end run under `tsc --noEmit`); the hooks and the role tests; exactly which files outside the
// category import it, and which of its files the live bundle holds (never the conformance cases); and that the interface
// can be implemented by a connector held to rules C0 to C17 (a skeleton connector, as a fixture string, passes them with
// zero findings).
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  MAIL_CAPABILITIES, MAIL_DTO, MAIL_FOLDER_ROLES, MAIL_ROLES, MailAppendedDto, MailContainerDto, MailContainerListDto, MailEnvelopeDto, MailFetchedDto,
  MailDescribeDto, MailFlagsDto, MailPositionDto, MailSearchPageDto, MailUpdateOutcomeDto, MailUpdateResultDto, ThreadRefDto, type MailConnector,
  type MailRole,
} from '../../../../src/categories/mail/dto';
import {
  holdsRole, isDraftsFolder, isProtectedFolder, isTrashFolder, MAIL_PROTECTED_FOLDER_ROLES, mailHooks,
} from '../../../../src/categories/mail/hooks';
import { MAIL_CONNECTOR_METHODS, mailModule, type MailMethodRowsAreExact } from '../../../../src/categories/mail/module';
import { DAILY_CAP_SETTINGS } from '../../../../src/core/config';
import type { CapabilityOfModule, ConnectorMethodTable, ConnectorOfModule, Json, LocalId, MailCapability } from '../../../../src/gateway/contract';
import { QUOTA_ACTIONS } from '../../../../src/state/state-keys';
import {
  BANNED_IDENTIFIERS, connectorRulesAll, FREEZE_LIKE, GLOBAL_CONFIG_NAMES, importsOf, MUTATING_METHODS, resolveSpec, SRC_FILES, stripSource,
  UNTRUSTED_TEXT_NAMES, valueImportClosure,
} from '../../../security/scan-lib';

const NEW_FILES = ['src/categories/mail/dto.ts', 'src/categories/mail/hooks.ts', 'src/categories/mail/module.ts', 'src/protocols/imap/local-id.ts'];

/** Small valid samples, one per schema (fresh each call). */
const container = (): Record<string, unknown> => ({
  local: 'SU5CT1g', name: 'INBOX', fullName: 'INBOX', path: ['INBOX'], kind: 'folder', role: 'inbox', roleHints: [], selectable: true, messages: 3, unseen: 1,
});
const envelope = (): Record<string, unknown> => ({
  local: 'SU5CT1g.7.5', containers: ['SU5CT1g'], containerName: 'INBOX', receivedAt: '2026-11-10T12:00:00.000Z',
  flags: { seen: true, flagged: false, answered: false, draft: false }, sizeBytes: 236, hasAttachments: null, snippet: null,
  headerBlock: new TextEncoder().encode('Subject: x\r\n'),
});
const SAMPLE: ReadonlyMap<z.ZodType, () => unknown> = new Map<z.ZodType, () => unknown>([
  [MailContainerDto, container], [MailContainerListDto, () => [container()]], [MailFlagsDto, () => ({ seen: false, flagged: false, answered: false, draft: false })],
  [MailEnvelopeDto, envelope], [MailPositionDto, () => ({ f: 'INBOX', uv: 7, u: 5 })], [MailSearchPageDto, () => ({ items: [envelope()], next: null })],
  [MailFetchedDto, () => ({ mode: 'original', bytes: new Uint8Array([65]), sizeBytes: 1 })],
  [MailUpdateResultDto, () => ({ local: 'SU5CT1g.7.5', ok: true, newLocal: null, error: null })],
  [MailUpdateOutcomeDto, () => ({ results: [], firstFatal: null })], [MailAppendedDto, () => ({ local: null })], [ThreadRefDto, () => null],
  [MailDescribeDto, () => ({ items: [{ local: 'SU5CT1g.7.5', found: true, envelope: envelope() }, { local: 'SU5CT1g.7.6', found: false, error: 'not_found' }] })],
]);

describe('mail module: shape', () => {
  it('is the mail category: id, title, every op, the closed capability vocabulary, no tools yet, one instruction sentence', () => {
    expect(mailModule.id).toBe('mail');
    expect(mailModule.title).toBe('Mail');
    expect(mailModule.ops).toEqual({ read: true, write: true, send: true });
    expect(mailModule.capabilities).toBe(MAIL_CAPABILITIES);
    expect([...mailModule.capabilities].sort()).toEqual([
      'mail.containers.folders', 'mail.containers.labels', 'mail.draft', 'mail.ids.stable', 'mail.search.flagged', 'mail.search.ordered', 'mail.search.substring',
      'mail.search.unread', 'mail.send', 'mail.sentCopy.client', 'mail.sentCopy.server', 'mail.update.move',
    ]);
    expect(mailModule.tools).toEqual([]);
    expect(mailModule.dto).toBe(MAIL_DTO);
    expect(mailModule.connectorMethods).toBe(MAIL_CONNECTOR_METHODS);
    expect(mailModule.hooks).toBe(mailHooks);
    expect(mailModule.instructions).toMatch(/^Mail: [^.]+\.$/);
    expect(mailModule.instructions).not.toMatch(/iCloud|icloud|Graph|Gmail/);
  });

  it('id kinds: message `m`, folder `f` listed by listContainers, with the role keywords and an exact-name match', () => {
    expect(Object.keys(mailModule.idKinds).sort()).toEqual(['folder', 'message']);
    expect(mailModule.idKinds.message).toEqual({ letter: 'm' });
    const folder = mailModule.idKinds.folder!;
    expect(folder.letter).toBe('f');
    expect(folder.container!.list).toBe('listContainers');
    expect(Object.keys(MAIL_CONNECTOR_METHODS)).toContain(folder.container!.list);
    expect(folder.container!.roleKeywords).toBe(MAIL_FOLDER_ROLES);
    expect(folder.container!.nameMatch).toBe('exact');
    const roleOf = folder.container!.roleOf;
    for (const role of MAIL_ROLES) expect(roleOf({ ...container(), role } as Json)).toBe(role);
    for (const bad of [null, 'inbox', ['inbox'], { role: 'nope' }, { role: 3 }, {}] as Json[]) expect(roleOf(bad)).toBeNull();
    let runs = 0;
    const withGetter = Object.defineProperty({}, 'role', { enumerable: true, get: () => { runs++; return 'inbox'; } }) as Json;
    expect(roleOf(withGetter)).toBeNull();
    expect(runs).toBe(0);
  });

  it('quota actions: today\'s four mail actions, each with the largest cap it accepts today', () => {
    expect(mailModule.quotaActions).toEqual([
      { name: 'send', maxDaily: DAILY_CAP_SETTINGS.sendPerDay.max },
      { name: 'drafts', maxDaily: DAILY_CAP_SETTINGS.draftsPerDay.max },
      { name: 'mail-updates', maxDaily: DAILY_CAP_SETTINGS.mailUpdatesPerDay.max },
      { name: 'mail-trash', maxDaily: DAILY_CAP_SETTINGS.mailTrashPerDay.max },
    ]);
    for (const a of mailModule.quotaActions) expect((QUOTA_ACTIONS as readonly string[]).includes(a.name)).toBe(true);
  });

  it('the connector method table: one row per MailConnector method, with its op, schema, optional flag and capability', () => {
    expect(Object.keys(MAIL_CONNECTOR_METHODS)).toEqual(['listContainers', 'resolveContainer', 'search', 'fetchMessage', 'update', 'saveDraft', 'saveSentCopy', 'threadRef', 'describe']);
    expect(MAIL_CONNECTOR_METHODS).toEqual({
      listContainers: { op: 'read', output: MailContainerListDto, optional: false },
      resolveContainer: { op: 'read', output: MailContainerDto, optional: false },
      search: { op: 'read', output: MailSearchPageDto, optional: false },
      fetchMessage: { op: 'read', output: MailFetchedDto, optional: false },
      update: { op: 'write', output: MailUpdateOutcomeDto, optional: true },
      saveDraft: { op: 'write', output: MailAppendedDto, optional: true, requires: 'mail.draft' },
      saveSentCopy: { op: 'write', output: MailAppendedDto, optional: true, requires: 'mail.sentCopy.client' },
      threadRef: { op: 'read', output: ThreadRefDto, optional: true },
      describe: { op: 'read', output: MailDescribeDto, optional: true },
    });
    const schemas = new Set(Object.values(MAIL_DTO));
    for (const row of Object.values(MAIL_CONNECTOR_METHODS)) expect(schemas.has(row.output)).toBe(true);
  });

  it('carries no conformance suite (amendment E11, C§20.6); the mail suite, which the kit joins to the category, is the iCloud fixture world and one case per contract sentence', async () => {
    expect(Object.prototype.hasOwnProperty.call(mailModule, 'conformance')).toBe(false);
    const conf = await import('../../../../src/categories/mail/conformance');
    const { CONFORMANCE_SUITES } = await import('../../../kit/suites');
    expect(CONFORMANCE_SUITES.mail).toBe(conf.mailConformance);
    expect(conf.mailConformance.category).toBe('mail');
    // The fixtures are the plain-data iCloud world seed (not frozen: the suite is test material the kit copies into a
    // fresh world per handles; nothing reads the seed itself after building a world).
    expect(conf.mailConformance.fixtures).toBe(conf.ICLOUD_MAIL_SEED);
    expect(JSON.parse(JSON.stringify(conf.mailConformance.fixtures))).toEqual(conf.ICLOUD_MAIL_SEED);
    // Building the cases calls nothing on the target.
    const names = conf.mailConformance.cases({} as never).map((c) => c.name);
    expect(new Set(names).size).toBe(names.length);
    expect([...names].sort()).toEqual(Object.keys(conf.MAIL_CONFORMANCE_CONTRACTS).sort());
  });
});

describe('mail module: frozen all the way down, except its schemas', () => {
  const isSchema = (v: unknown): boolean => typeof (v as { safeParse?: unknown } | null)?.safeParse === 'function';

  it('every object, array and function reachable through own data properties is frozen; the schemas are not', () => {
    const unfrozen: string[] = [];
    const schemas = new Set<unknown>();
    const seen = new Set<unknown>();
    const walk = (v: unknown, at: string): void => {
      if ((typeof v !== 'object' && typeof v !== 'function') || v === null || seen.has(v)) return;
      seen.add(v);
      if (isSchema(v)) {
        schemas.add(v);
        return;
      }
      if (!Object.isFrozen(v)) unfrozen.push(at);
      if (typeof v === 'function') return;
      for (const k of Object.getOwnPropertyNames(v)) {
        const d = Object.getOwnPropertyDescriptor(v, k)!;
        expect('value' in d, `${at}.${k}`).toBe(true);
        walk(d.value, `${at}.${k}`);
      }
    };
    walk(mailModule, 'module');
    expect(unfrozen).toEqual([]);
    expect(seen.size).toBeGreaterThan(40);
    expect(schemas.size).toBe(Object.keys(MAIL_DTO).length);
    for (const s of schemas) expect(Object.isFrozen(s)).toBe(false);
    expect(() => { (mailModule.hooks.protectedRoles.folder as string[]).push('inbox'); }).toThrow(TypeError);
    expect(() => { (mailModule as { id: string }).id = 'x'; }).toThrow(TypeError);
  });

  it('every schema still parses after the module is defined (good samples pass, an extra key is refused), repeatedly', () => {
    expect(SAMPLE.size).toBe(Object.keys(MAIL_DTO).length);
    for (let round = 0; round < 3; round++) {
      for (const [name, s] of Object.entries(mailModule.dto)) {
        const make = SAMPLE.get(s as z.ZodType)!;
        expect(make, name).toBeDefined();
        expect((s as z.ZodType).safeParse(make()).success, name).toBe(true);
        const v = make();
        if (v !== null && typeof v === 'object' && !Array.isArray(v)) expect((s as z.ZodType).safeParse({ ...v, extra: 1 }).success, name).toBe(false);
      }
    }
  });
});

describe('mail hooks', () => {
  it('protected folder roles (drafts, sent, outbox, system), the email channel of mail_send, no backup for any mail write, no inspector', () => {
    expect(mailHooks.protectedRoles).toEqual({ folder: ['drafts', 'sent', 'outbox', 'system'] });
    expect(mailHooks.protectedRoles.folder).toBe(MAIL_PROTECTED_FOLDER_ROLES);
    expect(mailHooks.outbound).toEqual({ mail_send: 'email' });
    expect(mailHooks.backup).toEqual({ mail_update: 'none', mail_draft: 'none', mail_send: 'none' });
    expect(mailHooks.inspectors).toEqual({});
    expect(mailHooks.validate).toBeUndefined();
    // Every outbound tool has a backup entry (the registry rule of C§2.4).
    for (const tool of Object.keys(mailHooks.outbound)) expect(Object.keys(mailHooks.backup)).toContain(tool);
    for (const v of [mailHooks, mailHooks.protectedRoles, mailHooks.outbound, mailHooks.backup, mailHooks.inspectors, MAIL_PROTECTED_FOLDER_ROLES]) {
      expect(Object.isFrozen(v)).toBe(true);
    }
  });

  it('the role tests read the role and the role hints alike', () => {
    for (const role of MAIL_ROLES) {
      for (const c of [{ role, roleHints: [] }, { role: null, roleHints: [role] }, { role: role === 'inbox' ? 'junk' as const : 'inbox' as const, roleHints: [role] }]) {
        expect(holdsRole(c, role)).toBe(true);
        expect(isProtectedFolder(c)).toBe((['drafts', 'sent', 'outbox', 'system'] as MailRole[]).includes(role) || (MAIL_PROTECTED_FOLDER_ROLES as readonly MailRole[]).includes(c.role ?? 'inbox'));
        expect(isTrashFolder(c)).toBe(role === 'trash' || c.role === 'trash');
        expect(isDraftsFolder(c)).toBe(role === 'drafts' || c.role === 'drafts');
      }
    }
    const none = { role: null, roleHints: [] };
    expect(isProtectedFolder(none) || isTrashFolder(none) || isDraftsFolder(none)).toBe(false);
    // Today's protected set for IMAP: a Sent role folder, or a folder only hinted to be Drafts (flag or name).
    expect(isProtectedFolder({ role: 'sent', roleHints: [] })).toBe(true);
    expect(isProtectedFolder({ role: 'archive', roleHints: ['drafts'] })).toBe(true);
    expect(isProtectedFolder({ role: 'archive', roleHints: ['trash'] })).toBe(false);
  });
});

describe('mail category: its importers outside the category, and what of it the live bundle holds', () => {
  it('module.ts value-imports the category kit; dto.ts and hooks.ts do not', () => {
    const kitImporters = (file: string): boolean => importsOf(stripSource(SRC_FILES.get(file)!).noComments)
      .some((r) => !r.typeOnly && r.spec.startsWith('.') && resolveSpec(file, r.spec) === 'src/gateway/category-kit');
    expect(kitImporters('src/categories/mail/module.ts')).toBe(true);
    expect(kitImporters('src/categories/mail/dto.ts')).toBe(false);
    expect(kitImporters('src/categories/mail/hooks.ts')).toBe(false);
  });

  it('outside src/categories/, exactly the pinned files import a category module or the IMAP local-id module (value or type), and the live bundle holds exactly the pinned category files (never the conformance cases)', () => {
    const LOCAL_ID = 'src/protocols/imap/local-id';
    const isTarget = (m: string): boolean => (m.startsWith('src/categories/') && SRC_FILES.has(`${m}.ts`)) || m === LOCAL_ID;
    const importers: Record<string, string[]> = {};
    for (const [file, src] of SRC_FILES) {
      if (file.startsWith('src/categories/')) continue;
      for (const r of importsOf(stripSource(src).noComments)) {
        const t = r.spec.startsWith('.') ? resolveSpec(file, r.spec) : null;
        if (t === null || !isTarget(t)) continue;
        const entry = `${file}${r.typeOnly ? ' (type)' : ''}`;
        const list = (importers[t] ??= []);
        if (!list.includes(entry)) list.push(entry);
      }
    }
    for (const list of Object.values(importers)) list.sort();
    expect(importers).toEqual({
      // D4c-calendar: the calendar data model (the call entry validates connector errors with it; the registry and the
      // CalDAV connector's code use its types only), the module (the registry), the inspector (the gateway's INSPECTORS
      // registration) and the operations (the calendar facade only).
      'src/categories/calendar/dto': ['src/connectors/caldav/index.ts (type)', 'src/gateway/calendar-call.ts', 'src/gateway/registry.ts (type)'],
      'src/categories/calendar/inspect': ['src/gateway/inspect.ts'],
      'src/categories/calendar/module': ['src/gateway/registry.ts'],
      // D6b stage 1: the facade body moved into the category (entry.ts, which now imports the operations from inside it);
      // the entry is imported by the tool layer and by the facade's re-export shim, the tool specs by the tool layer and
      // by the old tool module's helper re-export.
      'src/categories/calendar/entry': ['src/gateway/provider-check.ts', 'src/gateway/tools.ts'], // S5a: + the owner's connection check // D6c: the facade shim src/calendar/service.ts is deleted,
      'src/categories/calendar/tools': ['src/gateway/tool-catalog.ts', 'src/gateway/tools.ts', 'src/mcp/server.ts'], // D6b stage 2: + server.ts (the composed instructions); D6c: src/mcp/tools/calendar.ts is deleted; S3: + tool-catalog.ts (the built-in tools' catalogue for the Tools page and the presets)
      // D4c-contacts: the same for the contacts category (the contacts call entry validates connector errors with the data
      // model; the registry and the CardDAV connector's code use its types only), the module (the contacts call entry, which
      // takes its error vocabulary and method table, and the registry), the inspector (INSPECTORS) and the operations (the
      // contacts facade only). Its card index (index.ts) and hooks are imported from inside the category alone.
      'src/categories/contacts/dto': ['src/connectors/carddav/index.ts (type)', 'src/gateway/contacts-call.ts', 'src/gateway/registry.ts (type)'],
      'src/categories/contacts/inspect': ['src/gateway/inspect.ts'],
      'src/categories/contacts/module': ['src/gateway/contacts-call.ts', 'src/gateway/registry.ts'],
      // D6b stage 1: as for calendar (the old contacts tool module re-exports nothing of the specs).
      'src/categories/contacts/entry': ['src/gateway/provider-check.ts', 'src/gateway/tools.ts'], // S5a: + the owner's connection check // D6c: the facade shim src/contacts/service.ts is deleted,
      'src/categories/contacts/tools': ['src/gateway/tool-catalog.ts', 'src/gateway/tools.ts', 'src/mcp/server.ts'], // D6b stage 2: + server.ts (the composed instructions); S3: + tool-catalog.ts (as for calendar)
      // The data model: the call context validates connector errors with it; the registry and the three mail connectors'
      // code (IMAP, Graph, Gmail) use its types only, and so do the four files of the mail filter's core that judge or
      // answer in the model's terms.
      'src/categories/mail/dto': ['src/connectors/_template/index.ts (type)', 'src/connectors/gmail-mail/index.ts (type)', 'src/connectors/graph-mail/index.ts (type)', 'src/connectors/imap/index.ts (type)',
        'src/gateway/call-context.ts', 'src/gateway/call-context.ts (type)', 'src/gateway/mail-filter/enforce.ts (type)', 'src/gateway/mail-filter/facts.ts (type)',
        'src/gateway/mail-filter/missing.ts (type)', 'src/gateway/mail-filter/types.ts (type)', 'src/gateway/registry.ts (type)'],
      // The module: only the registry's CATEGORIES table.
      'src/categories/mail/module': ['src/gateway/registry.ts'],
      // S2: the REST call entry hands the operations its binding facts (MailRestBinding: upstream and sentCopy); a type only.
      'src/categories/mail/ops/update': ['src/gateway/call-context.ts (type)'],
      // D6b stage 1: the iCloud operations and presenter and the linked operations are imported only from inside the
      // category now (by the mail entry, the three facades' moved bodies). The entry is imported by the tool layer and by
      // the three facades' re-export shims; the tool specs by the tool layer and by the old tool module's helper re-export.
      'src/categories/mail/entry': ['src/gateway/tools.ts'], // D6c: the three facade shims (src/linked/{gmail,graph}.ts, src/mail/service.ts) are deleted,
      'src/categories/mail/tools': ['src/gateway/tool-catalog.ts', 'src/gateway/tools.ts', 'src/mcp/server.ts'], // D6b stage 2: + server.ts (the composed instructions); D6c: src/mcp/tools/mail.ts is deleted; S3: + tool-catalog.ts (as for calendar)
      // The IMAP local-id codec: the gateway's id decoder, the IMAP connector, and the mail filter (which mailbox an id
      // names, and the description of a folder that is not listed).
      [LOCAL_ID]: ['src/connectors/imap/index.ts', 'src/gateway/ids.ts', 'src/gateway/mail-filter/enforce.ts', 'src/gateway/mail-filter/missing.ts'],
    });
    const live = valueImportClosure(SRC_FILES, 'src/index.ts').modules;
    expect(live.size).toBeGreaterThan(50);
    expect([...SRC_FILES.keys()].filter((f) => isTarget(f.replace(/\.ts$/, '')) && live.has(f)).sort()).toEqual([
      // D4c-calendar: the eight live calendar category files (never its conformance cases, pinned in source-scan.test.ts).
      'src/categories/calendar/dto.ts', 'src/categories/calendar/entry.ts', 'src/categories/calendar/hooks.ts', 'src/categories/calendar/inspect.ts', 'src/categories/calendar/module.ts',
      'src/categories/calendar/ops/get.ts', 'src/categories/calendar/ops/list.ts', 'src/categories/calendar/ops/write.ts',
      'src/categories/calendar/present/icloud.ts', 'src/categories/calendar/tools.ts', // D6b stage 1: + the entry and the tool specs
      // D4c-contacts: the eight live contacts category files (never its conformance cases). D6b stage 1: + the entry and the tool specs.
      'src/categories/contacts/dto.ts', 'src/categories/contacts/entry.ts', 'src/categories/contacts/hooks.ts', 'src/categories/contacts/index.ts', 'src/categories/contacts/inspect.ts',
      'src/categories/contacts/module.ts', 'src/categories/contacts/ops/get.ts', 'src/categories/contacts/ops/search.ts', 'src/categories/contacts/ops/write.ts', 'src/categories/contacts/tools.ts',
      'src/categories/mail/dto.ts', 'src/categories/mail/entry.ts', 'src/categories/mail/hooks.ts', 'src/categories/mail/module.ts', 'src/categories/mail/ops/compose.ts',
      'src/categories/mail/ops/folders.ts', 'src/categories/mail/ops/linked-gmail.ts', 'src/categories/mail/ops/linked-graph.ts',
      'src/categories/mail/ops/read.ts', 'src/categories/mail/ops/remove.ts', 'src/categories/mail/ops/search.ts',
      'src/categories/mail/ops/update.ts', 'src/categories/mail/present/gmail.ts', 'src/categories/mail/present/graph.ts',
      'src/categories/mail/present/icloud.ts', 'src/categories/mail/tools.ts', 'src/protocols/imap/local-id.ts', // D6b stage 1: + the entry and the tool specs
    ]);
    expect(live.has('src/categories/mail/conformance.ts')).toBe(false);
    for (const f of NEW_FILES) expect(SRC_FILES.has(f), f).toBe(true);
  });
});

describe('mail conformance cases: test material, out of the Worker bundle', () => {
  it('src/categories/mail/conformance.ts is not in the value-import closure of src/index.ts, and no other file under src/ imports it', () => {
    const CASES = 'src/categories/mail/conformance.ts';
    expect(SRC_FILES.has(CASES)).toBe(true);
    const importers: string[] = [];
    for (const [file, src] of SRC_FILES) {
      if (file === CASES) continue;
      for (const r of importsOf(stripSource(src).noComments)) {
        if (r.spec.startsWith('.') && resolveSpec(file, r.spec) === CASES.replace(/\.ts$/, '')) importers.push(`${file}${r.typeOnly ? ' (type)' : ''}`);
      }
    }
    expect(importers).toEqual([]);
    const live = valueImportClosure(SRC_FILES, 'src/index.ts').modules;
    expect(live.size).toBeGreaterThan(50);
    // The pin bites: the category module itself is on the live path (the registry's CATEGORIES table), so an import of
    // the cases from it would put them in the bundle.
    expect(live.has('src/categories/mail/module.ts')).toBe(true);
    expect(live.has(CASES)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The interface can be written under the connector rules

/** Every method and field name of the interface (methods, what the category passes in, what a connector returns). */
const INTERFACE_NAMES: readonly string[] = [
  'listContainers', 'resolveContainer', 'search', 'fetchMessage', 'update', 'saveDraft', 'saveSentCopy', 'threadRef', 'describe', 'snippets', 'found',
  'fresh', 'counts', 'role', 'ref', 'field', 'local', 'container', 'from', 'to', 'subject', 'text', 'since', 'before', 'unreadOnly', 'flaggedOnly',
  'includeSnippets', 'timeZone', 'limit', 'position', 'mode', 'markRead', 'flagged', 'moveTo', 'destinations',
  'name', 'fullName', 'path', 'kind', 'roleHints', 'selectable', 'messages', 'unseen', 'containers', 'containerName', 'receivedAt', 'flags', 'seen',
  'answered', 'draft', 'sizeBytes', 'hasAttachments', 'snippet', 'bytes', 'headerBlock', 'addresses', 'cc', 'headersDecoded', 'items', 'next',
  'positions', 'f', 'uv', 'u', 't', 'envelope', 'results', 'ok', 'newLocal', 'error', 'firstFatal', 'code', 'detail', 'reason', 'retryAfterSec', 'hint',
];

/** A connector implementing every MailConnector method with trivial bodies, written as the IMAP connector would be. */
const SKELETON = String.raw`import type { ComposedMessage, ConnectorHandles, LocalId } from '../../gateway/contract';
import type {
  MailAppendOptions, MailChange, MailConnector, MailContainerDto, MailContainerRef, MailDescribeItemDto, MailDescribeOptions, MailEnvelopeDto,
  MailFetchOptions, MailListOptions, MailPageRequest, MailQuery, MailUpdateOptions, MailUpdateResultDto,
} from '../../categories/mail/dto';
import { asLocal, BridgeError } from '../../gateway/kit';
import {
  mailboxLocalOfMessage, packImapPosition, packMailboxLocal, packMessageLocal, unpackImapPosition, unpackMailboxLocal, unpackMessageLocal,
} from '../../protocols/imap/local-id';

function containerOf(name: string): MailContainerDto {
  const local = packMailboxLocal(name);
  if (local === null) throw new BridgeError('internal');
  return { local: asLocal(local), name, fullName: name, path: [name], kind: 'folder', role: null, roleHints: [], selectable: true, messages: null, unseen: null };
}

function envelopeOf(name: string, uv: number, uid: number, header: Uint8Array | null): MailEnvelopeDto {
  const local = packMessageLocal(name, uv, uid);
  const box = packMailboxLocal(name);
  if (local === null || box === null) throw new BridgeError('internal');
  return {
    local: asLocal(local), containers: [asLocal(box)], containerName: name, receivedAt: null,
    flags: { seen: false, flagged: false, answered: false, draft: false }, sizeBytes: null, hasAttachments: null, snippet: null, headerBlock: header,
  };
}

export function create(h: ConnectorHandles<unknown>): MailConnector {
  const imap = h.imap;
  if (imap === undefined) throw new BridgeError('unsupported', { reason: 'no_imap' });
  return {
    listContainers: async (o?: MailListOptions) => imap('read', async (s) => {
      const view = await s.folders(o !== undefined && o.fresh === true ? { fresh: true } : {});
      const out: MailContainerDto[] = [];
      for (const e of view.entries) {
        const c = containerOf(e.name);
        if (o !== undefined && o.counts === true) {
          const st = await s.status(e.name);
          out.push({ ...c, messages: st.messages, unseen: st.unseen });
        } else {
          out.push(c);
        }
      }
      return out;
    }),
    resolveContainer: async (ref: MailContainerRef) => imap('read', async (s) => {
      if ('role' in ref) return containerOf(await s.roleFolder(ref.role));
      if ('ref' in ref) return containerOf(await s.resolveFolder(ref.ref, ref.field));
      const name = unpackMailboxLocal(ref.local);
      if (name === null) throw new BridgeError('internal');
      return containerOf(name);
    }),
    search: async (q: MailQuery, page: MailPageRequest) => imap('read', async (s) => {
      const name = unpackMailboxLocal(q.container);
      if (name === null) throw new BridgeError('internal');
      const at = page.position === null ? null : unpackImapPosition(page.position);
      if (page.position !== null && at === null) throw new BridgeError('invalid_input', { field: 'cursor' });
      const sel = await s.examine(name, at === null ? {} : { expectUidValidity: at.uv });
      const found = await s.search({
        from: q.from, to: q.to, subject: q.subject, text: q.text, since: q.since, before: q.before,
        unseen: q.unreadOnly, flagged: q.flaggedOnly, uidBelow: at === null ? undefined : at.u,
      }, page.limit);
      const sums = await s.fetchSummaries(found.uids, q.includeSnippets ? { snippetBytes: 16384 } : {});
      const items = sums.map((m) => envelopeOf(sel.name, sel.uidValidity, m.uid, m.header));
      const last = found.uids.at(-1);
      const next = found.more && last !== undefined && last > 1 ? packImapPosition(sel.name, sel.uidValidity, last) : null;
      return { items, next };
    }),
    fetchMessage: async (id: LocalId, o: MailFetchOptions) => imap('read', async (s) => {
      const ref = unpackMessageLocal(id);
      if (ref === null) throw new BridgeError('internal');
      const field = o.mode === 'original' ? o.field : undefined;
      const sel = await s.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
      const size = await s.fetchSize(ref.uid);
      if (size === null) throw new BridgeError('not_found', field === undefined ? {} : { field });
      const raw = await s.fetchBody(ref.uid);
      if (raw === null) throw new BridgeError('not_found');
      if (o.mode === 'get') return { mode: 'get', bytes: raw, sizeBytes: size, envelope: envelopeOf(sel.name, sel.uidValidity, ref.uid, null) };
      return { mode: o.mode, bytes: raw, sizeBytes: size };
    }),
    update: async (ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions) => imap('write', async (s) => {
      const routes = new Map<string, LocalId | null>();
      if (o !== undefined && o.destinations !== undefined) {
        for (const [source, target] of Object.entries(o.destinations)) routes.set(source, target === null ? null : target.local);
      }
      const results: MailUpdateResultDto[] = [];
      for (const id of ids) {
        const ref = unpackMessageLocal(id);
        const source = mailboxLocalOfMessage(id);
        if (ref === null || source === null) throw new BridgeError('internal');
        const sel = await s.select(ref.mailbox);
        if (change.markRead !== undefined) await s.storeFlags([ref.uid], change.markRead ? '+' : '-', ['\\Seen']);
        if (change.flagged !== undefined) await s.storeFlags([ref.uid], change.flagged ? '+' : '-', ['\\Flagged']);
        const to = change.moveTo !== undefined ? change.moveTo.local : routes.get(source) ?? null;
        const dest = to === null ? null : unpackMailboxLocal(to);
        if (dest === null || dest === sel.name) {
          results.push({ local: id, ok: true, newLocal: null, error: null });
          continue;
        }
        const moved = await s.move([ref.uid], dest);
        const pair = moved.newUids.find((p) => p.at(0) === ref.uid);
        const nu = pair === undefined ? undefined : pair.at(1);
        const newLocal = moved.uidValidity === null || nu === undefined ? null : packMessageLocal(dest, moved.uidValidity, nu);
        results.push({ local: id, ok: true, newLocal: newLocal as LocalId | null, error: null });
      }
      return { results, firstFatal: null };
    }),
    saveDraft: async (m: ComposedMessage, o: MailAppendOptions) => imap('write', async (s) => {
      const name = unpackMailboxLocal(o.container.local);
      if (name === null) throw new BridgeError('internal');
      const a = await s.append(name, m.bytes, ['\\Seen', '\\Draft']);
      return { local: a === null ? null : packMessageLocal(name, a.uidValidity, a.uid) as LocalId | null };
    }),
    saveSentCopy: async (m: ComposedMessage, o: MailAppendOptions) => imap('write', async (s) => {
      const name = unpackMailboxLocal(o.container.local);
      if (name === null) throw new BridgeError('internal');
      const a = await s.append(name, m.bytes, ['\\Seen']);
      return { local: a === null ? null : packMessageLocal(name, a.uidValidity, a.uid) as LocalId | null };
    }),
    threadRef: async (id: LocalId) => (id.length > 0 ? null : null),
    describe: async (ids: readonly LocalId[], o: MailDescribeOptions) => imap('read', async (s) => {
      const items: MailDescribeItemDto[] = [];
      for (const id of ids) {
        const ref = unpackMessageLocal(id);
        if (ref === null) throw new BridgeError('internal');
        const sel = await s.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
        const sums = await s.fetchSummaries([ref.uid], o.snippets ? { snippetBytes: 16384 } : {});
        const m = sums.at(0);
        items.push(m === undefined ? { local: id, found: false, error: 'not_found' } : { local: id, found: true, envelope: envelopeOf(sel.name, sel.uidValidity, m.uid, m.header) });
      }
      return { items };
    }),
  };
}
`;

describe('mail connector interface: implementable under the connector rules', () => {
  it('no method or field name is a name the rules refuse or reserve', () => {
    const refusedNames = new Set<string>([
      ...BANNED_IDENTIFIERS, ...MUTATING_METHODS, ...FREEZE_LIKE, ...GLOBAL_CONFIG_NAMES, ...UNTRUSTED_TEXT_NAMES,
      'constructor', 'prototype', '__proto__', 'getPrototypeOf', 'setPrototypeOf', 'defineProperty', 'defineProperties', 'getOwnPropertyDescriptor',
      'getOwnPropertyDescriptors', 'get', 'set', 'delete', 'window', 'require', 'import', 'config', 'call', 'apply', 'bind', 'then',
    ]);
    expect(INTERFACE_NAMES.filter((n) => refusedNames.has(n))).toEqual([]);
    expect(Object.keys(MAIL_CONNECTOR_METHODS).every((m) => INTERFACE_NAMES.includes(m))).toBe(true);
  });

  it('a skeleton connector implementing every method passes rules C0 to C17 with zero findings, as imap and as icloud-mail', () => {
    for (const m of Object.keys(MAIL_CONNECTOR_METHODS)) expect(SKELETON, m).toContain(`    ${m}: async (`);
    expect(connectorRulesAll('src/connectors/imap/index.ts', SKELETON)).toEqual([]);
    expect(connectorRulesAll('src/connectors/icloud-mail/index.ts', SKELETON)).toEqual([]);
    // Not vacuous: the same skeleton with a forbidden line is flagged.
    expect(connectorRulesAll('src/connectors/imap/index.ts', `${SKELETON}\nexport const leak = fetch;\n`).length).toBeGreaterThan(0);
    expect(connectorRulesAll('src/connectors/imap/index.ts', SKELETON.replace("import type {\n  MailAppendOptions", "import {\n  MailAppendOptions")).length)
      .toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Compile-time cases (tsc --noEmit). Every line under an `@ts-expect-error` must fail to typecheck; nothing here runs.

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Expect<T extends true> = T;
export type ModuleTypeChecks = [
  MailMethodRowsAreExact,
  Expect<Equal<keyof typeof MAIL_CONNECTOR_METHODS, keyof MailConnector>>,
  Expect<Equal<ConnectorOfModule<typeof mailModule>, MailConnector>>,
  Expect<Equal<CapabilityOfModule<typeof mailModule>, MailCapability>>,
];

/** A compiled twin of the skeleton: every method of MailConnector, trivially. */
export function trivialConnector(): MailConnector {
  return {
    listContainers: async () => [],
    resolveContainer: async () => { throw new Error('unused'); },
    search: async () => ({ items: [], next: null }),
    fetchMessage: async (_id, o) => ({ mode: o.mode === 'get' ? 'original' : o.mode, bytes: new Uint8Array(0), sizeBytes: 0 }),
    update: async () => ({ results: [], firstFatal: null }),
    saveDraft: async () => ({ local: null }),
    saveSentCopy: async () => ({ local: null }),
    threadRef: async () => null,
  };
}

export function methodTableTypes(): void {
  type Table = ConnectorMethodTable<MailConnector, MailCapability>;
  const real: Table = MAIL_CONNECTOR_METHODS;
  // A method added to the interface without a row: the real table no longer satisfies the extended interface's table.
  type Extended = MailConnector & { purge?(id: LocalId): Promise<boolean> };
  // @ts-expect-error a method without a row
  const missingRow: ConnectorMethodTable<Extended, MailCapability> = MAIL_CONNECTOR_METHODS;
  // @ts-expect-error a row without a method
  const extraRow: Table = { ...MAIL_CONNECTOR_METHODS, purge: { op: 'write', output: z.boolean(), optional: true } };
  const { threadRef: _dropped, ...withoutThreadRef } = MAIL_CONNECTOR_METHODS;
  // @ts-expect-error a row dropped from the table
  const dropped: Table = withoutThreadRef;
  // @ts-expect-error an optional method declared required
  const wrongOptional: Table = { ...MAIL_CONNECTOR_METHODS, update: { op: 'write', output: MailUpdateOutcomeDto, optional: false } };
  // @ts-expect-error a required method declared optional
  const wrongRequired: Table = { ...MAIL_CONNECTOR_METHODS, search: { op: 'read', output: MailSearchPageDto, optional: true } };
  // @ts-expect-error a schema that parses to another method's result
  const wrongOutput: Table = { ...MAIL_CONNECTOR_METHODS, search: { op: 'read', output: MailFetchedDto, optional: false } };
  // @ts-expect-error a capability outside the mail vocabulary
  const wrongCap: Table = { ...MAIL_CONNECTOR_METHODS, saveDraft: { op: 'write', output: MailAppendedDto, optional: true, requires: 'cal.respond' } };
  // @ts-expect-error a connector missing a required method
  const incomplete: MailConnector = { ...trivialConnector(), search: undefined };
  // @ts-expect-error a connector result outside the model (C§6.1's earlier `headers` field on an envelope)
  const oldShape: MailConnector = { ...trivialConnector(), search: async () => ({ items: [{ headers: {} }], next: null }) };
  void [real, missingRow, extraRow, dropped, wrongOptional, wrongRequired, wrongOutput, wrongCap, incomplete, oldShape];
}
