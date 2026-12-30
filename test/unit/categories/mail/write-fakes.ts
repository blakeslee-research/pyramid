// Test helpers for the mail write operations (src/categories/mail/ops/update.ts and the `remove` operation built on its
// helpers): a fake CHECKED mail connector over a scriptable IMAP folder view, a fake call context with daily quotas
// (capped or only counted), live capabilities and a capturing log, and one recorder that both write into, so a test can
// assert the exact interleaving of connector and context calls with their arguments.
//
// Containers are described the way the specification of the mail model says an IMAP connector describes them (role =
// roleOf over the view's resolved roles; roleHints = every other role the view assigns to a folder that is the
// same folder, the roles the flags of any such entry imply, and the roles the lower-cased name implies; the role itself
// excluded; MAIL_ROLES order): `containerFromView`. The view's roles come from resolveRoles (overrides, then
// SPECIAL-USE, then the name table), exactly as the session computes them. Everything the fake connector returns is
// parsed with the category's DTO schemas first, as the checked wrapper does, so a test only ever sees parse output.
import { BridgeError, type ErrorCode, type SafeDetail } from '../../../../src/core/errors';
import { decodeMessageId, encodeMessageId } from '../../../../src/core/ids';
import {
  MailContainerDto, MailContainerListDto, MailUpdateOutcomeDto, MAIL_ROLES,
  type MailChange, type MailContainerRef, type MailFolderRole, type MailRole, type MailUpdateOptions,
} from '../../../../src/categories/mail/dto';
import type {
  AccountSummary, CallContext, CallPolicy, ComposedMessage, Counter, LocalId, MailCapability, QuotaActionName,
  QuotaRefusalDetail, SafeLogFields,
} from '../../../../src/gateway/contract';
import { MAILBOX_ROLES, isSelectable, resolveFolder, resolveRoles, roleOf, sameFolder, type FolderEntry, type FolderRoles } from '../../../../src/protocols/imap/folders';
import { packMailboxLocal, packMessageLocal, unpackMailboxLocal } from '../../../../src/protocols/imap/local-id';
import type { MailboxRole } from '../../../../src/core/config';

// =====================================================================================================================
// The recorder

export type FakeActor = 'conn' | 'ctx';
export interface FakeEvent { readonly by: FakeActor; readonly method: string; readonly args: readonly unknown[] }

/** Every connector and context call, in order, with its arguments as passed. */
export class CallRecorder {
  readonly events: FakeEvent[] = [];
  record(by: FakeActor, method: string, args: readonly unknown[]): void {
    this.events.push({ by, method, args });
  }
  /** `conn.update`, `ctx.quota`, … in order. */
  names(): string[] {
    return this.events.map((e) => `${e.by}.${e.method}`);
  }
  /** [name, ...args] per event (deep-equal friendly). */
  calls(): unknown[][] {
    return this.events.map((e) => [`${e.by}.${e.method}`, ...e.args]);
  }
}

// =====================================================================================================================
// Folder views and containers (the documented IMAP rule)

export interface FakeView { readonly entries: readonly FolderEntry[]; readonly roles: FolderRoles }

/** One LIST entry (delimiter '/' unless given). */
export function folder(name: string, flags: readonly string[] = [], delimiter: string | null = '/'): FolderEntry {
  return { name, delimiter, flags: [...flags] };
}

/** A view with the session's role resolution (resolveRoles with the binding's overrides). */
export function viewOf(entries: readonly FolderEntry[], overrides: Readonly<Partial<Record<MailboxRole, string>>> = {}): FakeView {
  return { entries, roles: resolveRoles(entries, overrides) };
}

/** iCloud's standard folders (as the service tests' ICLOUD_FOLDERS), plus a user folder. */
export const ICLOUD_ENTRIES: readonly FolderEntry[] = Object.freeze([
  folder('INBOX'), folder('Drafts', ['\\Drafts']), folder('Sent Messages', ['\\Sent']), folder('Deleted Messages', ['\\Trash']),
  folder('Junk', ['\\Junk']), folder('Archive', ['\\Archive']), folder('Receipts'),
]);

const FLAG_ROLES: Readonly<Record<string, MailRole>> = {
  '\\sent': 'sent', '\\drafts': 'drafts', '\\trash': 'trash', '\\junk': 'junk', '\\archive': 'archive',
};
const NAME_ROLES: Readonly<Record<string, MailRole>> = {
  drafts: 'drafts', sent: 'sent', 'sent messages': 'sent', trash: 'trash', 'deleted messages': 'trash',
};

/** role and roleHints of the container named `name` in `view`, by the documented rule. */
export function rolesFromView(view: FakeView, name: string): { role: MailRole | null; roleHints: MailRole[] } {
  const role: MailRole | null = roleOf(name, view.roles);
  const held = new Set<MailRole>();
  for (const r of MAILBOX_ROLES) {
    const n = view.roles[r];
    if (n !== null && n !== undefined && sameFolder(n, name)) held.add(r);
  }
  for (const e of view.entries) {
    if (!sameFolder(e.name, name)) continue;
    for (const f of e.flags) {
      const r = Object.prototype.hasOwnProperty.call(FLAG_ROLES, f.toLowerCase()) ? FLAG_ROLES[f.toLowerCase()] : undefined;
      if (r !== undefined) held.add(r);
    }
  }
  const lower = name.toLowerCase();
  const byName = Object.prototype.hasOwnProperty.call(NAME_ROLES, lower) ? NAME_ROLES[lower] : undefined;
  if (byName !== undefined) held.add(byName);
  if (role !== null) held.delete(role);
  return { role, roleHints: MAIL_ROLES.filter((r) => held.has(r)) };
}

/** The container DTO an IMAP connector returns for `name` (fullName exactly as given: what resolveFolder or roleFolder
 *  answered, or a listed name). An unlisted name is selectable, with hints from the view's roles and its name only. */
export function containerFromView(view: FakeView, name: string): MailContainerDto {
  const local = packMailboxLocal(name);
  if (local === null) throw new Error(`no container local for a test name of ${name.length} units`);
  const entry = view.entries.find((e) => sameFolder(e.name, name));
  const delimiter = entry?.delimiter ?? null;
  const path = delimiter === null ? [name] : name.split(delimiter);
  const { role, roleHints } = rolesFromView(view, name);
  return {
    local: local as LocalId, name: path[path.length - 1] ?? name, fullName: name, path, kind: 'folder', role, roleHints,
    selectable: entry === undefined ? true : isSelectable(entry), messages: null, unseen: null,
  };
}

/** A container built by hand (role and hints as given), for tests of the role tests themselves. */
export function bareContainer(name: string, role: MailRole | null, roleHints: readonly MailRole[] = []): MailContainerDto {
  return MailContainerDto.parse({
    local: packMailboxLocal(name), name, fullName: name, path: [name], kind: 'folder', role, roleHints: [...roleHints],
    selectable: true, messages: null, unseen: null,
  });
}

/** S2: a REST container as the graph-mail and gmail-mail connectors describe one (`wk:archive`, `id:<folder id>`,
 *  `TRASH`, a label id, `*`), no counts. */
export function restContainer(local: string, name: string, role: MailRole | null, roleHints: readonly MailRole[] = []): MailContainerDto {
  return MailContainerDto.parse({
    local, name, fullName: name, path: [name], kind: 'folder', role, roleHints: [...roleHints], selectable: true, messages: null, unseen: null,
  });
}

// =====================================================================================================================
// Ids

/** The mail tools' message id. */
export function msgId(mailbox: string, uidValidity: number, uid: number): string {
  return encodeMessageId(mailbox, uidValidity, uid);
}
/** The facade's validated ref of an id (what its updateArg returns per id: messageIdArg's `{ id, ...decodeMessageId(id) }`). */
export function refOf(id: string): { id: string; mailbox: string; uidValidity: number; uid: number } {
  return { id, ...decodeMessageId(id) };
}
/** The facade's validated non-remove request (updateArg's result) for these ids and actions. */
export function updateArgs(ids: readonly string[], a: { markRead?: boolean; flagged?: boolean; moveTo?: string; trash?: boolean } = {}):
{ refs: ReturnType<typeof refOf>[]; markRead?: boolean; flagged?: boolean; moveTo?: string; trash: boolean; remove: boolean } {
  return {
    refs: ids.map(refOf), trash: a.trash === true, remove: false,
    ...(a.markRead !== undefined ? { markRead: a.markRead } : {}), ...(a.flagged !== undefined ? { flagged: a.flagged } : {}),
    ...(a.moveTo !== undefined ? { moveTo: a.moveTo } : {}),
  };
}
/** A message's LocalId (the tool's id without `m1.`). */
export function localOf(id: string): LocalId {
  return id.slice(3) as LocalId;
}
/** A container's LocalId. */
export function boxLocal(name: string): LocalId {
  const l = packMailboxLocal(name);
  if (l === null) throw new Error('no container local');
  return l as LocalId;
}

// =====================================================================================================================
// Update outcomes

export interface FakeResult { local: string; ok: boolean; newLocal: string | null; error: ErrorCode | null }
export const ok = (local: string, newLocal: string | null = null): FakeResult => ({ local, ok: true, newLocal, error: null });
export const failed = (local: string, error: ErrorCode): FakeResult => ({ local, ok: false, newLocal: null, error });
/** A moved message's new local: packMessageLocal(destination name, its UIDVALIDITY, the new UID). */
export function movedLocal(dest: string, uidValidity: number, uid: number): string {
  const l = packMessageLocal(dest, uidValidity, uid);
  if (l === null) throw new Error('no message local');
  return l;
}
export interface FakeOutcome { results: FakeResult[]; firstFatal: { code: ErrorCode; detail: SafeDetail } | null }
/** Every id ok, not moved. */
export function allOk(ids: readonly string[]): FakeOutcome {
  return { results: ids.map((l) => ok(l)), firstFatal: null };
}

// =====================================================================================================================
// The fake checked connector

export type FakeUpdate = (ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions) => FakeOutcome | Promise<FakeOutcome>;

export interface FakeConnectorOptions {
  /** The folder view the resolutions and listings read (replace `view` on the fake between calls to simulate a re-list). */
  view?: FakeView;
  /** Overrides resolveContainer: return a container, throw, or return undefined to fall back to the view. */
  resolve?: (ref: MailContainerRef) => MailContainerDto | undefined;
  /** The update's outcome (default: every id ok, nothing moved). Throw a BridgeError to make the method throw. */
  update?: FakeUpdate;
  /** Leave the optional `update` method out (a provider without writes). */
  withoutUpdate?: boolean;
}

/** The fake connector: every result parsed by its DTO schema (a failed parse is
 *  upstream_unavailable{connector_output_invalid}, as the checked wrapper reports it). */
export interface FakeMailConnector {
  view: FakeView;
  listContainers(o?: { fresh?: boolean; counts?: boolean }): Promise<MailContainerDto[]>;
  resolveContainer(ref: MailContainerRef): Promise<MailContainerDto>;
  search(): Promise<never>;
  fetchMessage(): Promise<never>;
  update?(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions): Promise<MailUpdateOutcomeDto>;
}

function checked<T>(schema: { safeParse(v: unknown): { success: true; data: T } | { success: false } }, v: unknown): T {
  const r = schema.safeParse(v);
  if (!r.success) throw new BridgeError('upstream_unavailable', { reason: 'connector_output_invalid' });
  return r.data;
}

function resolveFromView(view: FakeView, ref: MailContainerRef): MailContainerDto {
  if ('role' in ref) {
    const name = view.roles[ref.role as MailFolderRole];
    if (name === null || name === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
    return containerFromView(view, name);
  }
  if ('ref' in ref) return containerFromView(view, resolveFolder(ref.ref, view.entries, view.roles, ref.field));
  const name = unpackMailboxLocal(ref.local);
  if (name === null) throw new BridgeError('internal');
  return containerFromView(view, name);
}

export function fakeConnector(rec: CallRecorder, o: FakeConnectorOptions = {}): FakeMailConnector {
  const conn: FakeMailConnector = {
    view: o.view ?? viewOf(ICLOUD_ENTRIES),
    async listContainers(lo) {
      rec.record('conn', 'listContainers', lo === undefined ? [] : [lo]);
      return checked(MailContainerListDto, conn.view.entries.map((e) => containerFromView(conn.view, e.name)));
    },
    async resolveContainer(ref) {
      rec.record('conn', 'resolveContainer', [ref]);
      const scripted = o.resolve?.(ref);
      return checked(MailContainerDto, scripted ?? resolveFromView(conn.view, ref));
    },
    async search() {
      rec.record('conn', 'search', []);
      throw new Error('search is not used by the write operations');
    },
    async fetchMessage() {
      rec.record('conn', 'fetchMessage', []);
      throw new Error('fetchMessage is not used by the write operations');
    },
  };
  if (o.withoutUpdate !== true) {
    conn.update = async (ids, change, uo) => {
      rec.record('conn', 'update', uo === undefined ? [[...ids], change] : [[...ids], change, uo]);
      const out = o.update !== undefined ? await o.update(ids, change, uo) : allOk(ids);
      return checked(MailUpdateOutcomeDto, out);
    };
  }
  return conn;
}

// =====================================================================================================================
// The fake call context

export interface FakeContextOptions {
  /** Daily caps per action; absent or null = no cap (counted only). */
  caps?: Partial<Record<QuotaActionName, number | null>>;
  /** Today's usage before the call. */
  used?: Partial<Record<QuotaActionName, number>>;
  /** The call's live capabilities (default: every mail capability). */
  capabilities?: readonly MailCapability[];
  /** Actions whose state call fails: with a cap → internal{state_unavailable}; without → logged, not blocking. */
  failing?: readonly QuotaActionName[];
}

const ALL_MAIL_CAPS: readonly MailCapability[] = [
  'mail.containers.folders', 'mail.ids.stable', 'mail.search.substring', 'mail.search.unread', 'mail.search.flagged',
  'mail.search.ordered', 'mail.update.move', 'mail.draft', 'mail.send', 'mail.sentCopy.client',
];

const notUsed = (what: string): never => { throw new Error(`${what} is not used by the write operations`); };

/** The fake context, with its quota usage readable (`used`) and its log lines (`logs`). */
export interface FakeMailContext extends CallContext<MailCapability> {
  readonly used: Map<QuotaActionName, number>;
  readonly logs: { code: string; fields: SafeLogFields }[];
}

export function fakeContext(rec: CallRecorder, o: FakeContextOptions = {}): FakeMailContext {
  const used = new Map<QuotaActionName, number>();
  for (const [k, v] of Object.entries(o.used ?? {})) used.set(k as QuotaActionName, v as number);
  const logs: { code: string; fields: SafeLogFields }[] = [];
  const caps = new Set<MailCapability>(o.capabilities ?? ALL_MAIL_CAPS);
  const account: AccountSummary = { id: 'icloud', label: 'iCloud', tags: [], address: 'owner@icloud.com', selfAddresses: [], timeZone: 'UTC' };
  const policy: CallPolicy = { readOnly: false, draftOnly: false, allowlist: { set: new Set(), invalid: false }, caps: [] };
  const counter: Counter = { take: () => true, remaining: 0 };
  const capOf = (a: QuotaActionName): number | null => o.caps?.[a] ?? null;
  return {
    used, logs,
    tool: 'mail_update', account, caps, policy,
    ids: { encode: () => notUsed('ids.encode') },
    deadlineAt: Number.MAX_SAFE_INTEGER, signal: new AbortController().signal, budget: { expansionIterations: counter },
    log: {
      event(code, fields) {
        rec.record('ctx', 'log', [code, fields]);
        logs.push({ code, fields });
      },
      line() {
        // no write operation writes a line yet
      },
    },
    idempotencyKey: null,
    clientId: () => notUsed('clientId'),
    async quota(action: QuotaActionName, n: number, detail?: QuotaRefusalDetail) {
      rec.record('ctx', 'quota', detail === undefined ? [action, n] : [action, n, detail]);
      const cap = capOf(action);
      const failing = o.failing?.includes(action) === true;
      if (cap === null) {
        if (!failing) used.set(action, (used.get(action) ?? 0) + n);
        return;
      }
      if (failing) throw new BridgeError('internal', { reason: 'state_unavailable' });
      const u = used.get(action) ?? 0;
      if (u + n > cap) throw new BridgeError('daily_cap_reached', { ...(detail ?? {}), limit: cap });
      used.set(action, u + n);
    },
    async quotaAllows() { return notUsed('quotaAllows'); },
    outbound: () => notUsed('outbound'),
    compose: (): ComposedMessage => notUsed('compose'),
    snapshotOf: () => null,
    backup: async () => notUsed('backup'),
    send: async () => notUsed('send'),
    claimOnce: async () => notUsed('claimOnce'),
    releaseOnce: async () => notUsed('releaseOnce'),
    async liveCapabilities() {
      rec.record('ctx', 'liveCapabilities', []);
      return new Set(caps);
    },
  };
}
