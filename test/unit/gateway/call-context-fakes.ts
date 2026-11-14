// Test helpers for call-context.test.ts and session-scope.test.ts (src/gateway/call-context.ts, session-scope.ts).
//
//  - fakeMailConnector(impl): a mail connector built with the REAL kit (defineConnector) over the REAL `icloud-mail`
//    declaration, so the real route checker compiles and binds it and the real handle factory serves it. Each method the
//    test scripts receives the connector's handles first; a required method the test does not script throws a plain
//    Error (never expected to run). The record lists every handles object create() received and every call (with the
//    arguments exactly as the connector got them). useConnector() installs it through the call context's test hook.
//  - todayListContainers / todayFlagUpdate: what the IMAP connector does for a listing (with the old service's STATUS
//    loop) and for a flags-only update (the old service's updateGroup without a destination), over h.imap, so a call
//    through runMailCall can be compared with the old service on the same transcript. "The old service" is
//    src/mail/service.ts at commit 20dd784, kept as the frozen test oracle test/oracle/mail-service-head.ts.
//  - fakeSession(kind): a session handle with the surface withImapSession hands out (read or write), each method
//    answering from a script, for the scope's own tests.
//  - doCalls(state): the Durable Object calls of a run, with the random lease holder replaced by `<holder>`.
//  - alterLater(delay, act): a connector's write to a value it threw, `delay` microtasks (or one macrotask) later.
import { BridgeError } from '../../../src/core/errors';
import type { FakeState } from '../../fakes/fake-state';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import type {
  AnyConnectorManifest, ConnectorHandles, ImapFolderView, ImapReadSession, ImapSessionKind, ImapWriteSession, LocalId,
} from '../../../src/gateway/contract';
import { __setMailConnectorsForTest } from '../../../src/gateway/call-context';
import { defineConnector } from '../../../src/gateway/kit';
import type { MailConnector, MailContainerDto, MailRole, MailUpdateOutcomeDto } from '../../../src/categories/mail/dto';
import { isSelectable, roleOf } from '../../../src/protocols/imap/folders';
import { packMailboxLocal, unpackMessageLocal } from '../../../src/protocols/imap/local-id';

export type FakeHandles = ConnectorHandles<unknown>;
type Impl = (h: FakeHandles, ...args: never[]) => unknown;
export type FakeImpl = Partial<Record<keyof MailConnector, Impl>>;

export interface FakeRecord {
  /** Every handles object create() received, in order (one per attempt). */
  readonly handles: FakeHandles[];
  /** Every connector object create() returned, in order. */
  readonly made: object[];
  /** Every method call, with the arguments exactly as the connector received them. */
  readonly calls: { readonly method: string; readonly args: readonly unknown[] }[];
  /** How many times `capabilities(h)` ran. */
  capabilityCalls: number;
}

export interface FakeConnectorOptions {
  /** The connector's live capabilities (default: the declaration's base capabilities plus mail.update.move). */
  readonly capabilities?: (h: FakeHandles) => unknown;
  /** Replaces the object create() returns (to test malformed connectors). */
  readonly make?: (h: FakeHandles, record: FakeRecord) => unknown;
}

const REQUIRED: readonly (keyof MailConnector)[] = ['listContainers', 'resolveContainer', 'search', 'fetchMessage'];
const OPTIONAL: readonly (keyof MailConnector)[] = ['update', 'saveDraft', 'saveSentCopy', 'threadRef'];

/** A connector over the real icloud-mail declaration whose methods run `impl` (handles first). */
export function fakeMailConnector(impl: FakeImpl, o: FakeConnectorOptions = {}): { manifest: AnyConnectorManifest; record: FakeRecord } {
  const record: FakeRecord = { handles: [], made: [], calls: [], capabilityCalls: 0 };
  const manifest = defineConnector(icloudMail, {
    capabilities: async (h) => {
      record.capabilityCalls++;
      if (o.capabilities !== undefined) return o.capabilities(h as FakeHandles) as never;
      return [...icloudMail.baseCapabilities, 'mail.update.move'];
    },
    create: (h) => {
      record.handles.push(h as FakeHandles);
      if (o.make !== undefined) {
        const made = o.make(h as FakeHandles, record);
        record.made.push(made as object);
        return made as MailConnector;
      }
      const conn: Record<string, unknown> = {};
      for (const m of [...REQUIRED, ...OPTIONAL]) {
        const f = impl[m];
        if (f === undefined) {
          if (REQUIRED.includes(m)) conn[m] = async () => { throw new Error(`fake connector: ${m} not scripted`); };
          continue;
        }
        conn[m] = (...args: unknown[]) => {
          record.calls.push({ method: m, args });
          return (f as (h: FakeHandles, ...a: unknown[]) => unknown)(h as FakeHandles, ...args);
        };
      }
      record.made.push(conn);
      return conn as unknown as MailConnector;
    },
  });
  return { manifest: manifest as unknown as AnyConnectorManifest, record };
}

/** Installs `manifest` as the `icloud-mail` connector for runMailCall (the call context's test hook). */
export function useConnector(manifest: AnyConnectorManifest): void {
  __setMailConnectorsForTest({ 'icloud-mail': manifest });
}

/** Restores the registry (call in afterEach). */
export function restoreConnectors(): void {
  __setMailConnectorsForTest(null);
}

// ---------------------------------------------------------------------------------------------------------------------
// Connector methods equivalent to the old service (the IMAP connector's work, over h.imap)

/** A container DTO from a folder of the session's view (role from the session's resolved roles, no hints). */
export function containerOf(e: ImapFolderView['entries'][number], view: ImapFolderView, messages: number | null, unseen: number | null): MailContainerDto {
  const path = e.delimiter !== null && e.delimiter !== '' ? e.name.split(e.delimiter) : [e.name];
  return {
    local: packMailboxLocal(e.name) as LocalId, name: path[path.length - 1]!, fullName: e.name, path, kind: 'folder',
    role: roleOf(e.name, view.roles) as MailRole | null, roleHints: [], selectable: isSelectable(e), messages, unseen,
  };
}

/** listContainers: the session's folder view; with `counts`, the old service's STATUS loop (its listFolders). */
export async function todayListContainers(h: FakeHandles, o?: { counts?: boolean; fresh?: boolean }): Promise<MailContainerDto[]> {
  return h.imap!('read', async (s) => {
    const view = await s.folders(o?.fresh === true ? { fresh: true } : undefined);
    const out: MailContainerDto[] = [];
    let statusCalls = 0;
    let vanished = false;
    for (const e of view.entries) {
      let messages: number | null = null;
      let unseen: number | null = null;
      if (o?.counts === true && isSelectable(e) && statusCalls < 200 && h.deadlineAt - h.now() > 5_000) {
        statusCalls++;
        try {
          const st = await s.status(e.name);
          messages = st.messages;
          unseen = st.unseen;
        } catch (err) {
          if (!(err instanceof BridgeError) || !s.usable) throw err;
          if (err.code === 'not_found') vanished = true;
        }
      }
      out.push(containerOf(e, view, messages, unseen));
    }
    if (vanished) await s.forgetFolders();
    return out;
  });
}

/** update without a destination: the old service's updateGroup per mailbox group (SELECT, presence FETCH, STORE + then -). */
export async function todayFlagUpdate(h: FakeHandles, ids: readonly LocalId[], change: { markRead?: boolean; flagged?: boolean }): Promise<MailUpdateOutcomeDto> {
  return h.imap!('write', async (s) => {
    const groups = new Map<string, { local: LocalId; uv: number; uid: number }[]>();
    for (const local of ids) {
      const p = unpackMessageLocal(local);
      if (p === null) throw new BridgeError('internal');
      const g = groups.get(p.mailbox);
      const ref = { local, uv: p.uidValidity, uid: p.uid };
      if (g === undefined) groups.set(p.mailbox, [ref]);
      else g.push(ref);
    }
    const results: MailUpdateOutcomeDto['results'][number][] = [];
    for (const [mailbox, refs] of groups) {
      const sel = await (s as ImapWriteSession).select(mailbox);
      const live = refs.filter((r) => {
        if (r.uv === sel.uidValidity) return true;
        results.push({ local: r.local, ok: false, newLocal: null, error: 'stale_id' });
        return false;
      });
      if (live.length === 0) continue;
      const present = new Set((await s.fetchSummaries(live.map((r) => r.uid))).map((m) => m.uid));
      const targets = live.filter((r) => {
        if (present.has(r.uid)) return true;
        results.push({ local: r.local, ok: false, newLocal: null, error: 'not_found' });
        return false;
      });
      if (targets.length === 0) continue;
      const uids = targets.map((t) => t.uid);
      const plus: ('\\Seen' | '\\Flagged')[] = [];
      const minus: ('\\Seen' | '\\Flagged')[] = [];
      if (change.markRead !== undefined) (change.markRead ? plus : minus).push('\\Seen');
      if (change.flagged !== undefined) (change.flagged ? plus : minus).push('\\Flagged');
      if (plus.length > 0) await (s as ImapWriteSession).storeFlags(uids, '+', plus);
      if (minus.length > 0) await (s as ImapWriteSession).storeFlags(uids, '-', minus);
      for (const t of targets) results.push({ local: t.local, ok: true, newLocal: null, error: null });
    }
    return { results, firstFatal: null };
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// A scripted session handle (the scope's own tests)

export interface FakeSession {
  readonly session: ImapReadSession | ImapWriteSession;
  /** Every method called, in order. */
  readonly calls: string[];
  /** Makes `method` throw (synchronously for hasCapability, else reject with) the value `make()` returns. */
  fail(method: string, make: () => unknown): void;
}

const READ_SURFACE = ['capability', 'hasCapability', 'status', 'examine', 'search', 'fetchSummaries', 'fetchSize', 'fetchBody',
  'folders', 'resolveFolder', 'roleFolder', 'forgetFolders'];
const WRITE_SURFACE = ['select', 'storeFlags', 'move', 'append'];

/** A frozen session handle shaped as withImapSession's (`s.imap`); each method records its call and answers `null`. */
export function fakeSession(kind: ImapSessionKind): FakeSession {
  const calls: string[] = [];
  const failures = new Map<string, () => unknown>();
  const h: Record<string, unknown> = {};
  for (const m of [...READ_SURFACE, ...(kind === 'write' ? WRITE_SURFACE : [])]) {
    h[m] = m === 'hasCapability'
      ? (name: string) => {
        calls.push(m);
        const f = failures.get(m);
        if (f !== undefined) throw f();
        return name === 'MOVE';
      }
      : async () => {
        calls.push(m);
        const f = failures.get(m);
        if (f !== undefined) throw f();
        return null;
      };
  }
  Object.defineProperty(h, 'usable', { enumerable: true, get: () => true });
  return {
    session: Object.freeze(h) as unknown as ImapReadSession | ImapWriteSession,
    calls,
    fail: (method, make) => { failures.set(method, make); },
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// Recordings

/** The Durable Object calls of a run, `[method, ...args]`, the random lease holder (`<cid>.<token>`) replaced. */
export function doCalls(state: FakeState): unknown[][] {
  return state.calls.map((c) => {
    const args = (c.method === 'acquireLease' || c.method === 'releaseLease')
      ? c.args.map((a, i) => (i === 1 ? '<holder>' : a))
      : c.args;
    return [c.method, ...args];
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// A connector's write after the fact (the reviewer's probe of a core error altered after the sanitizer checked it)

/** How long after a value was thrown a hostile connector alters it: a number of microtasks, or one macrotask. */
export type AlterDelay = number | 'macrotask';
/** The probe's delays: 0 (the alteration lands before the sanitizer's check), 1, 2, 5 and 40 microtasks (after it),
 *  and a macrotask (after the whole call has returned). */
export const ALTER_DELAYS: readonly AlterDelay[] = [0, 1, 2, 5, 40, 'macrotask'];

/**
 * What a connector that rethrows an error can still do to it: an un-awaited async function that waits `delay`
 * microtasks (0: it acts synchronously, before the rethrow), or one macrotask, then runs `act`. Resolves 'done' when the
 * write took, 'refused' when it threw a TypeError (a frozen object, in this strict-mode module); never rejects with
 * anything else unnoticed (another failure rejects the promise).
 */
export function alterLater(delay: AlterDelay, act: () => void): Promise<'done' | 'refused'> {
  return (async (): Promise<'done' | 'refused'> => {
    if (delay === 'macrotask') await new Promise((r) => setTimeout(r, 0));
    else for (let i = 0; i < delay; i++) await undefined;
    try {
      act();
      return 'done';
    } catch (e) {
      if (e instanceof TypeError) return 'refused';
      throw e;
    }
  })();
}

/** Every value reachable from `root` through own data properties (objects and functions included), up to `depth`. */
export function reachable(root: unknown, depth = 8): unknown[] {
  const out: unknown[] = [];
  const seen = new Set<unknown>();
  const walk = (v: unknown, d: number): void => {
    out.push(v);
    if (v === null || (typeof v !== 'object' && typeof v !== 'function') || seen.has(v) || d >= depth) return;
    seen.add(v);
    for (const k of Reflect.ownKeys(v as object)) {
      const desc = Object.getOwnPropertyDescriptor(v as object, k);
      if (desc !== undefined && 'value' in desc) walk(desc.value, d + 1);
    }
  };
  walk(root, 0);
  return out;
}
