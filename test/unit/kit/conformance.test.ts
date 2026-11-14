// The conformance kit (test/kit/conformance.ts) and the mail conformance suite (src/categories/mail/conformance.ts),
// proven in both directions:
//  1. a REFERENCE mail connector passes every mail case, through the real runner, for both IMAP declarations
//     (`icloud-mail` and `imap`);
//  2. the cases can FAIL, in two senses that are not the same and are stated apart: (a) a connector whose every method
//     refuses fails every mail case that runs (60 of the 61; the capability-gated one is skipped) - but each for that
//     refusal, which proves only that no case passes vacuously, not that its own check has teeth; (b) each deliberately
//     broken variant of the reference connector fails the case written for its flaw, for a PINNED reason (the start of
//     that case's failure message), and the exact set of cases it fails is pinned. (b) covers the cases listed in FLAWS;
//     the others have no targeted variant (section 2 says which). The number and the ids of the mail cases are pinned.
//
// =====================================================================================================================
// THE REFERENCE CONNECTOR BELOW IS A TEST REFERENCE, NOT THE PRODUCT. It lives in a test file, so the connector source
// rules (C0-C17, test/security/scan-lib.ts connectorRulesAll) do not apply to it, and it uses idioms they refuse:
//  - `in` checks and computed member access on arguments (`'role' in ref`, `o.destinations[key]`): rule C5 refuses
//    computed access; read a MailContainerRef by narrowing on own data (`ref.role !== undefined` is NOT enough for a
//    union in TS, so write three type guards over `Object.entries(ref)`), and read `destinations` ONLY through
//    `Object.entries(o.destinations)` into your own Map (the contract says so: own properties, null prototype);
//  - `new Map(moved.newUids)` and `.sort()`/`.push()` on arrays built from handle results: build your own arrays first
//    (`const pairs = moved.newUids.map(([a, b]) => [a, b] as const)`), then mutate only those;
//  - closures that write into a shared `Map` passed in as a parameter (`out.set(...)` inside `group`): rule C9/C10
//    treat a parameter as shared; create the result map inside the function that returns it;
//  - `fn.call(...)`, `instanceof BridgeError` on a caught value is fine, but take BridgeError from the KIT
//    (src/gateway/kit) and import contract and dto TYPES only (`import type`);
//  - the broken variants import the core content module (`untrusted`): rule C12 forbids it in connector code.
// What IS faithful, and what the real connectors must reproduce, is the behaviour: the order of commands, the errors and
// their fields, the group order, the COPY fallback and COPYUID handling, the same-mailbox rule, the STATUS loop and its
// deadline rule, role hints and unlisted containers. The real connectors live under src/connectors/{imap,icloud-mail}/.
// =====================================================================================================================
import { describe, expect, it } from 'vitest';
import { MAIL_CONFORMANCE_CONTRACTS } from '../../../src/categories/mail/conformance';
import {
  MAIL_ERROR_FIELDS, MAIL_LINKED_ERRORS, MAIL_ROLES, type MailAppendedDto, type MailChange, type MailConnector, type MailContainerDto,
  type MailContainerRef, type MailEnvelopeDto, type MailErrorDto, type MailFetchOptions, type MailRole, type MailUpdateOptions,
  type MailUpdateResultDto,
} from '../../../src/categories/mail/dto';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { imap as imapDecl } from '../../../src/connectors/imap/manifest';
import { untrusted } from '../../../src/core/content';
import type {
  AnyConnectorManifest, ComposedMessage, ConnectorHandles, ConnectorManifestDecl, ImapFolderView, ImapReadSession, ImapSelected,
  ImapSummary, ImapWriteSession, Json, LocalId,
} from '../../../src/gateway/contract';
import { BridgeError, defineConnector, KIT_LIMITS } from '../../../src/gateway/kit';
import { internalDateToIso, toMailFlags } from '../../../src/protocols/imap/client';
import type { StoreFlag } from '../../../src/protocols/imap/commands';
import { isSelectable, roleOf, sameFolder } from '../../../src/protocols/imap/folders';
import {
  packImapPosition, packMailboxLocal, packMessageLocal, unpackImapPosition, unpackMailboxLocal, unpackMessageLocal,
} from '../../../src/protocols/imap/local-id';
import { conformanceTarget, conformanceVerdicts, KIT_TOOL, runConformance, runConformanceCase, type CaseVerdict } from '../../kit/conformance';
import { CONFORMANCE_SUITES } from '../../kit/suites';
import { mailConformance } from '../../../src/categories/mail/conformance';
import { MAIL_CONNECTOR_METHODS } from '../../../src/categories/mail/module';
import { CATEGORIES } from '../../../src/gateway/registry';

// ---------------------------------------------------------------------------------------------------------------------
// The reference connector

/** Deliberate flaws, one per important case (the reference connector has none). 'mutates-arguments' to
 *  'read-method-writes' are invisible to a kit that hands cases the raw connector: only the core's checked connector
 *  (frozen arguments, parsed results, sanitized errors, the write gate) turns them into failures, as production would.
 *  'symbol-key-result' and 'read-call-unrefused' are the opposite: the checked connector hides them (it parses a copy; it
 *  refuses a write method in a read call before the connector runs), so only the case's own look beneath it fails. */
type Flaw =
  | 'sorted-groups' | 'move-same-mailbox' | 'always-counts' | 'retry-writes' | 'log-subject' | 'untrusted-text' | 'refuse-unlisted'
  | 'status-deadline-inclusive' | 'forget-on-sent-copy'
  | 'mutates-arguments' | 'extra-key' | 'reserved-code' | 'free-text-reason' | 'unentitled-hint' | 'read-method-writes'
  | 'symbol-key-result' | 'read-call-unrefused';

/** A (code, reason, hint) the kit gives the Microsoft provider: an IMAP declaration is not entitled to it. */
const LINKED_HINTED = MAIL_LINKED_ERRORS.microsoft.find((x) => x.hint !== null && x.code === 'upstream_unavailable')
  ?? MAIL_LINKED_ERRORS.microsoft.find((x) => x.hint !== null)!;

const STATUS_MAX = 200;
const STATUS_RESERVE_MS = 5_000;
const NOT_FATAL: readonly string[] = ['not_found', 'stale_id', 'outcome_unknown'];
const SPECIAL_USE: Readonly<Record<string, MailRole>> = { '\\sent': 'sent', '\\drafts': 'drafts', '\\trash': 'trash', '\\junk': 'junk', '\\archive': 'archive' };
const NAME_HINTS: Readonly<Record<string, MailRole>> = { drafts: 'drafts', sent: 'sent', 'sent messages': 'sent', trash: 'trash', 'deleted messages': 'trash' };

const internal = (): BridgeError => new BridgeError('internal');
const asLocal = (s: string | null): LocalId => {
  if (s === null) throw internal();
  return s as LocalId;
};
const isBridge = (e: unknown, code?: string): e is BridgeError => e instanceof BridgeError && (code === undefined || e.code === code);

/** The container DTO of `name` in `view` (listed or not): role from the session's roles; hints from the roles the view
 *  assigns to the same folder, the flags of its entries and its lower-cased name; never the role itself. */
function describeContainer(name: string, view: ImapFolderView, counts: { messages: number | null; unseen: number | null } | null): MailContainerDto {
  const entry = view.entries.find((e) => sameFolder(e.name, name));
  const fullName = entry?.name ?? name;
  const role = roleOf(fullName, view.roles);
  const hinted = new Set<MailRole>();
  for (const r of ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const) {
    const holder = view.roles[r];
    if (holder !== null && sameFolder(holder, fullName)) hinted.add(r);
  }
  for (const e of view.entries) {
    if (!sameFolder(e.name, fullName)) continue;
    for (const f of e.flags) {
      const r = SPECIAL_USE[f.toLowerCase()];
      if (r !== undefined) hinted.add(r);
    }
  }
  const byName = NAME_HINTS[fullName.toLowerCase()];
  if (byName !== undefined) hinted.add(byName);
  const roleHints = MAIL_ROLES.filter((r) => r !== role && hinted.has(r));
  const path = entry !== undefined && entry.delimiter !== null ? fullName.split(entry.delimiter) : [fullName];
  return {
    local: asLocal(packMailboxLocal(fullName)), name: path[path.length - 1]!, fullName, path, kind: 'folder', role, roleHints,
    selectable: entry === undefined ? true : isSelectable(entry), messages: counts?.messages ?? null, unseen: counts?.unseen ?? null,
  };
}

function envelopeOf(sel: ImapSelected, m: ImapSummary, withSnippet: boolean, flaws: ReadonlySet<Flaw>): MailEnvelopeDto {
  const snippet = withSnippet && m.snippet !== null
    ? (flaws.has('untrusted-text') ? { kind: 'text', text: untrusted(new TextDecoder().decode(m.snippet), 100) } as unknown as MailEnvelopeDto['snippet'] : { kind: 'mime' as const, bytes: m.snippet })
    : null;
  return {
    local: asLocal(packMessageLocal(sel.name, sel.uidValidity, m.uid)), containers: [asLocal(packMailboxLocal(sel.name))], containerName: sel.name,
    receivedAt: internalDateToIso(m.internalDate), flags: toMailFlags(m.flags), sizeBytes: m.size, hasAttachments: null, snippet,
    headerBlock: m.header,
  };
}

/** A BridgeError as firstFatal data: the detail keys the schema keeps (field only from the closed list). */
function fatalOf(e: BridgeError): MailErrorDto {
  const d = e.detail as Record<string, unknown>;
  const detail: Record<string, unknown> = {};
  if (typeof d.reason === 'string') detail.reason = d.reason;
  if (typeof d.field === 'string' && (MAIL_ERROR_FIELDS as readonly string[]).includes(d.field)) detail.field = d.field;
  if (typeof d.limit === 'number') detail.limit = d.limit;
  if (typeof d.retryAfterSec === 'number') detail.retryAfterSec = d.retryAfterSec;
  if (typeof d.hint === 'string') detail.hint = d.hint;
  return { code: e.code, detail } as MailErrorDto;
}

function referenceMail(h: ConnectorHandles<unknown>, flaws: ReadonlySet<Flaw> = new Set()): MailConnector {
  const imap = h.imap;
  if (imap === undefined) throw internal();
  const read = <T>(fn: (s: ImapReadSession) => Promise<T>): Promise<T> => imap('read', fn);
  const write = <T>(fn: (s: ImapWriteSession) => Promise<T>): Promise<T> => imap('write', fn);

  type Ref = { readonly id: LocalId; readonly uidValidity: number; readonly uid: number };
  /** One mailbox group of update: SELECT, the UIDVALIDITY check, the presence FETCH, STORE + then -, the move. */
  async function updateGroup(s: ImapWriteSession, mailbox: string, refs: readonly Ref[], dest: string | null, change: MailChange,
    out: Map<string, MailUpdateResultDto>): Promise<void> {
    const fail = (r: Ref, error: MailUpdateResultDto['error']): void => { out.set(r.id, { local: r.id, ok: false, newLocal: null, error }); };
    const sel = await s.select(mailbox);
    const live = refs.filter((r) => (r.uidValidity === sel.uidValidity ? true : (fail(r, 'stale_id'), false)));
    if (live.length === 0) return;
    const present = new Set((await s.fetchSummaries(live.map((r) => r.uid))).map((m) => m.uid));
    const targets = live.filter((r) => (present.has(r.uid) ? true : (fail(r, 'not_found'), false)));
    if (targets.length === 0) return;
    const uids = targets.map((r) => r.uid);
    const plus: StoreFlag[] = [];
    const minus: StoreFlag[] = [];
    if (change.markRead !== undefined) (change.markRead ? plus : minus).push('\\Seen');
    if (change.flagged !== undefined) (change.flagged ? plus : minus).push('\\Flagged');
    if (plus.length > 0) await s.storeFlags(uids, '+', plus);
    if (minus.length > 0) await s.storeFlags(uids, '-', minus);
    if (dest === null || (!flaws.has('move-same-mailbox') && sameFolder(dest, sel.name))) {
      for (const r of targets) out.set(r.id, { local: r.id, ok: true, newLocal: null, error: null });
      return;
    }
    const moved = await s.move(uids, dest);
    const newUids = new Map(moved.newUids);
    const mapped = moved.uidValidity !== null && newUids.size > 0;
    for (const r of targets) {
      const newUid = newUids.get(r.uid);
      if (mapped && newUid === undefined) fail(r, 'not_found');
      else {
        const newLocal = moved.uidValidity !== null && newUid !== undefined ? packMessageLocal(dest, moved.uidValidity, newUid) : null;
        out.set(r.id, { local: r.id, ok: true, newLocal: newLocal as LocalId | null, error: null });
      }
    }
  }

  async function append(container: LocalId, m: ComposedMessage, flags: readonly ('\\Seen' | '\\Draft')[], forget: boolean): Promise<MailAppendedDto> {
    const name = unpackMailboxLocal(container);
    if (name === null) throw internal();
    return write(async (s) => {
      try {
        const r = await s.append(name, m.bytes, flags);
        return { local: r === null ? null : (packMessageLocal(name, r.uidValidity, r.uid) as LocalId | null) };
      } catch (e) {
        if (forget && isBridge(e, 'not_found')) await s.forgetFolders();
        throw e;
      }
    });
  }

  return {
    async listContainers(o) {
      const counts = o?.counts === true || flaws.has('always-counts');
      const listing = (): Promise<MailContainerDto[]> => read(async (s) => {
        const view = await s.folders(o?.fresh === true ? { fresh: true } : undefined);
        const out: MailContainerDto[] = [];
        let statusCalls = 0;
        let vanished = false;
        for (const e of view.entries) {
          let c: { messages: number | null; unseen: number | null } | null = null;
          const left = h.deadlineAt - h.now();
          const timeLeft = flaws.has('status-deadline-inclusive') ? left >= STATUS_RESERVE_MS : left > STATUS_RESERVE_MS;
          if (counts && isSelectable(e) && statusCalls < STATUS_MAX && timeLeft) {
            statusCalls++;
            try {
              const st = await s.status(e.name);
              c = { messages: st.messages, unseen: st.unseen };
            } catch (err) {
              if (!isBridge(err) || !s.usable) throw err;
              if (err.code === 'not_found') vanished = true;
            }
          }
          out.push(describeContainer(e.name, view, c));
        }
        if (vanished) await s.forgetFolders();
        return out;
      });
      if (!flaws.has('unentitled-hint')) return listing();
      // The flaw: an upstream failure re-raised with a linked provider's reason and hint (an IMAP declaration has none).
      try {
        return await listing();
      } catch (e) {
        if (isBridge(e, 'upstream_unavailable')) throw new BridgeError('upstream_unavailable', { reason: LINKED_HINTED.reason, hint: LINKED_HINTED.hint } as never);
        throw e;
      }
    },

    async resolveContainer(ref: MailContainerRef) {
      // The flaw 'read-method-writes': a read-declared method asks for the write session when the call may write.
      const session = <T>(fn: (s: ImapReadSession) => Promise<T>): Promise<T> =>
        (flaws.has('read-method-writes') && h.mode.write ? write(fn) : read(fn));
      // The flaw 'symbol-key-result': the container handed back with a symbol-keyed property besides its fields (the
      // schema's snapshot never reads a symbol key and leaves it behind, so the category gets plain data; only the
      // connector's own answer shows it). (An accessor would not do: the snapshot refuses it, so the case would fail on
      // the checked connector's refusal instead.)
      const withSymbolKey = async (p: Promise<MailContainerDto>): Promise<MailContainerDto> => {
        const d = await p;
        if (!flaws.has('symbol-key-result')) return d;
        return { ...d, [Symbol('note')]: 'hidden' } as MailContainerDto;
      };
      return withSymbolKey(session(async (s) => {
        if ('role' in ref) {
          const name = await s.roleFolder(ref.role);
          return describeContainer(name, await s.folders(), null);
        }
        if ('ref' in ref) {
          // The flaw 'reserved-code': the connector refuses an empty name itself, with a code reserved to the core.
          if (flaws.has('reserved-code') && ref.ref.trim() === '') throw new BridgeError('invalid_input', { field: ref.field });
          const name = await s.resolveFolder(ref.ref, ref.field);
          return describeContainer(name, await s.folders(), null);
        }
        const name = unpackMailboxLocal(ref.local);
        if (name === null) throw internal();
        const view = await s.folders();   // the current view: no refresh for a local
        if (flaws.has('refuse-unlisted') && !view.entries.some((e) => sameFolder(e.name, name))) throw new BridgeError('not_found');
        return describeContainer(name, view, null);
      }));
    },

    async search(q, page) {
      const name = unpackMailboxLocal(q.container);
      const pos = page.position === null ? null : unpackImapPosition(page.position);
      if (name === null || (page.position !== null && pos === null)) throw internal();
      return read(async (s) => {
        let sel: ImapSelected;
        try {
          sel = await s.examine(name, pos !== null ? { expectUidValidity: pos.uv } : undefined);
        } catch (e) {
          if (isBridge(e, 'not_found')) {
            await s.forgetFolders();
            // The flaw 'free-text-reason': a missing folder explained in prose instead of the closed reason.
            if (flaws.has('free-text-reason')) throw new BridgeError('not_found', { reason: 'the folder no longer exists' } as never);
          }
          throw e;
        }
        const criteria: Record<string, string | boolean | number> = {};
        for (const k of ['from', 'to', 'subject', 'text', 'since', 'before'] as const) {
          const v = q[k];
          if (v !== undefined) criteria[k] = v;
        }
        if (q.unreadOnly === true) criteria.unseen = true;
        if (q.flaggedOnly === true) criteria.flagged = true;
        if (pos !== null) criteria.uidBelow = pos.u;
        const found = await s.search(criteria, page.limit);
        const sums = await s.fetchSummaries(found.uids, q.includeSnippets ? { snippetBytes: KIT_LIMITS.snippetFetchBytes } : undefined);
        const items = sums.map((m) => envelopeOf(sel, m, q.includeSnippets, flaws));
        if (flaws.has('log-subject')) {
          for (const m of sums) {
            const subject = /Subject: ([^\r\n]*)/.exec(new TextDecoder().decode(m.header ?? new Uint8Array(0)))?.[1] ?? '';
            h.log.event('page', { count: items.length, reason: subject });
          }
        }
        const last = found.uids[found.uids.length - 1];
        const next = found.more && last !== undefined && last > 1 ? packImapPosition(sel.name, sel.uidValidity, last) : null;
        return { items, next };
      });
    },

    async fetchMessage(id: LocalId, o: MailFetchOptions) {
      const ref = unpackMessageLocal(id);
      if (ref === null) throw internal();
      const field = o.mode === 'original' ? o.field : undefined;
      const notFound = (): BridgeError => new BridgeError('not_found', field !== undefined ? { field } : {});
      const bodyOpts = (size: number): { partialBytes: number } | undefined =>
        (size <= KIT_LIMITS.fullParseMaxBytes ? undefined : { partialBytes: KIT_LIMITS.partialFetchBytes });
      return read(async (s) => {
        let sel: ImapSelected;
        try {
          sel = await s.examine(ref.mailbox, { expectUidValidity: ref.uidValidity });
        } catch (e) {
          if (isBridge(e, 'not_found')) {
            await s.forgetFolders();
            throw new BridgeError('not_found', field !== undefined ? { field } : { reason: 'mailbox' });
          }
          if (isBridge(e, 'stale_id') && field !== undefined) throw new BridgeError('stale_id', { field });
          throw e;
        }
        if (o.mode === 'get') {
          const [m] = await s.fetchSummaries([ref.uid]);
          if (m === undefined) throw notFound();
          const size = m.size ?? (await s.fetchSize(ref.uid));
          if (size === null) throw notFound();
          const bytes = await s.fetchBody(ref.uid, bodyOpts(size));
          if (bytes === null) throw notFound();
          return { mode: 'get' as const, bytes, sizeBytes: size, envelope: envelopeOf(sel, m, false, flaws) };
        }
        const size = await s.fetchSize(ref.uid);
        if (size === null) throw notFound();
        if (o.mode === 'attachment') {
          if (size > KIT_LIMITS.fullParseMaxBytes) throw new BridgeError('too_large', { limit: KIT_LIMITS.fullParseMaxBytes });
          const bytes = await s.fetchBody(ref.uid);
          if (bytes === null) throw notFound();
          return { mode: 'attachment' as const, bytes, sizeBytes: size };
        }
        const bytes = await s.fetchBody(ref.uid, bodyOpts(size));
        if (bytes === null) throw notFound();
        return { mode: 'original' as const, bytes, sizeBytes: size };
      });
    },

    async update(ids: readonly LocalId[], change: MailChange, o?: MailUpdateOptions) {
      // The flaw 'mutates-arguments': the id list it was given, sorted in place. The comparator keeps the order, so the
      // values never change: only an argument the core froze can reveal it.
      if (flaws.has('mutates-arguments')) (ids as LocalId[]).sort(() => 0);
      // Groups by the mailbox AS SPELLED IN THE ID, in order of first appearance.
      const groups: { mailbox: string; refs: Ref[] }[] = [];
      for (const id of ids) {
        const r = unpackMessageLocal(id);
        if (r === null) throw internal();
        const g = groups.find((x) => x.mailbox === r.mailbox);
        if (g === undefined) groups.push({ mailbox: r.mailbox, refs: [{ id, uidValidity: r.uidValidity, uid: r.uid }] });
        else g.refs.push({ id, uidValidity: r.uidValidity, uid: r.uid });
      }
      if (flaws.has('sorted-groups')) groups.sort((a, b) => (a.mailbox < b.mailbox ? -1 : 1));
      // Destinations: moveTo for every group, or the group's own entry (own properties only), or none.
      const perSource = new Map<string, LocalId | null>();
      for (const [k, v] of Object.entries(o?.destinations ?? {})) perSource.set(k, v === null ? null : v.local);
      const destOf = (mailbox: string): string | null => {
        const local = change.moveTo !== undefined ? change.moveTo.local : perSource.get(asLocal(packMailboxLocal(mailbox))) ?? null;
        if (local === null) return null;
        const name = unpackMailboxLocal(local);
        if (name === null) throw internal();
        return name;
      };
      const run = write(async (s) => {
        const out = new Map<string, MailUpdateResultDto>();
        let firstFatal: MailErrorDto | null = null;
        let broken = false;
        for (const g of groups) {
          if (broken) {
            for (const r of g.refs) out.set(r.id, { local: r.id, ok: false, newLocal: null, error: 'upstream_unavailable' });
            continue;
          }
          try {
            try {
              await updateGroup(s, g.mailbox, g.refs, destOf(g.mailbox), change, out);
            } catch (first) {
              if (!flaws.has('retry-writes')) throw first;
              await updateGroup(s, g.mailbox, g.refs, destOf(g.mailbox), change, out);   // the flaw: a write retried
            }
          } catch (e) {
            if (!isBridge(e)) throw e;
            if (e.code === 'not_found' && (e.detail as { reason?: string }).reason === 'mailbox') await s.forgetFolders();
            for (const r of g.refs) if (!out.has(r.id)) out.set(r.id, { local: r.id, ok: false, newLocal: null, error: e.code });
            if (firstFatal === null && !NOT_FATAL.includes(e.code)) firstFatal = fatalOf(e);
            if (!s.usable) broken = true;
          }
        }
        const results = ids.map((id): MailUpdateResultDto => out.get(id) ?? { local: id, ok: false, newLocal: null, error: 'internal' });
        return { results, firstFatal };
      });
      if (!flaws.has('read-call-unrefused')) return run;
      // The flaw 'read-call-unrefused' (SEC-100): the core's refusal of a write session in a read call swallowed, and an
      // ordinary-looking outcome answered instead (every id failed, no first fatal error): the refusal never reaches the
      // category.
      try {
        return await run;
      } catch (e) {
        if (isBridge(e, 'internal') && (e.detail as { reason?: string }).reason === 'read_session') {
          return { results: ids.map((id): MailUpdateResultDto => ({ local: id, ok: false, newLocal: null, error: 'internal' })), firstFatal: null };
        }
        throw e;
      }
    },

    async saveDraft(m, o) {
      const r = await append(o.container.local, m, ['\\Seen', '\\Draft'], true);
      // The flaw 'extra-key': a key the category's schema does not declare.
      return flaws.has('extra-key') ? { ...r, appended: true } as MailAppendedDto : r;
    },

    async saveSentCopy(m, o) {
      return append(o.container.local, m, ['\\Seen'], flaws.has('forget-on-sent-copy'));
    },
  };
}

function manifestOf(decl: ConnectorManifestDecl, create: (h: ConnectorHandles<unknown>) => unknown): AnyConnectorManifest {
  return defineConnector(decl as typeof icloudMail, {
    capabilities: async () => [...icloudMail.baseCapabilities],
    create: create as (h: ConnectorHandles<unknown>) => never,
  }) as unknown as AnyConnectorManifest;
}

const IMAP_SETTINGS: Json = { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' };
const NOT_APPLICABLE = { 'mail.update.stable-ids': 'IMAP UIDs change when a message moves (no mail.ids.stable)' };

const REFERENCE_ICLOUD = manifestOf(icloudMail, (h) => referenceMail(h));
const REFERENCE_IMAP = manifestOf(imapDecl, (h) => referenceMail(h));

// ---------------------------------------------------------------------------------------------------------------------
// 1. The reference connector passes every case, through the real runner

runConformance(REFERENCE_ICLOUD, { notApplicable: NOT_APPLICABLE });
runConformance(REFERENCE_IMAP, { settings: IMAP_SETTINGS, notApplicable: NOT_APPLICABLE });

// ---------------------------------------------------------------------------------------------------------------------
// 2. The cases can fail (see the header for the two senses), and how many there are

const MAIL_CASES = Object.keys(MAIL_CONFORMANCE_CONTRACTS);
const failing = (v: readonly CaseVerdict[]): string[] => v.filter((x) => x.status === 'fail').map((x) => x.name).sort();

/** Every mail conformance case id, sorted (src/categories/mail/conformance.ts). Adding or removing a case changes this list
 *  and MAIL_CASE_COUNT on purpose, together with the contract sentence the case checks. */
const MAIL_CASE_IDS: readonly string[] = [
  'mail.append.draft', 'mail.append.draft-no-appenduid', 'mail.append.draft-not-found', 'mail.append.draft-other-error', 'mail.append.sent-copy',
  'mail.append.sent-copy-iff-client', 'mail.arguments-read-only', 'mail.canary', 'mail.deadline-passed', 'mail.fetch.attachment', 'mail.fetch.get',
  'mail.fetch.get-not-found', 'mail.fetch.get-partial', 'mail.fetch.get-size-fetch', 'mail.fetch.missing-mailbox', 'mail.fetch.original', 'mail.fetch.stale',
  'mail.list.counts-at-most-200', 'mail.list.counts-deadline', 'mail.list.counts-only-when-asked', 'mail.list.fresh', 'mail.list.role-hints',
  'mail.list.roles-by-name', 'mail.list.roles-by-special-use', 'mail.list.status-broken-throws', 'mail.list.status-error-usable', 'mail.list.status-not-found',
  'mail.no-untrusted-text', 'mail.read-methods-read-sessions', 'mail.resolve.local-current-view', 'mail.resolve.local-malformed', 'mail.resolve.local-unlisted',
  'mail.resolve.ref', 'mail.resolve.ref-refresh', 'mail.resolve.role', 'mail.resolve.role-missing', 'mail.search.criteria', 'mail.search.empty',
  'mail.search.missing-mailbox', 'mail.search.page', 'mail.search.paging', 'mail.search.snippets', 'mail.search.stale-position',
  'mail.update.broken-connection', 'mail.update.copy-fallback', 'mail.update.copyuid-missing', 'mail.update.destinations', 'mail.update.first-fatal',
  'mail.update.flags', 'mail.update.group-order', 'mail.update.missing-mailbox', 'mail.update.move', 'mail.update.no-copyuid', 'mail.update.no-own-limits',
  'mail.update.no-retry', 'mail.update.read-call', 'mail.update.same-mailbox', 'mail.update.stable-ids', 'mail.update.stale-and-absent',
  'mail.update.store-order', 'mail.update.unlisted-destination',
];
const MAIL_CASE_COUNT = 61;
/** The 44 mail cases no broken variant below targets (sorted): each is shown able to fail only by the refusing connector,
 *  and some (named in a variant's `fails`) also as the side effect of another case's flaw. None guards a sentence the
 *  checked connector or the session does not also enforce on its own: the session refuses every write outside a write
 *  session (mail.update.unlisted-destination: the server refuses the move; the facade has no command that creates a
 *  mailbox), the handles stop every request after the deadline (mail.deadline-passed), and a malformed local only comes
 *  from a category bug (mail.resolve.local-malformed). */
const UNTARGETED: readonly string[] = [
  'mail.append.draft-no-appenduid', 'mail.append.draft-not-found', 'mail.append.draft-other-error', 'mail.append.sent-copy-iff-client', 'mail.deadline-passed',
  'mail.fetch.attachment', 'mail.fetch.get', 'mail.fetch.get-not-found', 'mail.fetch.get-partial', 'mail.fetch.get-size-fetch', 'mail.fetch.missing-mailbox',
  'mail.fetch.original', 'mail.fetch.stale', 'mail.list.counts-at-most-200', 'mail.list.fresh', 'mail.list.role-hints', 'mail.list.roles-by-name',
  'mail.list.roles-by-special-use', 'mail.list.status-error-usable', 'mail.list.status-not-found', 'mail.resolve.local-current-view',
  'mail.resolve.local-malformed', 'mail.resolve.ref-refresh', 'mail.resolve.role', 'mail.resolve.role-missing', 'mail.search.criteria', 'mail.search.empty',
  'mail.search.page', 'mail.search.paging', 'mail.search.snippets', 'mail.search.stale-position', 'mail.update.broken-connection', 'mail.update.copy-fallback',
  'mail.update.copyuid-missing', 'mail.update.destinations', 'mail.update.first-fatal', 'mail.update.flags', 'mail.update.missing-mailbox', 'mail.update.move',
  'mail.update.no-copyuid', 'mail.update.no-own-limits', 'mail.update.stale-and-absent', 'mail.update.store-order', 'mail.update.unlisted-destination',
];

describe('the mail conformance suite has exactly the pinned cases', () => {
  it(`${MAIL_CASE_COUNT} mail cases with exactly these ids, each with exactly one contract sentence, and the table has no other entry`, () => {
    const ids = mailConformance.cases({} as never).map((c) => c.name);
    expect(ids).toHaveLength(MAIL_CASE_COUNT);
    expect(new Set(ids).size).toBe(MAIL_CASE_COUNT);
    expect([...ids].sort()).toEqual(MAIL_CASE_IDS);
    expect(MAIL_CASE_IDS).toHaveLength(MAIL_CASE_COUNT);
    // The contracts table: one entry per case, keyed by its id, each a non-empty sentence (also in every failure message).
    expect([...MAIL_CASES].sort()).toEqual(MAIL_CASE_IDS);
    for (const id of ids) {
      const sentence: unknown = (MAIL_CONFORMANCE_CONTRACTS as Readonly<Record<string, unknown>>)[id];
      expect(typeof sentence, id).toBe('string');
      expect((sentence as string).trim().length, id).toBeGreaterThan(0);
    }
  });
});

describe('the cases can fail: a refusing connector fails every running case (for its refusal); each broken variant fails its target case for its pinned reason', () => {
  it('a connector whose every method refuses fails every mail case that runs, 60 of 61 (the gated one is skipped), and passes the kit\'s two: no case passes vacuously', async () => {
    const refuse = async (): Promise<never> => { throw new BridgeError('internal'); };
    const none = manifestOf(icloudMail, () => ({
      listContainers: refuse, resolveContainer: refuse, search: refuse, fetchMessage: refuse, update: refuse, saveDraft: refuse,
    }));
    const v = await conformanceVerdicts(none, { notApplicable: NOT_APPLICABLE });
    expect(failing(v)).toEqual(MAIL_CASES.filter((n) => n !== 'mail.update.stable-ids').sort());
    expect(failing(v)).toHaveLength(MAIL_CASE_COUNT - 1);
    expect(v.filter((x) => x.status === 'pass').map((x) => x.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request']);
    expect(v.find((x) => x.name === 'mail.update.stable-ids')?.status).toBe('skip');
  }, 120_000);

  it('the capability-gated case runs (and fails) when the manifest claims the capability without honouring it', async () => {
    const claims = manifestOf(Object.freeze({ ...icloudMail, baseCapabilities: [...icloudMail.baseCapabilities, 'mail.ids.stable'] }) as ConnectorManifestDecl, (h) => referenceMail(h));
    const v = await conformanceVerdicts(claims, {});
    expect(failing(v)).toEqual(['mail.update.stable-ids']);
  }, 120_000);

  // Each flaw, the case written for it, every case it fails (pinned: a flaw that shows in output also fails the cases that
  // read that output; that is the suite working, not noise), and WHY the target fails:
  //  - `says`: the start of the target's failure message (the case's id, then the first difference it reports), so each
  //    variant documents the check that caught it, and a kit or a connector change that makes the target fail for another
  //    reason fails the pin;
  //  - `how`: 'own check' when the case's own assertion on what it received fails; 'checked connector' when the core's
  //    checked connector (frozen arguments, parsed output, sanitized errors, the write gate) turns the flaw into a refusal
  //    or a replaced error, which the case then reports (for 'untrusted-text' and 'extra-key' the refusal is thrown by the
  //    case's first call, so the case's own look at the raw answer is never reached: those two prove the checked connector
  //    refuses such output, not that the case's raw-answer check has teeth; 'symbol-key-result' proves the latter); 'beneath
  //    the checked connector' when only the case's look under it (the raw answers, the unchecked connector) can see it.
  type How = 'own check' | 'checked connector' | 'beneath the checked connector';
  const FLAWS: readonly { readonly flaw: Flaw; readonly target: string; readonly fails: readonly string[]; readonly says: RegExp; readonly how: How }[] = [
    // Group order also decides which group breaks the connection, which error is the FIRST fatal one, and the
    // destinations case's SELECT order.
    { flaw: 'sorted-groups', target: 'mail.update.group-order', how: 'own check', says: /^mail\.update\.group-order: one SELECT per group, in order of first appearance:\n/,
      fails: ['mail.update.broken-connection', 'mail.update.destinations', 'mail.update.first-fatal', 'mail.update.group-order'] },
    { flaw: 'move-same-mailbox', target: 'mail.update.same-mailbox', how: 'own check', says: /^mail\.update\.same-mailbox: ok, not moved:\n/, fails: ['mail.update.same-mailbox'] },
    { flaw: 'always-counts', target: 'mail.list.counts-only-when-asked', how: 'own check', says: /^mail\.list\.counts-only-when-asked: no counts:\n/,
      fails: ['mail.list.counts-only-when-asked', 'mail.list.fresh', 'mail.list.role-hints', 'mail.list.roles-by-name', 'mail.list.roles-by-special-use'] },
    // Retrying a failed group also repeats its SELECT before forgetFolders runs (the missing-mailbox order check).
    { flaw: 'retry-writes', target: 'mail.update.no-retry', how: 'own check', says: /^mail\.update\.no-retry: the COPY is sent once:\n/, fails: ['mail.update.missing-mailbox', 'mail.update.no-retry'] },
    // The handle drops the event (a reason outside the closed set), so the canary shows in the ATTEMPTED events only.
    { flaw: 'log-subject', target: 'mail.canary', how: 'own check', says: /^mail\.canary: an attempted connector log event carries the canary zqSUBJECTcanary8R/, fails: ['mail.canary'] },
    // The checked connector refuses the untrusted snippet (connector_output_invalid), so every case that searches with
    // snippets fails at that search, the argument case among them; mail.no-untrusted-text fails there too, before its
    // own look at the raw answers.
    { flaw: 'untrusted-text', target: 'mail.no-untrusted-text', how: 'checked connector', says: /^mail\.no-untrusted-text: upstream_unavailable\n/,
      fails: ['mail.arguments-read-only', 'mail.canary', 'mail.no-untrusted-text', 'mail.search.snippets'] },
    { flaw: 'refuse-unlisted', target: 'mail.resolve.local-unlisted', how: 'own check', says: /^mail\.resolve\.local-unlisted: not_found\n/, fails: ['mail.resolve.local-unlisted'] },
    { flaw: 'status-deadline-inclusive', target: 'mail.list.counts-deadline', how: 'own check',
      says: /^mail\.list\.counts-deadline: STATUS at 30 s and 17\.5 s left; none at exactly 5 s left:\n/, fails: ['mail.list.counts-deadline'] },
    { flaw: 'forget-on-sent-copy', target: 'mail.append.sent-copy', how: 'own check', says: /^mail\.append\.sent-copy: no forgetFolders for a Sent copy\n/, fails: ['mail.append.sent-copy'] },
    // Revealed only by the checked connector (see Flaw).
    // Sorting a frozen list throws (sanitized to the bare internal error) in every update of two or more ids; the
    // one-id updates (store-order) and the update the canary case swallows do not show it.
    {
      flaw: 'mutates-arguments', target: 'mail.arguments-read-only', how: 'checked connector', says: /^mail\.arguments-read-only: internal\n/,
      fails: ['mail.arguments-read-only', 'mail.update.broken-connection', 'mail.update.copy-fallback', 'mail.update.copyuid-missing', 'mail.update.destinations',
        'mail.update.first-fatal', 'mail.update.flags', 'mail.update.group-order', 'mail.update.missing-mailbox', 'mail.update.move', 'mail.update.no-copyuid',
        'mail.update.no-own-limits', 'mail.update.no-retry', 'mail.update.same-mailbox', 'mail.update.stale-and-absent', 'mail.update.unlisted-destination'],
    },
    // Every case that saves a draft: the checked connector refuses the output (upstream_unavailable), so the target fails
    // at its saveDraft, before it compares the appended local.
    { flaw: 'extra-key', target: 'mail.append.draft', how: 'checked connector', says: /^mail\.append\.draft: upstream_unavailable\n/,
      fails: ['mail.append.draft', 'mail.append.draft-no-appenduid', 'mail.arguments-read-only', 'mail.no-untrusted-text'] },
    { flaw: 'reserved-code', target: 'mail.resolve.ref', how: 'checked connector', says: /^mail\.resolve\.ref: an empty ref: expected invalid_input, got BridgeError internal \{\}/, fails: ['mail.resolve.ref'] },
    { flaw: 'free-text-reason', target: 'mail.search.missing-mailbox', how: 'checked connector',
      says: /^mail\.search\.missing-mailbox: search of a vanished folder: expected not_found, got BridgeError internal \{\}/, fails: ['mail.search.missing-mailbox'] },
    // Both cases that see a listing's upstream failure.
    { flaw: 'unentitled-hint', target: 'mail.list.status-broken-throws', how: 'checked connector',
      says: /^mail\.list\.status-broken-throws: listContainers\(\{counts:true\}\) over a dropped connection: expected upstream_unavailable, got BridgeError internal \{\}/,
      fails: ['mail.deadline-passed', 'mail.list.status-broken-throws'] },
    // Every case that resolves a container in a write call (the canary case swallows the refusal).
    { flaw: 'read-method-writes', target: 'mail.read-methods-read-sessions', how: 'checked connector', says: /^mail\.read-methods-read-sessions: internal\n/,
      fails: ['mail.arguments-read-only', 'mail.no-untrusted-text', 'mail.read-methods-read-sessions'] },
    // Hidden by the checked connector (see Flaw): only the case's own look beneath it fails.
    // The snapshot never reads a symbol key and hands on plain data, so no other case notices; the raw answer is not plain data.
    { flaw: 'symbol-key-result', target: 'mail.no-untrusted-text', how: 'beneath the checked connector',
      says: /^mail\.no-untrusted-text: resolveContainer: not plain data \(resolveContainer has symbol keys\)\n/, fails: ['mail.no-untrusted-text'] },
    // SEC-100: the checked connector refuses update in a read call before the connector runs, so only the unchecked call
    // the case makes over the read call's handles meets the swallowed refusal.
    { flaw: 'read-call-unrefused', target: 'mail.update.read-call', how: 'beneath the checked connector',
      says: /^mail\.update\.read-call: update in a read call is refused internal\{read_session\}\n/, fails: ['mail.update.read-call'] },
  ];
  for (const { flaw, target, fails, says, how } of FLAWS) {
    it(`flaw "${flaw}" fails ${target} (${how}), for its pinned reason, and exactly the pinned cases`, async () => {
      const broken = manifestOf(icloudMail, (h) => referenceMail(h, new Set([flaw])));
      const v = await conformanceVerdicts(broken, { notApplicable: NOT_APPLICABLE });
      const f = failing(v);
      expect(f).toContain(target);
      expect(f).toEqual([...fails].sort());
      const t = v.find((x) => x.name === target);
      expect(t?.status === 'fail' ? t.error : '').toMatch(says);
    }, 120_000);
  }

  it('every variant targets a mail case and has a pinned reason; the cases with no targeted variant are exactly the pinned list', () => {
    expect(FLAWS.map((x) => x.flaw).sort()).toEqual([...new Set(FLAWS.map((x) => x.flaw))].sort());
    for (const { target, says } of FLAWS) {
      expect(MAIL_CASES).toContain(target);
      expect(says.source.startsWith(`^${target.replace(/\./g, '\\.')}: `), target).toBe(true);
    }
    // Targeted by a variant here, or (mail.update.stable-ids) by the capability claim above. Every other case is shown
    // able to fail only by the refusing connector (and, where listed in a variant's `fails`, as a side effect).
    const targeted = new Set([...FLAWS.map((x) => x.target), 'mail.update.stable-ids']);
    expect(MAIL_CASE_IDS.filter((id) => !targeted.has(id))).toEqual(UNTARGETED);
  });

  it('every failure message names its contract sentence', async () => {
    const v = await conformanceVerdicts(manifestOf(icloudMail, (h) => referenceMail(h, new Set(['move-same-mailbox']))), { notApplicable: NOT_APPLICABLE });
    const fail = v.find((x) => x.name === 'mail.update.same-mailbox');
    expect(fail?.status).toBe('fail');
    expect(fail?.status === 'fail' ? fail.error : '').toContain(`contract: ${MAIL_CONFORMANCE_CONTRACTS['mail.update.same-mailbox']}`);
  }, 120_000);
});

describe('the runner\'s own rules', () => {
  it('a notApplicable entry for a case that is not capability-gated is a failure, and so is a gated case left unlisted', async () => {
    const v = await conformanceVerdicts(REFERENCE_ICLOUD, { notApplicable: { 'mail.search.page': 'no reason is good enough' } });
    expect(failing(v)).toEqual(['mail.search.page', 'mail.update.stable-ids']);
  }, 120_000);

  it('a result the category schema refuses fails the case through the generic check, even when the case did not look', async () => {
    const extraKey = manifestOf(icloudMail, (h) => {
      const c = referenceMail(h);
      return { ...c, saveSentCopy: async (m: ComposedMessage, o: { container: { local: LocalId } }) => ({ ...(await c.saveSentCopy!(m, o)), extra: 1 }) };
    });
    const v = await conformanceVerdicts(extraKey, { notApplicable: NOT_APPLICABLE });
    const f = v.find((x) => x.name === 'mail.append.sent-copy');
    expect(f?.status).toBe('fail');
    expect(failing(v)).toEqual(['mail.append.sent-copy']);
  }, 120_000);

  it('a handle used after the call ended, a canary on the console and a canary in a thrown error fail the case', async () => {
    const late = manifestOf(icloudMail, (h) => {
      const c = referenceMail(h);
      return {
        ...c,
        async resolveContainer(ref: MailContainerRef) {
          const out = await c.resolveContainer(ref);
          setTimeout(() => { void h.imap!('read', async () => undefined).catch(() => undefined); }, 0);
          return out;
        },
        async listContainers(o?: { fresh?: boolean; counts?: boolean }) {
          const out = await c.listContainers(o);
          console.log(`folders: ${out.map((x) => x.fullName).join(',')}`);
          return out;
        },
        async search(...args: Parameters<MailConnector['search']>) {
          try {
            return await c.search(...args);
          } catch (e) {
            throw new BridgeError('not_found', { reason: `x${String(args[0].subject ?? '')}` as never });
          }
        },
      };
    });
    const v = await conformanceVerdicts(late, { notApplicable: NOT_APPLICABLE });
    const byName = new Map(v.map((x) => [x.name, x]));
    const err = (n: string): string => { const x = byName.get(n); return x?.status === 'fail' ? x.error : ''; };
    expect(err('mail.resolve.role')).toContain('a handle was used after the call ended: imap');
    expect(err('mail.list.roles-by-name')).toContain('a log or console line carries the canary zqFOLDERcanary4Y');
    expect(err('mail.canary')).toContain('carries the canary');
  }, 120_000);
});

describe('the connector a case holds is the core\'s checked connector', () => {
  it('only the method table\'s methods, on a frozen null-prototype object; frozen argument copies in; fresh parse outputs and sanitized errors out', async () => {
    const seen: unknown[] = [];
    const raw: unknown[] = [];
    const probe = manifestOf(icloudMail, (h) => {
      const c = referenceMail(h);
      return {
        ...c,
        helper: () => 'not a table method',
        async resolveContainer(ref: MailContainerRef) {
          seen.push(ref);
          const out = await c.resolveContainer(ref);
          raw.push(out);
          return out;
        },
        async search() {
          throw new BridgeError('not_found', { reason: 'mailbox', hint: 'not entitled' } as never);
        },
      };
    });
    const t = conformanceTarget(probe, {});
    await runConformanceCase(t, {
      name: 'probe',
      run: async () => {
        const h = t.handles({ mode: 'read' });
        const c = t.connector(h) as Record<string, unknown>;
        expect(Object.getPrototypeOf(c)).toBe(null);
        expect(Object.isFrozen(c)).toBe(true);
        expect(Object.keys(c).sort()).toEqual(['fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'saveSentCopy', 'search', 'update']);
        for (const k of Object.keys(c)) expect(Object.keys(MAIL_CONNECTOR_METHODS)).toContain(k);
        const ref = { ref: 'inbox', field: 'folder' };
        const out = await (c.resolveContainer as (r: unknown) => Promise<unknown>)(ref);
        expect(seen[0]).not.toBe(ref);
        expect(seen[0]).toEqual(ref);
        expect(Object.isFrozen(seen[0])).toBe(true);
        expect(out).not.toBe(raw[0]);
        expect(out).toEqual(raw[0]);
        // A write method in a read call is refused before the connector runs.
        const e1 = await (c.update as (...a: unknown[]) => Promise<unknown>)(['x'], {}).then(() => null, (e: unknown) => e);
        expect(e1 instanceof BridgeError ? [e1.code, e1.detail.reason] : e1).toEqual(['internal', 'read_session']);
        // A connector error outside its vocabulary reaches the case as the bare internal error.
        const e2 = await (c.search as (...a: unknown[]) => Promise<unknown>)({ container: 'SU5CT1g', includeSnippets: false }, { limit: 1, position: null }).then(() => null, (e: unknown) => e);
        expect(e2 instanceof BridgeError ? [e2.code, e2.detail] : e2).toEqual(['internal', {}]);
        expect(h.world.logLines().some((l) => l.includes('"reason":"connector_error"') && l.includes(`"tool":"${KIT_TOOL}"`))).toBe(true);
      },
    });
  }, 60_000);
});

describe('the kit joins every category to its suite', () => {
  it('every category of the registry\'s CATEGORIES has a suite in the kit\'s table, whose category is its own id, and the table has no other entry', () => {
    expect(Object.keys(CATEGORIES).length).toBeGreaterThan(0);
    expect(Object.keys(CONFORMANCE_SUITES).sort()).toEqual(Object.keys(CATEGORIES).sort());
    for (const [id, suite] of Object.entries(CONFORMANCE_SUITES)) {
      expect(suite.category, id).toBe(id);
      expect(typeof suite.cases, id).toBe('function');
      expect(suite.cases({} as never).length, id).toBeGreaterThan(0);
    }
    expect(CONFORMANCE_SUITES.mail).toBe(mailConformance);
    expect(Object.isFrozen(CONFORMANCE_SUITES)).toBe(true);
  });
});
