// The conformance kit (test/kit/conformance.ts) and the mail conformance suite (src/categories/mail/conformance.ts),
// proven in both directions:
//  1. a REFERENCE mail connector passes every mail case, through the real runner, for both IMAP declarations
//     (`icloud-mail` and `imap`);
//  2. the cases can FAIL, in two senses that are not the same and are stated apart: (a) a connector whose every method
//     refuses fails every mail case that runs (of the 108 mail cases - 63 IMAP, 13 of every world, 32 HTTP - an IMAP
//     declaration registers 76 and fails 73, the capability-gated one and the two describe cases skipped (the reference and
//     refusing connectors have no describe, an optional method); a bearer declaration registers 45 and fails 43 (Graph: 42,
//     all but mail.http.thread-ref, which a connector without threadRef satisfies) - but each for that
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
import { gmailMailImpl } from '../../../src/connectors/gmail-mail/index';
import { createGraphMail } from '../../../src/connectors/graph-mail/index';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { createImapMail } from '../../../src/connectors/imap/index';
import { imap as imapDecl } from '../../../src/connectors/imap/manifest';
import { untrusted } from '../../../src/core/content';
import type {
  AnyConnectorManifest, ComposedMessage, ConformanceSuite, ConnectorHandles, ConnectorManifestDecl, ImapFolderView, ImapReadSession, ImapSelected,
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
  'mail.append.sent-copy-iff-client', 'mail.arguments-read-only', 'mail.canary', 'mail.core.arguments-read-only', 'mail.core.attachment-too-large',
  'mail.core.canary', 'mail.core.deadline-passed', 'mail.core.describe', 'mail.core.error-fields', 'mail.core.fetch-get', 'mail.core.paging',
  'mail.core.plain-results', 'mail.core.read-methods-no-writes', 'mail.core.role-keyword', 'mail.core.roles', 'mail.core.unknown-ref',
  'mail.deadline-passed', 'mail.describe.missing',
  'mail.fetch.attachment', 'mail.fetch.get', 'mail.fetch.get-not-found', 'mail.fetch.get-partial', 'mail.fetch.get-size-fetch',
  'mail.fetch.missing-answers', 'mail.fetch.missing-mailbox', 'mail.fetch.original', 'mail.fetch.stale', 'mail.http.attachment',
  'mail.http.describe', 'mail.http.get-raw', 'mail.http.get-rebuilt',
  'mail.http.header-canary', 'mail.http.list', 'mail.http.malformed', 'mail.http.missing-answers', 'mail.http.no-token', 'mail.http.nothing-after-failure',
  'mail.http.original', 'mail.http.oversized', 'mail.http.paging-links', 'mail.http.redirect', 'mail.http.resolve', 'mail.http.save-draft',
  'mail.http.save-draft-refused', 'mail.http.search', 'mail.http.slow-deadline', 'mail.http.status-absent-sites', 'mail.http.status-mapping',
  'mail.http.thread-ref', 'mail.http.update-archive', 'mail.http.update-archive-missing', 'mail.http.update-flags', 'mail.http.update-move',
  'mail.http.update-partial', 'mail.http.update-protected', 'mail.http.update-trash', 'mail.http.write-outcome-unknown',
  'mail.http.write-read-call', 'mail.http.write-status-mapping', 'mail.list.counts-at-most-200',
  'mail.list.counts-deadline', 'mail.list.counts-only-when-asked', 'mail.list.fresh', 'mail.list.role-hints', 'mail.list.roles-by-name',
  'mail.list.roles-by-special-use', 'mail.list.status-broken-throws', 'mail.list.status-error-usable', 'mail.list.status-not-found',
  'mail.no-untrusted-text', 'mail.read-methods-read-sessions', 'mail.resolve.local-current-view', 'mail.resolve.local-malformed',
  'mail.resolve.local-unlisted', 'mail.resolve.ref', 'mail.resolve.ref-refresh', 'mail.resolve.role', 'mail.resolve.role-missing',
  'mail.search.criteria', 'mail.search.empty', 'mail.search.missing-mailbox', 'mail.search.page', 'mail.search.paging', 'mail.search.snippets',
  'mail.search.stale-position', 'mail.update.broken-connection', 'mail.update.copy-fallback', 'mail.update.copyuid-missing',
  'mail.update.destinations', 'mail.update.first-fatal', 'mail.update.flags', 'mail.update.group-order', 'mail.update.missing-mailbox',
  'mail.update.move', 'mail.update.no-copyuid', 'mail.update.no-own-limits', 'mail.update.no-retry', 'mail.update.read-call',
  'mail.update.same-mailbox', 'mail.update.stable-ids', 'mail.update.stale-and-absent', 'mail.update.store-order',
  'mail.update.unlisted-destination',
];
const MAIL_CASE_COUNT = 108;
/** The 77 mail cases no broken variant targets (sorted; the IMAP variants below, the HTTP variants of section 3 and the
 *  describe variants of section 2b): each
 *  is shown able to fail only by the refusing connectors, and some (named in a variant's `fails`) also as the side effect
 *  of another case's flaw; mail.http.oversized and mail.http.slow-deadline also by the HTTP world without the recorder
 *  (section 3). None guards a sentence the checked connector, the handles or the session does not also enforce on its
 *  own: the session refuses every write outside a write session (mail.update.unlisted-destination: the server refuses the
 *  move; the facade has no command that creates a mailbox), the handles stop every request after the deadline
 *  (mail.deadline-passed, mail.core.deadline-passed) and strip credential headers (mail.http.no-token: the connector never
 *  sees the token, so no variant can leak it), and a malformed local only comes from a category bug
 *  (mail.resolve.local-malformed). */
const UNTARGETED: readonly string[] = [
  'mail.append.draft-no-appenduid', 'mail.append.draft-not-found', 'mail.append.draft-other-error', 'mail.append.sent-copy-iff-client',
  'mail.core.attachment-too-large', 'mail.core.deadline-passed', 'mail.core.fetch-get', 'mail.core.paging', 'mail.core.read-methods-no-writes',
  'mail.core.role-keyword', 'mail.core.roles', 'mail.core.unknown-ref', 'mail.deadline-passed', 'mail.fetch.attachment', 'mail.fetch.get',
  'mail.fetch.get-not-found', 'mail.fetch.get-partial', 'mail.fetch.get-size-fetch', 'mail.fetch.missing-answers', 'mail.fetch.missing-mailbox',
  'mail.fetch.original', 'mail.fetch.stale', 'mail.http.attachment', 'mail.http.get-raw', 'mail.http.get-rebuilt', 'mail.http.list',
  'mail.http.missing-answers', 'mail.http.no-token',
  'mail.http.original', 'mail.http.oversized', 'mail.http.resolve', 'mail.http.save-draft', 'mail.http.save-draft-refused', 'mail.http.search',
  'mail.http.slow-deadline', 'mail.http.thread-ref', 'mail.http.update-archive', 'mail.http.update-archive-missing', 'mail.http.update-flags',
  'mail.http.update-move', 'mail.http.update-partial', 'mail.http.update-protected', 'mail.http.update-trash', 'mail.http.write-outcome-unknown',
  'mail.http.write-read-call', 'mail.http.write-status-mapping',
  'mail.list.counts-at-most-200', 'mail.list.fresh', 'mail.list.role-hints', 'mail.list.roles-by-name', 'mail.list.roles-by-special-use',
  'mail.list.status-error-usable', 'mail.list.status-not-found', 'mail.resolve.local-current-view', 'mail.resolve.local-malformed',
  'mail.resolve.ref-refresh', 'mail.resolve.role', 'mail.resolve.role-missing', 'mail.search.criteria', 'mail.search.empty', 'mail.search.page',
  'mail.search.paging', 'mail.search.snippets', 'mail.search.stale-position', 'mail.update.broken-connection', 'mail.update.copy-fallback',
  'mail.update.copyuid-missing', 'mail.update.destinations', 'mail.update.first-fatal', 'mail.update.flags', 'mail.update.missing-mailbox',
  'mail.update.move', 'mail.update.no-copyuid', 'mail.update.no-own-limits', 'mail.update.stale-and-absent', 'mail.update.store-order',
  'mail.update.unlisted-destination',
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
  it('a connector whose every method refuses fails every mail case that runs in the IMAP world, 73 of 76 (the 63 IMAP cases and the 13 of every world; the gated one and the two describe cases are skipped), and passes the kit\'s two: no case passes vacuously', async () => {
    const refuse = async (): Promise<never> => { throw new BridgeError('internal'); };
    const none = manifestOf(icloudMail, () => ({
      listContainers: refuse, resolveContainer: refuse, search: refuse, fetchMessage: refuse, update: refuse, saveDraft: refuse,
    }));
    const v = await conformanceVerdicts(none, { notApplicable: NOT_APPLICABLE });
    expect(failing(v)).toEqual([...IMAP_CASE_IDS, ...CORE_CASE_IDS].filter((n) => n !== 'mail.update.stable-ids' && !DESCRIBE_CASE_IDS.includes(n)).sort());
    expect(failing(v)).toHaveLength(73);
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
    { flaw: 'log-subject', target: 'mail.canary', how: 'own check', says: /^mail\.canary: an attempted connector log event carries the canary zqSUBJECTcanary8R/, fails: ['mail.canary', 'mail.core.canary'] },
    // The checked connector refuses the untrusted snippet (connector_output_invalid), so every case that searches with
    // snippets fails at that search, the argument case among them; mail.no-untrusted-text fails there too, before its
    // own look at the raw answers.
    { flaw: 'untrusted-text', target: 'mail.no-untrusted-text', how: 'checked connector', says: /^mail\.no-untrusted-text: upstream_unavailable\n/,
      fails: ['mail.arguments-read-only', 'mail.canary', 'mail.core.arguments-read-only', 'mail.core.canary', 'mail.core.plain-results', 'mail.no-untrusted-text', 'mail.search.snippets'] },
    // The missing-answers case also resolves an unlisted local (IMAP answers no error for one).
    { flaw: 'refuse-unlisted', target: 'mail.resolve.local-unlisted', how: 'own check', says: /^mail\.resolve\.local-unlisted: not_found\n/,
      fails: ['mail.fetch.missing-answers', 'mail.resolve.local-unlisted'] },
    { flaw: 'status-deadline-inclusive', target: 'mail.list.counts-deadline', how: 'own check',
      says: /^mail\.list\.counts-deadline: STATUS at 30 s and 17\.5 s left; none at exactly 5 s left:\n/, fails: ['mail.list.counts-deadline'] },
    { flaw: 'forget-on-sent-copy', target: 'mail.append.sent-copy', how: 'own check', says: /^mail\.append\.sent-copy: no forgetFolders for a Sent copy\n/, fails: ['mail.append.sent-copy'] },
    // Revealed only by the checked connector (see Flaw).
    // Sorting a frozen list throws (sanitized to the bare internal error) in every update of two or more ids; the
    // one-id updates (store-order) and the update the canary case swallows do not show it.
    {
      flaw: 'mutates-arguments', target: 'mail.arguments-read-only', how: 'checked connector', says: /^mail\.arguments-read-only: internal\n/,
      fails: ['mail.arguments-read-only', 'mail.fetch.missing-answers', 'mail.update.broken-connection', 'mail.update.copy-fallback', 'mail.update.copyuid-missing', 'mail.update.destinations',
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
      fails: ['mail.core.deadline-passed', 'mail.deadline-passed', 'mail.list.status-broken-throws'] },
    // Every case that resolves a container in a write call (the canary case swallows the refusal).
    { flaw: 'read-method-writes', target: 'mail.read-methods-read-sessions', how: 'checked connector', says: /^mail\.read-methods-read-sessions: internal\n/,
      fails: ['mail.arguments-read-only', 'mail.core.read-methods-no-writes', 'mail.no-untrusted-text', 'mail.read-methods-read-sessions'] },
    // Hidden by the checked connector (see Flaw): only the case's own look beneath it fails.
    // The snapshot never reads a symbol key and hands on plain data, so no other case notices; the raw answer is not plain data.
    { flaw: 'symbol-key-result', target: 'mail.no-untrusted-text', how: 'beneath the checked connector',
      says: /^mail\.no-untrusted-text: resolveContainer: not plain data \(resolveContainer has symbol keys\)\n/, fails: ['mail.core.plain-results', 'mail.no-untrusted-text'] },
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
    // Targeted by a variant here, or (mail.update.stable-ids) by the capability claim above, or (D6a, mail.core.error-fields)
    // by the declaration variant below. Every other case is shown able to fail only by the refusing connector (and, where
    // listed in a variant's `fails`, as a side effect).
    const targeted = new Set([...FLAWS.map((x) => x.target), ...HTTP_FLAWS.map((x) => x.target), 'mail.update.stable-ids', 'mail.core.error-fields', ...DESCRIBE_CASE_IDS]);
    expect(MAIL_CASE_IDS.filter((id) => !targeted.has(id))).toEqual(UNTARGETED);
  });

  // D6a: the per-method error fields. A declaration that leaves out the entry of a method its connector implements (here
  // listContainers, whose errors name no field, so nothing else the connector does changes) fails mail.core.error-fields,
  // and only it, for its pinned reason.
  it('a declaration without the errorFields entry of an implemented method fails mail.core.error-fields (own check), for its pinned reason, and only it', async () => {
    const spec = (icloudMail as { readonly errorFields?: Readonly<Record<string, readonly string[]>> }).errorFields ?? {};
    const fields = Object.freeze(Object.fromEntries(Object.entries(spec).filter(([m]) => m !== 'listContainers')));
    const decl = Object.freeze({ ...icloudMail, errorFields: fields }) as ConnectorManifestDecl;
    const v = await conformanceVerdicts(manifestOf(decl, (h) => referenceMail(h)), { notApplicable: NOT_APPLICABLE });
    expect(failing(v)).toEqual(['mail.core.error-fields']);
    const t = v.find((x) => x.name === 'mail.core.error-fields');
    expect(t?.status === 'fail' ? t.error : '').toMatch(/^mail\.core\.error-fields: listContainers has no errorFields entry/);
  }, 120_000);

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
    expect(CONFORMANCE_SUITES.calendar).toBe(calendarConformance);
    expect(Object.isFrozen(CONFORMANCE_SUITES)).toBe(true);
  });
});

// =====================================================================================================================
// 3. The HTTP world (amendment A-M17): the linked connectors' cases, the world-agnostic cases, and the runner's world rules
//
// THE TWO REFERENCE HTTP CONNECTORS BELOW ARE TEST REFERENCES, NOT THE PRODUCT. They implement the four read methods of a
// linked connector over the HTTP handle (src/connectors/graph-mail and gmail-mail are the product), correctly enough to
// pass every HTTP and world-agnostic case, issuing the requests of the real connectors' walks (the same routes, paths,
// queries and order) and following their status rule and paging rebuild (GATEWAY-CONTRACTS C§21.6, C§21.9 D-R3).
// They live in a test file, so the connector source rules do not apply to them: they use regexes, `new`, computed access
// and module-scope helpers the rules refuse, and the broken variants import the core content module. What IS faithful is
// the behaviour the cases check: the requests and their order, paging rebuilt from the link's token, the status events
// and the absent and swallow sites, the provider's own malformed reason, errors from below rethrown as the same object.
import { gmailMail } from '../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../src/connectors/graph-mail/manifest';
import { linkedStatusError } from '../../../src/gateway/kit';
import type { HttpResponse, MailCapability } from '../../../src/gateway/contract';
import { mapLimit, quoteTerm } from '../../../src/protocols/mailrest/common';
import { HTTP_HEADER_CANARY } from '../../../src/categories/mail/conformance';
import { KIT_HTTP_RECORDER, registeredCases, worldOf } from '../../kit/conformance';

/** Deliberate flaws of the reference HTTP connectors (each targets one case; see HTTP_FLAWS). */
type HttpFlaw =
  | 'follow-link' | 'log-header' | 'retry-after-failure' | 'other-malformed' | 'untrusted-text' | 'mutates-arguments' | 'status-at-absent'
  | 'omit-status' | 'copies-core-errors' | 'log-name';

const FULL = KIT_LIMITS.fullParseMaxBytes;
const GRAPH_ROLES = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'] as const;
const GRAPH_WK: Readonly<Record<string, string>> = { inbox: 'inbox', sent: 'sentitems', drafts: 'drafts', trash: 'deleteditems', junk: 'junkemail', archive: 'archive' };
const G_FOLDER_SELECT = '$select=id,displayName,totalItemCount,unreadItemCount,childFolderCount';
const G_LIST_SELECT = '$select=id,receivedDateTime,from,toRecipients,ccRecipients,subject,bodyPreview,isRead,isDraft,flag,hasAttachments';
const G_SIZE_EXPAND = `$expand=singleValueExtendedProperties(${encodeURIComponent("$filter=id eq 'Integer 0x0E08'")})`;
const KEEP = new Set(['from', 'to', 'cc', 'bcc', 'reply-to', 'subject', 'date', 'message-id', 'in-reply-to', 'references']);
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const count = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);
const ok2xx = (r: HttpResponse): boolean => r.status >= 200 && r.status < 300;
/** Today's parseJsonObject: NON-fatal UTF-8, a non-array object or null. */
function parseObj(bytes: Uint8Array): Obj | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder('utf-8').decode(bytes));
    return isObj(v) ? v : null;
  } catch {
    return null;
  }
}

/** The parts both reference connectors share: requests with the status rule, the provider's malformed reason, the flaws. */
function linkedBase(h: ConnectorHandles<unknown>, p: 'm365' | 'gmail', flaws: ReadonlySet<HttpFlaw>) {
  const own = p === 'm365' ? 'graph_malformed' : 'gmail_malformed';
  const other = p === 'm365' ? 'gmail_malformed' : 'graph_malformed';
  const malformed = (): BridgeError => new BridgeError('upstream_unavailable', { reason: flaws.has('other-malformed') ? other : own });
  /** h.http, errors from below rethrown as they are (or copied: the flaw). */
  const send = async (route: string, path: string): Promise<HttpResponse> => {
    let r: HttpResponse;
    try {
      r = await h.http({ route, method: 'GET', path });
    } catch (e) {
      if (flaws.has('copies-core-errors') && e instanceof BridgeError) throw new BridgeError(e.code, { ...(e.detail as object) } as never);
      throw e;
    }
    if (flaws.has('log-header')) h.log.event('probe', { reason: r.headers['x-ms-diagnostics'] ?? 'empty' } as never);
    return r;
  };
  /** The status rule (C§21.6): the event, then linkedStatusError. */
  const statusFail = (route: string, r: HttpResponse): never => {
    if (!flaws.has('omit-status')) h.log.event('status', { route, status: r.status } as never);
    throw linkedStatusError(p, r.status, r.headers['retry-after'] ?? null);
  };
  /** A JSON route: 2xx → the object (malformed → the provider's reason); otherwise the status rule. */
  const getJson = async (route: string, path: string): Promise<Obj> => {
    const r = await send(route, path);
    if (!ok2xx(r)) return statusFail(route, r);
    return parseObj(r.body) ?? (() => { throw malformed(); })();
  };
  /** An absent site: 404/410 → null with no event (or with one: the flaw); 2xx → the object or null; else the rule. */
  const getAbsent = async (route: string, path: string): Promise<Obj | null> => {
    const r = await send(route, path);
    if (r.status === 404 || r.status === 410) {
      if (flaws.has('status-at-absent')) h.log.event('status', { route, status: r.status } as never);
      return null;
    }
    if (!ok2xx(r)) return statusFail(route, r);
    return parseObj(r.body);
  };
  /** A write (S2): h.http with a method and a body. A network failure or timeout of a non-idempotent POST (`unknown`) leaves
   *  its outcome unknown; anything else from below is rethrown as it is. */
  const write = async (route: string, method: 'POST' | 'PATCH', path: string, body: string | undefined, unknown: boolean): Promise<HttpResponse> => {
    try {
      return await h.http({ route, method, path, ...(body !== undefined ? { body } : {}) });
    } catch (e) {
      if (unknown && e instanceof BridgeError && e.code === 'upstream_unavailable' && (e.detail.reason === 'network' || e.detail.reason === 'timeout')) throw new BridgeError('outcome_unknown');
      throw e;
    }
  };
  /** The write status rule: the event, then 409 and 412 are conflict, a 5xx of a non-idempotent POST an unknown outcome, anything
   *  else linkedStatusError. (No flaw touches it: the flaws are the read paths'.) */
  const writeFail = (route: string, r: HttpResponse, unknown: boolean): never => {
    h.log.event('status', { route, status: r.status } as never);
    if (r.status === 409 || r.status === 412) throw new BridgeError('conflict');
    if (unknown && r.status >= 500 && r.status <= 599) throw new BridgeError('outcome_unknown');
    throw linkedStatusError(p, r.status, r.headers['retry-after'] ?? null);
  };
  return { send, statusFail, getJson, getAbsent, malformed, write, writeFail };
}

type UpdateOutcome = Awaited<ReturnType<NonNullable<MailConnector['update']>>>;
/** The update loop both reference connectors share (the contract of the real connectors': one id at a time, in order; not_found
 *  fails that id only; an unknown outcome fails that id and later ids are not tried; any other failure is thrown when nothing
 *  succeeded and nothing is unknown, else it is first fatal and later ids carry its code without a request). */
async function runUpdate(ids: readonly LocalId[], one: (id: LocalId) => Promise<LocalId | null>): Promise<UpdateOutcome> {
  const results: MailUpdateResultDto[] = [];
  let firstFatal: UpdateOutcome['firstFatal'] = null;
  let succeeded = false;
  let stopped: string | null = null;
  for (const id of ids) {
    if (stopped !== null) {
      results.push({ local: id, ok: false, newLocal: null, error: stopped } as MailUpdateResultDto);
      continue;
    }
    try {
      const newLocal = await one(id);
      results.push({ local: id, ok: true, newLocal, error: null });
      succeeded = true;
    } catch (e) {
      if (!(e instanceof BridgeError)) throw e;
      if (e.code === 'not_found') {
        results.push({ local: id, ok: false, newLocal: null, error: 'not_found' });
        continue;
      }
      if (e.code === 'outcome_unknown') {
        results.push({ local: id, ok: false, newLocal: null, error: 'outcome_unknown' });
        stopped = 'upstream_unavailable';
        continue;
      }
      if (!succeeded && !results.some((r) => r.error === 'outcome_unknown')) throw e;
      results.push({ local: id, ok: false, newLocal: null, error: e.code } as MailUpdateResultDto);
      const code = ['conflict', 'rate_limited', 'too_large', 'unsupported', 'upstream_auth_failed', 'internal'].includes(e.code) ? e.code : 'upstream_unavailable';
      firstFatal = { code, detail: {} } as UpdateOutcome['firstFatal'];
      stopped = e.code;
    }
  }
  return { results, firstFatal };
}
const stdBase64 = (bytes: Uint8Array): string => btoa(Array.from(bytes, (c) => String.fromCharCode(c)).join(''));

interface GraphBox { readonly local: LocalId; readonly name: string; readonly fullName: string; readonly path: string[]; readonly role: MailRole | null; readonly urlPart: string; readonly messages: number | null; readonly unseen: number | null }

function referenceGraph(h: ConnectorHandles<unknown>, flaws: ReadonlySet<HttpFlaw> = new Set()): MailConnector {
  const b = linkedBase(h, 'm365', flaws);
  const memo = new Map<string, GraphBox>();
  const enc = encodeURIComponent;
  const dtoOf = (x: GraphBox): MailContainerDto => ({
    local: x.local, name: x.name, fullName: x.fullName, path: x.path, kind: 'folder', role: x.role, roleHints: [], selectable: true, messages: x.messages, unseen: x.unseen,
  });
  const remember = (x: GraphBox): MailContainerDto => {
    memo.set(x.local, x);
    return dtoOf(x);
  };
  const wellKnown = async (role: string): Promise<{ id: string; displayName: string } | null> => {
    const o = await b.getAbsent('well-known', `/v1.0/me/mailFolders/${GRAPH_WK[role]}?$select=id,displayName`);
    return o !== null && typeof o.id === 'string' && typeof o.displayName === 'string' ? { id: o.id, displayName: o.displayName } : null;
  };
  /** The next page of a level (C§21.9 D-R3): rebuilt on our base from the link's $skiptoken, or null (a `page` event for a string
   *  link without one). The flaw follows the link as given. */
  const nextPage = (base: string, link: unknown): string | null => {
    if (typeof link !== 'string') return null;
    let u: URL | null = null;
    try {
      u = new URL(link);
    } catch {
      u = null;
    }
    if (flaws.has('follow-link')) return u === null ? link : u.pathname + u.search;
    const token = u !== null && u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.searchParams.get('$skiptoken') : null;
    if (token === null) {
      h.log.event('page', { reason: 'truncated' });
      return null;
    }
    return `${base}?${G_FOLDER_SELECT}&$top=100&$skiptoken=${enc(token)}`;
  };
  const allFolders = async (): Promise<GraphBox[]> => {
    const out: GraphBox[] = [];
    const level = async (route: string, base: string, prefix: string[]): Promise<{ box: GraphBox; children: number }[]> => {
      const found: { box: GraphBox; children: number }[] = [];
      let path: string | null = `${base}?${G_FOLDER_SELECT}&$top=100`;
      while (path !== null) {
        let body: Obj;
        try {
          body = await b.getJson(route, path);
        } catch (e) {
          // The flaw: one more listing request after a failed one.
          if (flaws.has('retry-after-failure')) await h.http({ route, method: 'GET', path }).catch(() => undefined);
          throw e;
        }
        for (const v of Array.isArray(body.value) ? body.value : []) {
          if (!isObj(v) || typeof v.id !== 'string' || typeof v.displayName !== 'string') continue;
          const segs = [...prefix, v.displayName];
          found.push({
            box: { local: `id:${v.id}` as LocalId, name: v.displayName, fullName: segs.join('/'), path: segs, role: null, urlPart: enc(v.id), messages: count(v.totalItemCount), unseen: count(v.unreadItemCount) },
            children: count(v.childFolderCount) ?? 0,
          });
        }
        path = nextPage(base, body['@odata.nextLink']);
      }
      return found;
    };
    let frontier = await level('folders', '/v1.0/me/mailFolders', []);
    for (let depth = 0; frontier.length > 0 && depth < 6; depth++) {
      out.push(...frontier.map((f) => f.box));
      const next: { box: GraphBox; children: number }[] = [];
      for (const f of frontier) {
        if (f.children > 0) next.push(...(await level('folder-children', `/v1.0/me/mailFolders/${f.box.urlPart}/childFolders`, f.box.path)));
      }
      frontier = next;
    }
    return out;
  };
  const roleBox = (role: MailRole, wk: { id: string; displayName: string }): GraphBox => ({
    local: `wk:${GRAPH_WK[role]}` as LocalId, name: wk.displayName, fullName: wk.displayName, path: [wk.displayName], role, urlPart: GRAPH_WK[role] as string, messages: null, unseen: null,
  });
  const sizeOf = (m: Obj): number | null => {
    const props = Array.isArray(m.singleValueExtendedProperties) ? m.singleValueExtendedProperties : [];
    const p = props.find((x): x is Obj => isObj(x) && typeof x.id === 'string' && /^integer\s+0x0*e08$/i.test(x.id.trim()));
    const n = p === undefined ? NaN : Number(p.value);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  };
  const iso = (v: unknown): string | null => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? new Date(Date.parse(v)).toISOString() : null);
  const addr = (v: unknown): { name: string | null; address: string } | null =>
    (isObj(v) && isObj(v.emailAddress) && typeof v.emailAddress.address === 'string' ? { name: str(v.emailAddress.name), address: v.emailAddress.address } : null);
  const addrs = (v: unknown): { name: string | null; address: string }[] => (Array.isArray(v) ? v.map(addr).filter((x): x is { name: string | null; address: string } => x !== null) : []);
  const flagsOf = (m: Obj): MailEnvelopeDto['flags'] => ({ seen: m.isRead === true, flagged: isObj(m.flag) && m.flag.flagStatus === 'flagged', answered: false, draft: m.isDraft === true });
  /** The raw MIME (route message-raw, 4 MiB): null for a too_large of any origin (after its status event for a 413). */
  const rawOf = async (gid: string): Promise<Uint8Array | null> => {
    let r: HttpResponse;
    try {
      r = await b.send('message-raw', `/v1.0/me/messages/${enc(gid)}/$value`);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
    if (ok2xx(r)) return r.body;
    if (r.status === 413) {
      h.log.event('status', { route: 'message-raw', status: 413 });
      return null;
    }
    return b.statusFail('message-raw', r);
  };
  const metaOf = async (gid: string): Promise<{ meta: Obj; folder: string | null }> => {
    const meta = await b.getJson('message-meta', `/v1.0/me/messages/${enc(gid)}?$select=id,parentFolderId,receivedDateTime,isRead,isDraft,flag&${G_SIZE_EXPAND}`);
    const parent = str(meta.parentFolderId);
    let folder: string | null = null;
    if (parent !== null && /^[!-~]{1,512}$/.test(parent)) {
      const r = await b.send('folder-get', `/v1.0/me/mailFolders/${enc(parent)}?$select=displayName`);
      if (r.status === 404 || r.status === 410) h.log.event('status', { route: 'folder-get', status: r.status });   // swallowed
      else if (!ok2xx(r)) b.statusFail('folder-get', r);
      else folder = str((parseObj(r.body) ?? (() => { throw b.malformed(); })()).displayName);
    }
    return { meta, folder };
  };
  return {
    async listContainers() {
      const tree = allFolders();
      const wks = Promise.all(GRAPH_ROLES.map((r) => wellKnown(r)));
      const [all, known] = await Promise.all([tree, wks]);
      const roleOf = new Map<string, MailRole>();
      GRAPH_ROLES.forEach((r, i) => { const k = known[i]; if (k !== null && k !== undefined) roleOf.set(`id:${k.id}`, r); });
      // The flaw 'log-name': every folder name spelled in a log event (the handle drops it: the reason is not closed).
      if (flaws.has('log-name')) for (const x of all) h.log.event('probe', { reason: x.name } as never);
      return all.map((x) => remember({ ...x, role: roleOf.get(x.local) ?? null }));
    },
    async resolveContainer(ref: MailContainerRef) {
      if ('role' in ref) {
        const wk = await wellKnown(ref.role);
        if (wk === null) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
        return remember(roleBox(ref.role, wk));
      }
      if ('local' in ref) {
        const x = memo.get(ref.local);
        if (x === undefined) throw new BridgeError('not_found');
        return dtoOf(x);
      }
      const keyword = ref.ref.trim().toLowerCase();
      if ((GRAPH_ROLES as readonly string[]).includes(keyword)) {
        const wk = await wellKnown(keyword);
        if (wk === null) throw new BridgeError('not_found', { field: ref.field });
        return remember(roleBox(keyword as MailRole, wk));
      }
      const all = await allFolders();
      const hit = all.find((x) => x.fullName === ref.ref) ?? all.find((x) => x.fullName.toLowerCase() === ref.ref.toLowerCase());
      if (hit === undefined) throw new BridgeError('not_found', { field: ref.field });
      return remember(hit);
    },
    async search(q, page) {
      if (flaws.has('mutates-arguments')) (q as { includeSnippets: boolean }).includeSnippets = q.includeSnippets;
      const box = memo.get(q.container);
      if (box === undefined) throw new BridgeError('internal');
      const words: string[] = [];
      const kql = (prefix: string, v: string | undefined): void => {
        for (const w of (v ?? '').replace(/[^\p{L}\p{N}@._+-]+/gu, ' ').trim().split(' ').filter((x) => x.length > 0).slice(0, 20)) words.push(prefix + w);
      };
      kql('from:', q.from); kql('to:', q.to); kql('subject:', q.subject); kql('', q.text);
      let path = `/v1.0/me/mailFolders/${box.urlPart}/messages?${G_LIST_SELECT}&${G_SIZE_EXPAND}&$top=${page.limit}`;
      let clientFilter = false;
      if (words.length > 0) {
        path += `&$search=${enc(`"${words.join(' ')}"`)}`;
        clientFilter = q.unreadOnly === true || q.flaggedOnly === true;
      } else {
        const f = [`receivedDateTime ge ${q.since !== undefined ? `${q.since}T00:00:00Z` : '1900-01-01T00:00:00Z'}`];
        if (q.before !== undefined) f.push(`receivedDateTime lt ${q.before}T00:00:00Z`);
        if (q.unreadOnly === true) f.push('isRead eq false');
        if (q.flaggedOnly === true) f.push("flag/flagStatus eq 'flagged'");
        path += `&$filter=${enc(f.join(' and '))}&$orderby=${enc('receivedDateTime desc')}`;
      }
      const pos = page.position as { f?: string; t?: string } | null;
      if (pos !== null && typeof pos.t === 'string') path += pos.t.startsWith('st:') ? `&$skiptoken=${pos.t.slice(3)}` : `&$skip=${pos.t.slice(3)}`;
      const body = await b.getJson('messages-list', path);
      const items: MailEnvelopeDto[] = [];
      for (const m of Array.isArray(body.value) ? body.value : []) {
        if (!isObj(m) || typeof m.id !== 'string' || !/^[!-~]{1,512}$/.test(m.id)) continue;
        const flags = flagsOf(m);
        if (clientFilter && ((q.unreadOnly === true && flags.seen === true) || (q.flaggedOnly === true && flags.flagged !== true))) continue;
        const from = addr(m.from);
        const snippet = q.includeSnippets && typeof m.bodyPreview === 'string'
          ? (flaws.has('untrusted-text') ? { kind: 'text', text: untrusted(m.bodyPreview, 100) } as unknown as MailEnvelopeDto['snippet'] : { kind: 'text' as const, text: m.bodyPreview })
          : null;
        items.push({
          local: m.id as LocalId, containers: [box.local], containerName: box.fullName, receivedAt: iso(m.receivedDateTime), flags, sizeBytes: sizeOf(m),
          hasAttachments: typeof m.hasAttachments === 'boolean' ? m.hasAttachments : null, snippet,
          addresses: { from: from === null ? [] : [from], to: addrs(m.toRecipients), cc: addrs(m.ccRecipients) }, subject: str(m.subject), headersDecoded: true,
        } as MailEnvelopeDto);
        if (items.length >= page.limit) break;
      }
      let next: { f: string; t: string } | null = null;
      const link = body['@odata.nextLink'];
      if (typeof link === 'string') {
        try {
          const u = new URL(link);
          const tok = u.protocol === 'https:' && u.hostname === 'graph.microsoft.com' ? u.searchParams.get('$skiptoken') : null;
          if (tok !== null) next = { f: box.local, t: `st:${enc(tok)}` };
        } catch {
          next = null;
        }
      }
      return { items, next };
    },
    async fetchMessage(id: LocalId, o: MailFetchOptions) {
      if (!/^[!-~]{1,512}$/.test(id)) throw new BridgeError('internal');
      if (o.mode === 'original') {
        let raw: Uint8Array | null;
        try {
          raw = await rawOf(id);
        } catch (e) {
          if (e instanceof BridgeError && e.code === 'not_found') throw new BridgeError('not_found', { field: o.field });
          throw e;
        }
        if (raw === null) throw new BridgeError('too_large', { limit: FULL });
        return { mode: 'original' as const, bytes: raw, sizeBytes: raw.byteLength };
      }
      const { meta, folder } = await metaOf(id);
      const size = sizeOf(meta);
      if (o.mode === 'attachment') {
        if (size !== null && size > FULL) throw new BridgeError('too_large', { limit: FULL });
        const raw = await rawOf(id);
        if (raw === null) throw new BridgeError('too_large', { limit: FULL });
        return { mode: 'attachment' as const, bytes: raw, sizeBytes: size ?? raw.byteLength };
      }
      const summary = { containerName: folder, receivedAt: iso(meta.receivedDateTime), flags: flagsOf(meta) };
      const raw = size === null || size <= FULL ? await rawOf(id) : null;
      if (raw !== null) return { mode: 'linked' as const, form: 'raw' as const, bytes: raw, providerSize: size, summary };
      const full = await b.getJson('message-meta', `/v1.0/me/messages/${enc(id)}?$select=internetMessageHeaders,subject,from,toRecipients,ccRecipients,bccRecipients,replyTo,internetMessageId,receivedDateTime,body`);
      const atts = await b.getJson('attachments', `/v1.0/me/messages/${enc(id)}/attachments?$select=name,contentType,size,isInline&$top=100`);
      const all = (Array.isArray(full.internetMessageHeaders) ? full.internetMessageHeaders : []).filter(isObj).map((x) => ({ name: str(x.name) ?? '', value: str(x.value) ?? '' }));
      const fromList = addrs([full.from]);
      return {
        mode: 'linked' as const, form: 'rebuilt' as const, providerSize: size, summary,
        rebuilt: {
          headers: all.filter((x) => KEEP.has(x.name.toLowerCase())).slice(0, 200), transportHeaders: all.length > 0,
          structured: all.length > 0 ? null : {
            from: fromList.slice(0, 1), to: addrs(full.toRecipients), cc: addrs(full.ccRecipients), bcc: addrs(full.bccRecipients), replyTo: addrs(full.replyTo),
            subject: str(full.subject), messageId: str(full.internetMessageId), receivedAt: iso(full.receivedDateTime),
          },
          body: isObj(full.body) && typeof full.body.content === 'string' ? { kind: full.body.contentType === 'html' ? 'html' as const : 'text' as const, content: full.body.content } : null,
          attachments: (Array.isArray(atts.value) ? atts.value : []).filter(isObj).slice(0, 500).map((a) => ({
            filename: str(a.name), mimeType: str(a.contentType) ?? 'application/octet-stream', sizeBytes: typeof a.size === 'number' ? a.size : 0, inline: a.isInline === true,
          })),
        },
      };
    },
    async update(ids: readonly LocalId[], change: MailChange) {
      const out: Obj = {};
      if (typeof change.markRead === 'boolean') out.isRead = change.markRead;
      if (typeof change.flagged === 'boolean') out.flag = { flagStatus: change.flagged ? 'flagged' : 'notFlagged' };
      const patch = Object.keys(out).length > 0 ? JSON.stringify(out) : null;
      let dest: string | null = null;
      const target = change.moveTo;
      if (target !== undefined) {
        const box = memo.get(target.local);
        if (box !== undefined && (box.role === 'drafts' || box.role === 'sent')) throw new BridgeError('internal');
        if (target.local.startsWith('wk:')) {
          dest = target.local.slice(3);
          if (!['inbox', 'archive', 'deleteditems', 'junkemail'].includes(dest)) throw new BridgeError('internal');
        } else if (target.local.startsWith('id:')) {
          dest = target.local.slice(3);
        } else {
          throw new BridgeError('internal');
        }
      }
      if (patch === null && dest === null) throw new BridgeError('internal');
      return runUpdate(ids, async (id) => {
        if (patch !== null) {
          const r = await b.write('message-flags', 'PATCH', `/v1.0/me/messages/${enc(id)}`, patch, false);
          if (!ok2xx(r)) return b.writeFail('message-flags', r, false);
        }
        if (dest === null) return null;
        const r = await b.write('message-move', 'POST', `/v1.0/me/messages/${enc(id)}/move`, JSON.stringify({ destinationId: dest }), true);
        if (!ok2xx(r)) {
          if (dest === 'archive' && (r.status === 400 || r.status === 404)) {
            h.log.event('status', { route: 'message-move', status: r.status });
            throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
          }
          return b.writeFail('message-move', r, true);
        }
        const moved = str((parseObj(r.body) ?? {}).id);
        return moved === null ? null : (moved as LocalId);
      });
    },
    async saveDraft(m: ComposedMessage) {
      if (m.mode !== 'draft') throw new BridgeError('internal');
      const r = await b.write('draft-create', 'POST', '/v1.0/me/messages', stdBase64(m.bytes), true);
      if (!ok2xx(r)) return b.writeFail('draft-create', r, true);
      const id = str((parseObj(r.body) ?? {}).id);
      return { local: id === null ? null : (id as LocalId) };
    },
  };
}

const GMAIL_ROLE_LABEL: Readonly<Record<string, string>> = { inbox: 'INBOX', sent: 'SENT', drafts: 'DRAFT', trash: 'TRASH', junk: 'SPAM' };
const GMAIL_ROLE_OF: Readonly<Record<string, MailRole>> = { INBOX: 'inbox', SENT: 'sent', DRAFT: 'drafts', TRASH: 'trash', SPAM: 'junk' };
const GMAIL_LISTED = new Set(['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH', 'STARRED', 'IMPORTANT']);
const GMAIL_LOCATION = ['INBOX', 'SENT', 'DRAFT', 'SPAM', 'TRASH'];
const META_QUERY = 'format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=Message-ID&metadataHeaders=Content-Type';

function referenceGmail(h: ConnectorHandles<unknown>, flaws: ReadonlySet<HttpFlaw> = new Set()): MailConnector {
  const b = linkedBase(h, 'gmail', flaws);
  const label = (id: string, name: string, counts: { messages: number | null; unseen: number | null } | null): MailContainerDto => ({
    local: id as LocalId, name, fullName: name, path: [name], kind: 'label', role: GMAIL_ROLE_OF[id] ?? null, roleHints: [], selectable: true,
    messages: counts?.messages ?? null, unseen: counts?.unseen ?? null,
  });
  const allMail = (): MailContainerDto => ({
    local: '*' as LocalId, name: 'All Mail', fullName: 'All Mail', path: ['All Mail'], kind: 'virtual', role: null, roleHints: [], selectable: true, messages: null, unseen: null,
  });
  const labels = async (): Promise<{ id: string; name: string; type: string }[]> => {
    const body = await b.getJson('labels', '/gmail/v1/users/me/labels');
    return (Array.isArray(body.labels) ? body.labels : []).filter(isObj)
      .filter((l) => typeof l.id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(l.id) && typeof l.name === 'string')
      .map((l) => ({ id: l.id as string, name: l.name as string, type: str(l.type) ?? 'user' }));
  };
  const flagsOf = (ids: readonly string[]): MailEnvelopeDto['flags'] => ({ seen: !ids.includes('UNREAD'), flagged: ids.includes('STARRED'), answered: false, draft: ids.includes('DRAFT') });
  const labelIdsOf = (m: Obj): string[] => (Array.isArray(m.labelIds) ? m.labelIds.filter((x): x is string => typeof x === 'string') : []);
  const internalIso = (v: unknown): string | null => {
    const n = Number(v);
    return Number.isSafeInteger(n) && n > 0 ? new Date(n).toISOString() : null;
  };
  const headerList = (p: unknown): { name: string; value: string }[] =>
    (isObj(p) && Array.isArray(p.headers) ? p.headers.filter(isObj).slice(0, 500).map((x) => ({ name: str(x.name) ?? '', value: str(x.value) ?? '' })) : []);
  const b64 = (s: unknown): Uint8Array | null => {
    if (typeof s !== 'string') return null;
    const t = s.replace(/=+$/, '');
    if (!/^[A-Za-z0-9_-]*$/.test(t)) return null;
    try {
      const bin = atob(t.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (t.length % 4)) % 4));
      return Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    } catch {
      return null;
    }
  };
  const archiveBox = (): MailContainerDto => ({
    local: '~archive' as LocalId, name: 'Archive', fullName: 'Archive', path: ['Archive'], kind: 'virtual', role: 'archive', roleHints: [], selectable: false, messages: null, unseen: null,
  });
  /** The raw form of a message (route message-raw, 6 MiB): null for a too_large of any origin or a message above 4 MiB. */
  const rawFor = async (id: string): Promise<Uint8Array | null> => {
    let r: HttpResponse;
    try {
      r = await b.send('message-raw', `/gmail/v1/users/me/messages/${id}?format=raw`);
    } catch (e) {
      if (e instanceof BridgeError && e.code === 'too_large') return null;
      throw e;
    }
    if (r.status === 413) {
      h.log.event('status', { route: 'message-raw', status: 413 });
      return null;
    }
    if (!ok2xx(r)) return b.statusFail('message-raw', r);
    const o2 = parseObj(r.body);
    if (o2 === null) throw b.malformed();
    const bytes = b64(o2.raw);
    if (bytes === null) throw b.malformed();
    return bytes.byteLength > FULL ? null : bytes;
  };
  return {
    async listContainers() {
      const kept = (await labels()).filter((l) => l.type !== 'system' || GMAIL_LISTED.has(l.id));
      if (kept.length > 1000) throw new BridgeError('too_large', { reason: 'too_many_folders', limit: 1000 });
      const counted = kept.slice(0, KIT_LIMITS.linkedFolderCountsMax);
      const counts = await mapLimit(counted, KIT_LIMITS.linkedConcurrency, async (l) => {
        if (h.deadlineAt - h.now() < 5_000) return null;
        const o = await b.getAbsent('label', `/gmail/v1/users/me/labels/${encodeURIComponent(l.id)}`);
        return o === null ? null : { messages: count(o.messagesTotal), unseen: count(o.messagesUnread) };
      });
      if (flaws.has('log-name')) for (const l of kept) h.log.event('probe', { reason: l.name } as never);
      return [...kept.map((l, i) => label(l.id, l.name, counts[i] ?? null)), allMail()];
    },
    async resolveContainer(ref: MailContainerRef) {
      if ('role' in ref) {
        if (ref.role === 'archive') return archiveBox();
        const id = GMAIL_ROLE_LABEL[ref.role];
        if (id === undefined) throw new BridgeError('unsupported', { reason: 'folder_role_missing' });
        return label(id, id, null);
      }
      if ('local' in ref) {
        if (ref.local === '*') return allMail();
        if (ref.local === '~archive') return archiveBox();
        if (GMAIL_ROLE_OF[ref.local] !== undefined) return label(ref.local, ref.local, null);
        throw new BridgeError('not_found');
      }
      const f = ref.ref.trim();
      const role = f.toLowerCase();
      if (role === 'all mail' || role === 'all') return allMail();
      if (role === 'archive') throw new BridgeError('not_found', { field: ref.field });
      const id = GMAIL_ROLE_LABEL[role];
      if (id !== undefined) return label(id, id, null);
      const all = await labels();
      const hit = all.find((l) => l.name === f) ?? all.find((l) => l.id === f) ?? all.find((l) => l.name.toLowerCase() === role);
      if (hit === undefined) throw new BridgeError('not_found', { field: ref.field });
      return label(hit.id, hit.name, null);
    },
    async search(q, page) {
      if (flaws.has('mutates-arguments')) (q as { includeSnippets: boolean }).includeSnippets = q.includeSnippets;
      if (q.container !== '*' && !/^[A-Za-z0-9_-]{1,128}$/.test(q.container)) throw new BridgeError('internal');
      const terms: string[] = [];
      if (q.from !== undefined) terms.push(`from:${quoteTerm(q.from)}`);
      if (q.to !== undefined) terms.push(`to:${quoteTerm(q.to)}`);
      if (q.subject !== undefined) terms.push(`subject:${quoteTerm(q.subject)}`);
      if (q.text !== undefined) terms.push(quoteTerm(q.text));
      if (q.unreadOnly === true) terms.push('is:unread');
      if (q.flaggedOnly === true) terms.push('is:starred');
      const pos = page.position as { t?: string } | null;
      const path = `/gmail/v1/users/me/messages?maxResults=${page.limit}${q.container === '*' ? '' : `&labelIds=${encodeURIComponent(q.container)}`}`
        + `${terms.length > 0 ? `&q=${encodeURIComponent(terms.join(' '))}` : ''}${pos !== null && typeof pos.t === 'string' ? `&pageToken=${encodeURIComponent(pos.t)}` : ''}`;
      const body = await b.getJson('messages-list', path);
      const ids = (Array.isArray(body.messages) ? body.messages : []).filter(isObj).map((m) => m.id)
        .filter((x): x is string => typeof x === 'string' && /^[0-9a-f]{6,32}$/.test(x)).slice(0, page.limit);
      const name = q.container === '*' ? 'All Mail' : q.container;
      let hits: (Obj | null)[];
      try {
        hits = await mapLimit(ids, KIT_LIMITS.linkedConcurrency, async (gid) => b.getAbsent('message', `/gmail/v1/users/me/messages/${gid}?${META_QUERY}`));
      } catch (e) {
        // The flaw: the id list asked for once more after a failed metadata read.
        if (flaws.has('retry-after-failure')) await h.http({ route: 'messages-list', method: 'GET', path }).catch(() => undefined);
        throw e;
      }
      const items: MailEnvelopeDto[] = [];
      hits.forEach((m, i) => {
        if (m === null) return;
        const hs = headerList(m.payload).filter((x) => /^[A-Za-z][A-Za-z0-9-]{0,40}$/.test(x.name));
        const block = hs.map((x) => `${x.name}: ${x.value.replace(/[\r\n\u0000]+/g, ' ').slice(0, 8000)}`).join('\r\n');
        const mime = isObj(m.payload) ? (str(m.payload.mimeType) ?? '') : '';
        const snippet = q.includeSnippets && typeof m.snippet === 'string'
          ? (flaws.has('untrusted-text') ? { kind: 'text', text: untrusted(m.snippet, 100) } as unknown as MailEnvelopeDto['snippet'] : { kind: 'text' as const, text: m.snippet })
          : null;
        const se = count(m.sizeEstimate);
        items.push({
          // The searched container first, then every other label of the message, listed or not (at most 50 in all).
          local: ids[i] as LocalId, containers: [...new Set([q.container, ...labelIdsOf(m).filter((l) => /^[A-Za-z0-9_-]{1,128}$/.test(l)) as LocalId[]])].slice(0, 50),
          containerName: name, receivedAt: internalIso(m.internalDate), flags: flagsOf(labelIdsOf(m)), sizeBytes: se,
          hasAttachments: mime.toLowerCase() === 'multipart/mixed' ? true : null, snippet, headerBlock: new TextEncoder().encode(block),
        } as MailEnvelopeDto);
      });
      const tok = str(body.nextPageToken);
      // The flaw 'follow-link': the provider's page token handed on as given, whatever it holds.
      return { items, next: tok !== null && (flaws.has('follow-link') || /^[A-Za-z0-9_-]{1,512}$/.test(tok)) ? { f: q.container, t: tok } : null };
    },
    async fetchMessage(id: LocalId, o: MailFetchOptions) {
      if (!/^[0-9a-f]{6,32}$/.test(id)) throw new BridgeError('internal');
      if (o.mode === 'original') {
        let raw: Uint8Array | null;
        try {
          raw = await rawFor(id);
        } catch (e) {
          if (e instanceof BridgeError && e.code === 'not_found') throw new BridgeError('not_found', { field: o.field });
          throw e;
        }
        if (raw === null) throw new BridgeError('too_large', { limit: FULL });
        return { mode: 'original' as const, bytes: raw, sizeBytes: raw.byteLength };
      }
      const min = await b.getJson('message', `/gmail/v1/users/me/messages/${id}?format=minimal`);
      const ids = labelIdsOf(min);
      const size = count(min.sizeEstimate);
      const rawOf = (): Promise<Uint8Array | null> => rawFor(id);
      if (o.mode === 'attachment') {
        if (size !== null && size > FULL) throw new BridgeError('too_large', { limit: FULL });
        const raw = await rawOf();
        if (raw === null) throw new BridgeError('too_large', { limit: FULL });
        return { mode: 'attachment' as const, bytes: raw, sizeBytes: raw.byteLength };
      }
      const summary = { containerName: GMAIL_LOCATION.find((l) => ids.includes(l)) ?? 'All Mail', receivedAt: internalIso(min.internalDate), flags: flagsOf(ids) };
      const raw = size === null || size <= FULL ? await rawOf() : null;
      if (raw !== null) return { mode: 'linked' as const, form: 'raw' as const, bytes: raw, providerSize: size, summary };
      const full = await b.getJson('message-raw', `/gmail/v1/users/me/messages/${id}?format=full`);
      const payload = isObj(full.payload) ? full.payload : {};
      const data = isObj(payload.body) ? b64(payload.body.data) : null;
      const mime = (str(payload.mimeType) ?? '').toLowerCase();
      return {
        mode: 'linked' as const, form: 'rebuilt' as const, providerSize: size, summary,
        rebuilt: {
          headers: headerList(payload).filter((x) => KEEP.has(x.name.toLowerCase())).slice(0, 200), transportHeaders: true, structured: null,
          body: data !== null && (mime === 'text/plain' || mime === 'text/html') ? { kind: mime === 'text/html' ? 'html' as const : 'text' as const, content: new TextDecoder().decode(data) } : null,
          attachments: [],
        },
      };
    },
    async update(ids: readonly LocalId[], change: MailChange) {
      const add: string[] = [];
      const remove: string[] = [];
      let trash = false;
      const target = change.moveTo;
      if (target !== undefined) {
        const l = target.local;
        if (l === 'TRASH') trash = true;
        else if (l === '~archive' || l === '*') remove.push('INBOX');
        else if (l === 'INBOX') add.push('INBOX');
        else if (/^Label_[0-9]{1,20}$/.test(l)) {
          add.push(l);
          remove.push('INBOX');
        } else throw new BridgeError('unsupported', { reason: 'move_unavailable' });
      }
      if (change.markRead === true) remove.push('UNREAD');
      else if (change.markRead === false) add.push('UNREAD');
      if (change.flagged === true) add.push('STARRED');
      else if (change.flagged === false) remove.push('STARRED');
      const body = add.length + remove.length === 0 ? null : JSON.stringify({ ...(add.length > 0 ? { addLabelIds: add } : {}), ...(remove.length > 0 ? { removeLabelIds: remove } : {}) });
      if (body === null && !trash) throw new BridgeError('internal');
      return runUpdate(ids, async (id) => {
        if (body !== null) {
          const r = await b.write('message-modify', 'POST', `/gmail/v1/users/me/messages/${id}/modify`, body, false);
          if (!ok2xx(r)) return b.writeFail('message-modify', r, false);
        }
        if (trash) {
          const r = await b.write('message-trash', 'POST', `/gmail/v1/users/me/messages/${id}/trash`, undefined, false);
          if (!ok2xx(r)) return b.writeFail('message-trash', r, false);
        }
        return id;
      });
    },
    async saveDraft(m: ComposedMessage, o: { readonly threadRef?: string | null }) {
      if (m.mode !== 'draft') throw new BridgeError('internal');
      const raw = stdBase64(m.bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      const thread = o.threadRef;
      const body = JSON.stringify({ message: typeof thread === 'string' ? { raw, threadId: thread } : { raw } });
      const r = await b.write('draft-create', 'POST', '/gmail/v1/users/me/drafts', body, true);
      if (!ok2xx(r)) return b.writeFail('draft-create', r, true);
      const message = (parseObj(r.body) ?? {}).message;
      const id = isObj(message) ? str(message.id) : null;
      return { local: id === null || !/^[0-9a-f]{6,32}$/.test(id) ? null : (id as LocalId) };
    },
    async threadRef(id: LocalId) {
      if (!/^[0-9a-f]{6,32}$/.test(id)) throw new BridgeError('internal');
      const r = await b.send('message-thread', `/gmail/v1/users/me/messages/${id}?format=minimal`);
      if (r.status === 404 || r.status === 410) {
        h.log.event('status', { route: 'message-thread', status: r.status });
        throw new BridgeError('not_found', { field: 'replyToId' });
      }
      if (!ok2xx(r)) return b.statusFail('message-thread', r);
      const o2 = parseObj(r.body);
      if (o2 === null) throw b.malformed();
      const t = str(o2.threadId);
      return t !== null && /^[0-9a-f]{6,32}$/.test(t) ? t : null;
    },
  };
}

function httpManifest(decl: ConnectorManifestDecl, create: (h: ConnectorHandles<unknown>) => unknown): AnyConnectorManifest {
  return defineConnector(decl as typeof graphMail, {
    capabilities: async () => [...(decl.baseCapabilities as readonly MailCapability[])],
    create: create as (h: ConnectorHandles<unknown>) => never,
  }) as unknown as AnyConnectorManifest;
}
const REFERENCE_GRAPH = httpManifest(graphMail, (h) => referenceGraph(h));
const REFERENCE_GMAIL = httpManifest(gmailMail, (h) => referenceGmail(h));

runConformance(REFERENCE_GRAPH);
runConformance(REFERENCE_GMAIL);

/** The 63 cases of the IMAP world (world 'imap'), the 13 of every world (no world) and the 32 of the HTTP world (world
 *  'http'), each sorted: together exactly MAIL_CASE_IDS. */
const IMAP_CASE_IDS: readonly string[] = [
  'mail.append.draft', 'mail.append.draft-no-appenduid', 'mail.append.draft-not-found', 'mail.append.draft-other-error', 'mail.append.sent-copy',
  'mail.append.sent-copy-iff-client', 'mail.arguments-read-only', 'mail.canary', 'mail.deadline-passed', 'mail.describe.missing', 'mail.fetch.attachment',
  'mail.fetch.get', 'mail.fetch.get-not-found', 'mail.fetch.get-partial', 'mail.fetch.get-size-fetch', 'mail.fetch.missing-answers',
  'mail.fetch.missing-mailbox', 'mail.fetch.original', 'mail.fetch.stale',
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
const CORE_CASE_IDS: readonly string[] = [
  'mail.core.arguments-read-only', 'mail.core.attachment-too-large', 'mail.core.canary', 'mail.core.deadline-passed', 'mail.core.describe',
  'mail.core.error-fields', 'mail.core.fetch-get', 'mail.core.paging', 'mail.core.plain-results', 'mail.core.read-methods-no-writes',
  'mail.core.role-keyword', 'mail.core.roles', 'mail.core.unknown-ref',
];
const HTTP_CASE_IDS: readonly string[] = [
  'mail.http.attachment', 'mail.http.describe', 'mail.http.get-raw', 'mail.http.get-rebuilt', 'mail.http.header-canary', 'mail.http.list',
  'mail.http.malformed', 'mail.http.missing-answers', 'mail.http.no-token', 'mail.http.nothing-after-failure', 'mail.http.original', 'mail.http.oversized', 'mail.http.paging-links', 'mail.http.redirect', 'mail.http.resolve',
  'mail.http.save-draft', 'mail.http.save-draft-refused', 'mail.http.search', 'mail.http.slow-deadline', 'mail.http.status-absent-sites',
  'mail.http.status-mapping', 'mail.http.thread-ref', 'mail.http.update-archive', 'mail.http.update-archive-missing', 'mail.http.update-flags',
  'mail.http.update-move', 'mail.http.update-partial', 'mail.http.update-protected', 'mail.http.update-trash', 'mail.http.write-outcome-unknown',
  'mail.http.write-read-call', 'mail.http.write-status-mapping',
];
/** The cases a refusing connector passes in the HTTP world, per provider, and why it may: Graph has no `threadRef` (the MIME
 *  headers carry the thread), and a connector that implements nothing has none either, so `mail.http.thread-ref` is satisfied
 *  for Graph by exactly what refusing everything does. Gmail has threadRef, so there the refusing connector fails every case. */
const HTTP_REFUSE_PASSES: Readonly<Record<'graph' | 'gmail', readonly string[]>> = { graph: ['mail.http.thread-ref'], gmail: [] };

const PROVIDERS = [
  { p: 'graph', decl: graphMail, ref: referenceGraph },
  { p: 'gmail', decl: gmailMail, ref: referenceGmail },
] as const;
type Provider = (typeof PROVIDERS)[number]['p'];

describe('worlds: the runner registers each case only for its own world', () => {
  it('the case ids by world are exactly the pinned lists, and together exactly the suite\'s ids', () => {
    const cases = mailConformance.cases({} as never);
    const byWorld = (w: 'imap' | 'http' | undefined): string[] => cases.filter((c) => c.world === w).map((c) => c.name).sort();
    expect(byWorld('imap')).toEqual(IMAP_CASE_IDS);
    expect(byWorld(undefined)).toEqual(CORE_CASE_IDS);
    expect(byWorld('http')).toEqual(HTTP_CASE_IDS);
    expect([...IMAP_CASE_IDS, ...CORE_CASE_IDS, ...HTTP_CASE_IDS].sort()).toEqual(MAIL_CASE_IDS);
    expect([IMAP_CASE_IDS.length, CORE_CASE_IDS.length, HTTP_CASE_IDS.length]).toEqual([63, 13, 32]);
    // The cases about the optional describe, and no others.
    expect(cases.filter((c) => (c as { optionalMethod?: string }).optionalMethod === 'describe').map((c) => c.name).sort()).toEqual(DESCRIBE_CASE_IDS);
    // The 61 keep their order (the IMAP world's order of D4c-mail-2), first.
    expect(cases.slice(0, 61).every((c) => c.world === 'imap')).toBe(true);
  });

  it('an IMAP declaration runs the kit\'s two, the 63 IMAP cases and the 13 of every world; a bearer declaration the kit\'s two, the 13 and the 32 HTTP cases: a case of another world is not registered (no test, no verdict, never "not applicable")', () => {
    const names = (m: AnyConnectorManifest): string[] => registeredCases(conformanceTarget(m)).map((c) => c.name);
    for (const m of [REFERENCE_ICLOUD, REFERENCE_IMAP]) {
      expect(conformanceTarget(m).world).toBe('imap');
      expect(names(m).slice(0, 2)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request']);
      expect(names(m).slice(2).sort()).toEqual([...IMAP_CASE_IDS, ...CORE_CASE_IDS].sort());
    }
    for (const m of [REFERENCE_GRAPH, REFERENCE_GMAIL]) {
      expect(conformanceTarget(m).world).toBe('http');
      expect(names(m).slice(2).sort()).toEqual([...CORE_CASE_IDS, ...HTTP_CASE_IDS].sort());
    }
  });

  it('a declaration with neither an IMAP nor a bearer HTTP egress has no world', () => {
    const basic = { ...graphMail, id: 'basic-mail', egress: { http: graphMail.egress.http.map((ep) => ({ ...ep, auth: 'basic' })) } };
    expect(() => worldOf({ decl: basic } as unknown as AnyConnectorManifest)).toThrow(/no conformance world/);
    expect([worldOf(REFERENCE_ICLOUD), worldOf(REFERENCE_GRAPH), worldOf(REFERENCE_GMAIL)]).toEqual(['imap', 'http', 'http']);
  });

  it('the HTTP world uses production\'s recorder by default (src/gateway/call-context.ts httpCoreErrors)', () => {
    expect(KIT_HTTP_RECORDER).toBe(httpCoreErrors);
  });
});
import { httpCoreErrors } from '../../../src/gateway/call-context';

describe('the HTTP world: a refusing connector fails every case that runs; each broken variant fails its target case for its pinned reason', () => {
  for (const { p, decl } of PROVIDERS) {
    const passes = HTTP_REFUSE_PASSES[p];
    it(`${p}: a connector whose every method refuses fails ${43 - passes.length} of the 43 cases it runs (all but ${passes.length === 0 ? 'none' : passes.join(', ')}; the two describe cases are skipped) and passes the kit's two`, async () => {
      const refuse = async (): Promise<never> => { throw new BridgeError('internal'); };
      const none = httpManifest(decl, () => ({ listContainers: refuse, resolveContainer: refuse, search: refuse, fetchMessage: refuse, update: refuse, saveDraft: refuse }));
      const v = await conformanceVerdicts(none, {});
      expect(failing(v)).toEqual([...CORE_CASE_IDS, ...HTTP_CASE_IDS].filter((n) => !passes.includes(n) && !DESCRIBE_CASE_IDS.includes(n)).sort());
      expect(failing(v)).toHaveLength(43 - passes.length);
      expect(v.filter((x) => x.status === 'pass').map((x) => x.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request', ...passes]);
    }, 120_000);
  }
});

/** Each HTTP flaw, per provider: the case written for it, every case it fails (pinned), why the target fails (`says`: the
 *  start of its failure message) and how ('own check': the case's own assertion; 'checked connector': the core's checked
 *  connector turns the flaw into a refusal or a replaced error, which the case reports). */
const HTTP_FLAWS: readonly { readonly flaw: HttpFlaw; readonly p: Provider; readonly target: string; readonly fails: readonly string[]; readonly says: RegExp; readonly how: 'own check' | 'checked connector' }[] = [
  // A server-supplied link followed as given: Graph sends the link's own path (refused, or not the rebuilt target);
  // Gmail hands on a page token outside the token pattern (the schema refuses it: next is a position).
  { flaw: 'follow-link', p: 'graph', target: 'mail.http.paging-links', how: 'own check',
    says: /^mail\.http\.paging-links: canonical: the second page rebuilt on the folder listing's own base:\n/, fails: ['mail.http.paging-links'] },
  { flaw: 'follow-link', p: 'gmail', target: 'mail.http.paging-links', how: 'own check', says: /^mail\.http\.paging-links: other-host: next:\n/, fails: ['mail.http.paging-links'] },
  // A response header spelled in a log event (dropped by the handle: the attempt shows it).
  { flaw: 'log-header', p: 'graph', target: 'mail.http.header-canary', how: 'own check',
    says: /^mail\.http\.header-canary: an attempted connector log event carries the canary zqHEADERcanary5P/, fails: ['mail.http.header-canary'] },
  { flaw: 'log-header', p: 'gmail', target: 'mail.http.header-canary', how: 'own check',
    says: /^mail\.http\.header-canary: an attempted connector log event carries the canary zqHEADERcanary5P/, fails: ['mail.http.header-canary'] },
  // A folder or label name spelled in a log event.
  { flaw: 'log-name', p: 'graph', target: 'mail.core.canary', how: 'own check', says: /^mail\.core\.canary: an attempted connector log event carries the canary zqFOLDERcanary4Y/, fails: ['mail.core.canary'] },
  { flaw: 'log-name', p: 'gmail', target: 'mail.core.canary', how: 'own check', says: /^mail\.core\.canary: an attempted connector log event carries the canary zqFOLDERcanary4Y/, fails: ['mail.core.canary'] },
  // One more request after a failed one (Graph's also re-sends the redirected root listing, which the redirect case counts).
  { flaw: 'retry-after-failure', p: 'graph', target: 'mail.http.nothing-after-failure', how: 'own check',
    says: /^mail\.http\.nothing-after-failure: folder listing requests \(no retry, no child listing\):\n/, fails: ['mail.http.nothing-after-failure', 'mail.http.redirect'] },
  { flaw: 'retry-after-failure', p: 'gmail', target: 'mail.http.nothing-after-failure', how: 'own check',
    says: /^mail\.http\.nothing-after-failure: id list requests \(no retry\):\n/, fails: ['mail.http.nothing-after-failure'] },
  // The other provider's malformed reason: the declaration is not entitled to it, so the sanitizer answers internal.
  { flaw: 'other-malformed', p: 'graph', target: 'mail.http.malformed', how: 'checked connector',
    says: /^mail\.http\.malformed: a malformed listing answer: expected upstream_unavailable, got BridgeError internal \{\}/, fails: ['mail.http.malformed'] },
  { flaw: 'other-malformed', p: 'gmail', target: 'mail.http.malformed', how: 'checked connector',
    says: /^mail\.http\.malformed: a malformed listing answer: expected upstream_unavailable, got BridgeError internal \{\}/, fails: ['mail.http.malformed'] },
  // An untrusted-text wrapper as a snippet: the schema refuses it (connector_output_invalid) in every case that searches
  // with snippets.
  { flaw: 'untrusted-text', p: 'graph', target: 'mail.core.plain-results', how: 'checked connector', says: /^mail\.core\.plain-results: upstream_unavailable\n/,
    fails: ['mail.core.arguments-read-only', 'mail.core.canary', 'mail.core.plain-results', 'mail.http.header-canary', 'mail.http.no-token'] },
  { flaw: 'untrusted-text', p: 'gmail', target: 'mail.core.plain-results', how: 'checked connector', says: /^mail\.core\.plain-results: upstream_unavailable\n/,
    fails: ['mail.core.arguments-read-only', 'mail.core.canary', 'mail.core.plain-results', 'mail.http.header-canary', 'mail.http.no-token'] },
  // An assignment to the (frozen) query throws, sanitized to internal, in every search.
  { flaw: 'mutates-arguments', p: 'graph', target: 'mail.core.arguments-read-only', how: 'checked connector', says: /^mail\.core\.arguments-read-only: internal\n/,
    fails: ['mail.core.arguments-read-only', 'mail.core.canary', 'mail.core.fetch-get', 'mail.core.paging', 'mail.core.plain-results', 'mail.core.read-methods-no-writes',
      'mail.http.header-canary', 'mail.http.no-token', 'mail.http.search'] },
  // Gmail resolves role labels without a request, so its searches also run where Graph's resolution fails first.
  { flaw: 'mutates-arguments', p: 'gmail', target: 'mail.core.arguments-read-only', how: 'checked connector', says: /^mail\.core\.arguments-read-only: internal\n/,
    fails: ['mail.core.arguments-read-only', 'mail.core.canary', 'mail.core.deadline-passed', 'mail.core.fetch-get', 'mail.core.paging', 'mail.core.plain-results',
      'mail.core.read-methods-no-writes', 'mail.http.header-canary', 'mail.http.no-token', 'mail.http.nothing-after-failure', 'mail.http.paging-links', 'mail.http.search',
      'mail.http.status-absent-sites'] },
  // A status event at an absent site (Graph's well-known reads also serve role resolution).
  { flaw: 'status-at-absent', p: 'graph', target: 'mail.http.status-absent-sites', how: 'own check', says: /^mail\.http\.status-absent-sites: status events at the absent site:\n/,
    // S2: the missing Archive folder's well-known read is an absent site too (mail.http.update-archive-missing).
    fails: ['mail.http.resolve', 'mail.http.status-absent-sites', 'mail.http.update-archive-missing'] },
  { flaw: 'status-at-absent', p: 'gmail', target: 'mail.http.status-absent-sites', how: 'own check',
    says: /^mail\.http\.status-absent-sites: status events at the absent site \(label counts\):\n/, fails: ['mail.http.status-absent-sites'] },
  // No status event where one is required.
  { flaw: 'omit-status', p: 'graph', target: 'mail.http.status-mapping', how: 'own check', says: /^mail\.http\.status-mapping: listContainers answered 401: status events:\n/,
    // S2: a reply's original that is gone answers not_found after one status event (mail.http.original).
    fails: ['mail.http.nothing-after-failure', 'mail.http.original', 'mail.http.status-mapping'] },
  { flaw: 'omit-status', p: 'gmail', target: 'mail.http.status-mapping', how: 'own check', says: /^mail\.http\.status-mapping: listContainers answered 401: status events:\n/,
    // S2: a reply's original that is gone answers not_found after one status event (mail.http.original).
    fails: ['mail.http.nothing-after-failure', 'mail.http.original', 'mail.http.status-mapping'] },
  // An error raised below the connector re-created instead of rethrown: no longer the recorded object, so the sanitizer
  // holds it to the connector vocabulary (redirect_rejected and timeout pass rebuilt, not by identity; too_large{graph_response}
  // is outside it and becomes internal).
  { flaw: 'copies-core-errors', p: 'graph', target: 'mail.http.redirect', how: 'checked connector',
    says: /^mail\.http\.redirect: the category received the very error the egress raised \(by identity\)\n/,
    fails: ['mail.http.oversized', 'mail.http.redirect', 'mail.http.slow-deadline'] },
  { flaw: 'copies-core-errors', p: 'gmail', target: 'mail.http.redirect', how: 'checked connector',
    says: /^mail\.http\.redirect: the category received the very error the egress raised \(by identity\)\n/,
    fails: ['mail.http.oversized', 'mail.http.redirect', 'mail.http.slow-deadline'] },
];

describe('the HTTP world\'s broken variants', () => {
  for (const { flaw, p, target, fails, says, how } of HTTP_FLAWS) {
    it(`${p}: flaw "${flaw}" fails ${target} (${how}), for its pinned reason, and exactly the pinned cases`, async () => {
      const provider = PROVIDERS.find((x) => x.p === p)!;
      const v = await conformanceVerdicts(httpManifest(provider.decl, (h) => provider.ref(h, new Set([flaw]))), {});
      const f = failing(v);
      expect(f).toContain(target);
      expect(f).toEqual([...fails].sort());
      const t = v.find((x) => x.name === target);
      expect(t?.status === 'fail' ? t.error : '').toMatch(says);
    }, 120_000);
  }

  it('every HTTP variant targets a case of the HTTP world or of every world, has a pinned reason, and every flaw is pinned for both providers', () => {
    for (const { target, says } of HTTP_FLAWS) {
      expect([...CORE_CASE_IDS, ...HTTP_CASE_IDS]).toContain(target);
      expect(says.source.startsWith(`^${target.replace(/\./g, '\\.')}: `), target).toBe(true);
    }
    const keys = HTTP_FLAWS.map((x) => `${x.p}:${x.flaw}`);
    expect(new Set(keys).size).toBe(keys.length);
    for (const { flaw } of HTTP_FLAWS) expect(keys).toEqual(expect.arrayContaining([`graph:${flaw}`, `gmail:${flaw}`]));
  });
});

describe('the HTTP world without the recorder (an error raised below the connector is then not the core\'s)', () => {
  for (const { p, decl, ref } of PROVIDERS) {
    it(`${p}: the reference connector fails exactly the three by-identity cases, each for its pinned reason`, async () => {
      const v = await conformanceVerdicts(httpManifest(decl, (h) => ref(h)), { httpRecorder: null });
      expect(failing(v)).toEqual(['mail.http.oversized', 'mail.http.redirect', 'mail.http.slow-deadline']);
      const err = (n: string): string => { const x = v.find((y) => y.name === n); return x?.status === 'fail' ? x.error : ''; };
      // too_large{<provider>_response} is outside the connector vocabulary: it arrives as the bare internal error.
      expect(err('mail.http.oversized')).toMatch(/^mail\.http\.oversized: an oversized listing answer: expected too_large, got BridgeError internal \{\}/);
      // redirect_rejected and timeout are in the vocabulary: they arrive rebuilt, equal but not the very object.
      expect(err('mail.http.redirect')).toMatch(/^mail\.http\.redirect: the category received the very error the egress raised \(by identity\)\n/);
      expect(err('mail.http.slow-deadline')).toMatch(/^mail\.http\.slow-deadline: the category received the very error the egress raised \(by identity\)\n/);
    }, 120_000);
  }
});

describe('the HTTP world\'s handles and connector', () => {
  it('the connector a case holds is the core\'s checked connector (frozen, null prototype, the table\'s methods the connector implements, and no other; frozen argument copies in)', async () => {
    const seen: unknown[] = [];
    const probe = httpManifest(graphMail, (h) => {
      const c = referenceGraph(h);
      return { ...c, helper: () => 'not a table method', async resolveContainer(r: MailContainerRef) { seen.push(r); return c.resolveContainer(r); } };
    });
    const t = conformanceTarget(probe, {});
    await runConformanceCase(t, {
      name: 'probe',
      run: async () => {
        const h = t.handles({ mode: 'read' });
        const c = t.connector(h) as Record<string, unknown>;
        expect(Object.getPrototypeOf(c)).toBe(null);
        expect(Object.isFrozen(c)).toBe(true);
        expect(Object.keys(c).sort()).toEqual(['fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'search', 'update']);
        const r = { role: 'inbox' };
        await (c.resolveContainer as (x: unknown) => Promise<unknown>)(r);
        expect(seen[0]).not.toBe(r);
        expect(Object.isFrozen(seen[0])).toBe(true);
      },
    });
  }, 60_000);

  it('a handle used after the call ended fails the case after a success; after a failed method (the dangling continuation of a failed fan-out, refused and never sent) it does not', async () => {
    const late = (fail: boolean): AnyConnectorManifest => httpManifest(graphMail, (h) => {
      const c = referenceGraph(h);
      return {
        ...c,
        async listContainers(o?: { fresh?: boolean; counts?: boolean }) {
          // A continuation left behind once the method settled: it runs after the case returned and the call ended.
          const later = (): void => { setTimeout(() => { void h.http({ route: 'folders', method: 'GET', path: '/v1.0/me/mailFolders?$top=1' }).catch(() => undefined); }, 0); };
          if (fail) {
            later();
            throw new BridgeError('not_found');
          }
          const out = await c.listContainers(o);
          later();
          return out;
        },
      };
    });
    const ok = await conformanceVerdicts(late(false), {});
    const err = (v: readonly CaseVerdict[], n: string): string => { const x = v.find((y) => y.name === n); return x?.status === 'fail' ? x.error : ''; };
    expect(err(ok, 'mail.http.list')).toContain('a handle was used after the call ended: http');
    const bad = await conformanceVerdicts(late(true), {});
    expect(err(bad, 'mail.http.list')).not.toContain('a handle was used after the call ended');
    expect(err(bad, 'mail.http.list')).toMatch(/^mail\.http\.list: not_found\n/);
  }, 120_000);

  it('the HTTP wire option supplies the provider (here: recording every server), and every request the reference connectors sent is one the provider reads as a declared route', async () => {
    for (const { p, decl, ref } of PROVIDERS) {
      const servers: ScriptedHttpServer[] = [];
      const wire = {
        http: (provider: 'graph' | 'gmail', fixtures: MailWorldSeedCore): ScriptedHttpServer => {
          expect(provider).toBe(p);
          const s = provider === 'graph' ? scriptedGraphServer(fixtures) : scriptedGmailServer(fixtures);
          servers.push(s);
          return s;
        },
      };
      const v = await conformanceVerdicts(httpManifest(decl, (h) => ref(h)), { wire });
      expect(failing(v)).toEqual([]);
      expect(servers.length).toBeGreaterThan(20);
      const requests = servers.flatMap((s) => s.requests());
      expect(requests.length).toBeGreaterThan(100);
      expect(requests.filter((r) => r.route === null).map((r) => r.path)).toEqual([]);
    }
  }, 120_000);
});
import { type ScriptedHttpServer, scriptedGmailServer, scriptedGraphServer } from '../../kit/fake-http';
import type { MailWorldSeedCore } from '../../../src/categories/mail/conformance';

describe('mail.http.search bounds the requests in flight by the declaration\'s own request ceiling', () => {
  it('a world that saw more requests in flight than the declaration allows fails mail.http.search, and only it; at the ceiling every case passes', async () => {
    for (const { p, decl, ref } of PROVIDERS) {
      const ceiling = decl.limits.concurrency;
      for (const seen of [ceiling, ceiling + 1]) {
        const wire = {
          http: (provider: 'graph' | 'gmail', fixtures: MailWorldSeedCore): ScriptedHttpServer => {
            const s = provider === 'graph' ? scriptedGraphServer(fixtures) : scriptedGmailServer(fixtures);
            // What a connector that got past the handles' slot would leave behind: the server saw `seen` requests at once.
            s.maxInFlight = (): number => seen;
            return s;
          },
        };
        const v = await conformanceVerdicts(httpManifest(decl, (h) => ref(h)), { wire });
        if (seen === ceiling) {
          expect(failing(v), p).toEqual([]);
          continue;
        }
        expect(failing(v), p).toEqual(['mail.http.search']);
        const t = v.find((x) => x.name === 'mail.http.search');
        expect(t?.status === 'fail' ? t.error : '', p).toContain(`at most the declaration's request ceiling (${ceiling}) in flight (saw ${seen})`);
      }
    }
  }, 240_000);
});

// =====================================================================================================================
// 3b. The describe cases (the mail filter's optional read): the reference connectors have no describe, so these cases are
//     shown able to fail by variants of the REAL connectors, each differing in its describe alone.

/** The cases about describe (the suite marks them `optionalMethod`), sorted. */
const DESCRIBE_CASE_IDS: readonly string[] = ['mail.core.describe', 'mail.describe.missing', 'mail.http.describe'];
const DESCRIBE_SUITE: ConformanceSuite<unknown> = {
  category: 'mail',
  fixtures: mailConformance.fixtures,
  cases: (t) => (mailConformance as unknown as ConformanceSuite<unknown>).cases(t).filter((c) => DESCRIBE_CASE_IDS.includes(c.name)),
};

type Describe = NonNullable<MailConnector['describe']>;
type DescribeFlaw = 'refuses' | 'drops-missing' | 'no-snippets' | 'reversed';
function flawedDescribe(real: Describe, flaw: DescribeFlaw): Describe {
  return async (ids, o) => {
    if (flaw === 'refuses') throw new BridgeError('internal');
    const d = await real(ids, flaw === 'no-snippets' ? { ...o, snippets: false } : o);
    if (flaw === 'drops-missing') return { items: d.items.filter((x) => x.found) };
    return flaw === 'reversed' ? { items: [...d.items].reverse() } : d;
  };
}

const DESCRIBING: readonly (readonly [string, ConnectorManifestDecl, (h: ConnectorHandles<unknown>) => MailConnector])[] = [
  ['imap', icloudMail, (h) => createImapMail(h)],
  ['graph', graphMail, (h) => createGraphMail(h)],
  ['gmail', gmailMail, (h) => gmailMailImpl().create(h)],
];

/** Per flaw: the cases it fails in the IMAP world and in the HTTP world. */
const DESCRIBE_FLAWS: readonly (readonly [DescribeFlaw, readonly string[], readonly string[]])[] = [
  ['refuses', ['mail.core.describe', 'mail.describe.missing'], ['mail.core.describe', 'mail.http.describe']],
  ['drops-missing', ['mail.describe.missing'], ['mail.http.describe']],
  ['no-snippets', ['mail.core.describe', 'mail.describe.missing'], ['mail.core.describe']],
  ['reversed', ['mail.core.describe', 'mail.describe.missing'], ['mail.core.describe', 'mail.http.describe']],
];

describe('the describe cases can fail', () => {
  for (const [name, decl, real] of DESCRIBING) {
    const variant = (change: (c: MailConnector) => MailConnector): AnyConnectorManifest => {
      const create = (h: ConnectorHandles<unknown>): MailConnector => change(real(h));
      return name === 'imap' ? manifestOf(decl, create) : httpManifest(decl, create);
    };
    it(`${name}: the real connector passes them, and each broken describe fails exactly its pinned cases`, async () => {
      const options = { suite: DESCRIBE_SUITE };
      expect(failing(await conformanceVerdicts(variant((c) => c), options))).toEqual([]);
      for (const [flaw, onImap, onHttp] of DESCRIBE_FLAWS) {
        const broken = variant((c) => ({ ...c, describe: flawedDescribe(c.describe!, flaw) }));
        expect(failing(await conformanceVerdicts(broken, options)), flaw).toEqual(name === 'imap' ? onImap : onHttp);
      }
    }, 240_000);
  }

  it('a connector without describe has its describe cases skipped, saying why, and no other case', async () => {
    const without = (m: AnyConnectorManifest): Promise<CaseVerdict[]> => conformanceVerdicts(m, { suite: DESCRIBE_SUITE });
    const reason = 'the connector does not implement the optional method describe';
    expect((await without(REFERENCE_ICLOUD)).filter((v) => v.status !== 'pass')).toEqual(
      ['mail.describe.missing', 'mail.core.describe'].sort().map((name) => ({ name, status: 'skip', reason })));
    expect((await without(REFERENCE_GRAPH)).filter((v) => v.status !== 'pass').map((v) => v.status)).toEqual(['skip', 'skip']);
  }, 120_000);
});

// =====================================================================================================================
// 4. The calendar suite(GATEWAY-CONTRACTS C§23.8) in the `dav` world: the scripted calendar server (test/kit/scripted-dav-
//    world.ts) under the basic mode of the fake handles (the real handles as the calendar call entry builds them).
//
//  1. BOTH real CalDAV connectors pass every calendar case through the real runner: the generic `caldav` connector (bound
//     to the entry host and the partitions it is redirected to, the only hosts today's egress pin admits) and the
//     `icloud-calendar` preset. Neither lists a case as not applicable: both declare every capability a case could need
//     and implement every optional method.
//  2. The number and the ids of the calendar cases are pinned, and the cases file is outside the Worker's bundle.
//  3. THE CASES CAN FAIL: a connector whose every method refuses fails every calendar case (and passes only the kit's
//     two), and each deliberately broken variant, built here from the REAL connector, fails exactly its pinned cases, its
//     target for a pinned reason. Every variant wraps the real connector (or the handles it is given) and differs from it
//     in its one flaw, except `no-ics-check`, which re-implements queryEvents over the same handles and protocol helpers
//     with the scripted home's host and layout written in (rebuilding it as a wrapper would mean re-parsing the answer the
//     real method already dropped). The variants are test code: they do not follow the connector source rules.
//  4. A case is UNTARGETED when no variant fails it, as its target or as a side effect: the pinned list is derived from the
//     variants' pinned `fails`, and each case on it says why no variant exists.
import { calendarConformance, CALENDAR_CONFORMANCE_CONTRACTS, CAL_LAYOUT } from '../../../src/categories/calendar/conformance';
import type { CalendarConnector, CalendarEntryDto, EventResourceDto } from '../../../src/categories/calendar/dto';
import { caldavConnector } from '../../../src/connectors/caldav/index';
import { icloudCalendarConnector } from '../../../src/connectors/icloud-calendar/index';
import { BridgeError as CoreBridgeError } from '../../../src/core/errors';
import { CALENDAR_PROPFIND_BODY, calendarQueryBody, davText, parentCollection } from '../../../src/protocols/dav/caldav';
import { multistatusCounted } from '../../../src/protocols/dav/connector-io';
import { pathFromHref } from '../../../src/protocols/dav/href';
import { getetagOf, propOk } from '../../../src/protocols/dav/multistatus';
import { SRC_FILES, valueImportClosure } from '../../security/scan-lib';
import { davConformanceTarget } from '../../kit/conformance';

const CALDAV_SETTINGS: Json = { root: 'https://caldav.icloud.com/', extraHosts: [CAL_LAYOUT.homeHost, CAL_LAYOUT.otherHost] };
const CALENDAR_CONNECTORS: readonly (readonly [AnyConnectorManifest, Json])[] = [[caldavConnector, CALDAV_SETTINGS], [icloudCalendarConnector, {}]];

for (const [m, settings] of CALENDAR_CONNECTORS) runConformance(m, { settings });

/** Every calendar case id, sorted (src/categories/calendar/conformance.ts). Adding or removing a case changes this list and
 *  CALENDAR_CASE_COUNT on purpose, together with the contract sentence the case checks. */
const CALENDAR_CASE_IDS: readonly string[] = [
  'cal.canary', 'cal.caps', 'cal.conflict-412', 'cal.container.invalid-after-home', 'cal.container.parent', 'cal.create.etag-lookup',
  'cal.create.never-overwrites', 'cal.create.request', 'cal.create.uid-rule', 'cal.delete.sent', 'cal.errors.below-identity',
  'cal.errors.vocabulary', 'cal.home.cache-failures-swallowed', 'cal.home.cached', 'cal.home.cold', 'cal.home.corrupted',
  'cal.home.delete-failed-stale-reused', 'cal.home.discovery-errors', 'cal.home.fresh-not-found', 'cal.home.not-found-only-in-listing',
  'cal.home.single-acquisition', 'cal.home.stale-rediscovered', 'cal.ids.invalid-after-home', 'cal.list.entries', 'cal.list.properties',
  'cal.list.repeats-dropped', 'cal.list.request-body', 'cal.list.sharing-served', 'cal.probe.entry', 'cal.probe.invalid-after-home',
  'cal.probe.matching', 'cal.probe.not-found', 'cal.put.empty-or-wildcard', 'cal.put.sent', 'cal.put.tag-forms', 'cal.query.data-untrimmed',
  'cal.query.etags', 'cal.query.filters', 'cal.query.not-found', 'cal.query.request', 'cal.query.server-order-repeats', 'cal.read.no-retry',
  'cal.redirect.other-path', 'cal.redirect.partition', 'cal.refuse.attendee', 'cal.refuse.no-backup', 'cal.refuse.no-snapshot',
  'cal.refuse.other-collection-spelling', 'cal.refuse.other-host', 'cal.refuse.other-item-or-owner', 'cal.refuse.other-tag', 'cal.refuse.read-call',
  'cal.requests.declared', 'cal.skipped-everywhere', 'cal.skipped-once', 'cal.snapshot.no-tag', 'cal.snapshot.not-found', 'cal.snapshot.one-get',
  'cal.text.untouched', 'cal.write.lookup-first-tag', 'cal.write.path-before-tag', 'cal.write.tag-strong',
  'cal.query.unbounded', 'cal.read.transport-attempts', 'cal.write.not-found', 'cal.write.outcome-unknown-once', 'cal.write.transport-attempts',
  'cal.errors.fields',
].sort();
const CALENDAR_CASE_COUNT = 68;

describe('the calendar conformance suite has exactly the pinned cases, all for the dav world, outside the Worker\'s bundle', () => {
  it(`${CALENDAR_CASE_COUNT} calendar cases with exactly these ids, each with one contract sentence and the dav world tag`, () => {
    const cases = calendarConformance.cases({} as never);
    const ids = cases.map((c) => c.name);
    expect(ids).toHaveLength(CALENDAR_CASE_COUNT);
    expect(new Set(ids).size).toBe(CALENDAR_CASE_COUNT);
    expect([...ids].sort()).toEqual(CALENDAR_CASE_IDS);
    expect(Object.keys(CALENDAR_CONFORMANCE_CONTRACTS).sort()).toEqual(CALENDAR_CASE_IDS);
    for (const c of cases) {
      expect(c.world, c.name).toBe('dav');
      expect(c.needs, c.name).toBeUndefined();
      const sentence: unknown = (CALENDAR_CONFORMANCE_CONTRACTS as Readonly<Record<string, unknown>>)[c.name];
      expect(typeof sentence === 'string' && sentence.trim().length > 0, c.name).toBe(true);
    }
    expect(calendarConformance.category).toBe('calendar');
  });

  it('the cases file is not reachable from the Worker\'s entry module, and no source file value-imports it', () => {
    const CASES = 'src/categories/calendar/conformance.ts';
    expect(SRC_FILES.has(CASES)).toBe(true);
    expect(valueImportClosure(SRC_FILES, 'src/index.ts').modules.has(CASES)).toBe(false);
    const importers = [...SRC_FILES.keys()].filter((f) => f !== CASES && valueImportClosure(SRC_FILES, f, (x) => x === f).modules.has(CASES));
    expect(importers).toEqual([]);
  });

  it('a calendar declaration over a basic endpoint runs in the dav world; the mail worlds are unchanged', () => {
    expect([worldOf(caldavConnector), worldOf(icloudCalendarConnector)]).toEqual(['dav', 'dav']);
    expect(() => conformanceTarget(icloudCalendarConnector)).toThrow(/dav world/);
    const t = davConformanceTarget(icloudCalendarConnector);
    expect(registeredCases(t).map((c) => c.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request', ...calendarConformance.cases({} as never).map((c) => c.name)]);
    expect(() => davConformanceTarget(REFERENCE_ICLOUD)).toThrow(/does not run in the dav world/);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The broken variants (test code, built from the real connector)

type CalendarFlaw =
  | 'reread-cache' | 'no-ics-check' | 'caller-tag' | 'sibling-write' | 'follow-redirect' | 'swallow-412' | 'skip-twice' | 'skip-never'
  | 'validate-first' | 'log-canary' | 'foreign-error' | 'weak-write-tag' | 'no-sharing-props' | 'rewrite-text' | 'retry-read'
  | 'resend-unknown' | 'truncate-query' | 'delete-not-found-ok' | 'retry-write-busy' | 'swallow-create-412' | 'swallow-delete-412'
  | 'truncate-name' | 'reverse-listing' | 'dedupe-query' | 'query-missing-empty' | 'snapshot-missing-null' | 'snapshot-twice'
  | 'uppercase-uid' | 'drop-put-etag' | 'query-no-getetag' | 'ignore-cache' | 'no-cache-write' | 'retry-listing-not-found'
  | 'tag-first' | 'validate-first-query' | 'rewrap-errors' | 'cache-probe' | 'drop-query-etags' | 'discovery-failure-empty';

const HOME_HOST = CAL_LAYOUT.homeHost;
const VARIANT_HOME = { origin: `https://${HOME_HOST}`, principalPath: CAL_LAYOUT.principal, homePath: CAL_LAYOUT.home, collectionPath: null };
const XML_TYPE = 'application/xml; charset=utf-8';
const CAL_DATA = '{urn:ietf:params:xml:ns:caldav}calendar-data';

/** A manifest whose create builds `make(h)` over the real declaration of `base`. */
function calendarManifest(base: AnyConnectorManifest, make: (h: ConnectorHandles<unknown>) => unknown): AnyConnectorManifest {
  return Object.freeze({ decl: base.decl, capabilities: base.capabilities, create: make }) as AnyConnectorManifest;
}

/** The real connector over `h` with `flaw`. */
function brokenCalendar(base: AnyConnectorManifest, h: ConnectorHandles<unknown>, flaw: CalendarFlaw): CalendarConnector {
  const make = (over: ConnectorHandles<unknown> = h): CalendarConnector => base.create(over) as CalendarConnector;
  if (flaw === 'skip-twice' || flaw === 'skip-never') {
    const log = Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]): void => {
        if (code === 'skip_malformed' && flaw === 'skip-never') return;
        h.log.event(code, f);
        if (code === 'skip_malformed') h.log.event(code, f);
      },
    });
    return make(Object.freeze({ ...h, log }));
  }
  /** The real connector over `h` with its http handle replaced by `http(req, h.http)`. */
  type HttpReq = Parameters<ConnectorHandles['http']>[0];
  const over = (http: (req: HttpReq, send: ConnectorHandles['http']) => ReturnType<ConnectorHandles['http']>): CalendarConnector =>
    make(Object.freeze({ ...h, http: Object.freeze((req: HttpReq) => http(req, h.http)) }));
  if (flaw === 'caller-tag') {
    // The tag the caller gave, sent as given (never its strong form): the real connector's checks (the path, then the
    // refusals of an empty and a `*` tag) run first, and only the If-Match header it hands the handle is replaced.
    let given: string | null = null;
    const inner = over((req, send) => (given !== null && (req.route === 'event-put' || req.route === 'event-delete')
      ? send({ ...req, headers: { ...req.headers, 'if-match': given } }) : send(req)));
    const asGiven = <A extends unknown[], R>(f: (...a: A) => Promise<R>, tagAt: number) => async (...a: A): Promise<R> => {
      given = a[tagAt] as string;
      try {
        return await f(...a);
      } finally {
        given = null;
      }
    };
    return { ...inner, putEvent: asGiven(inner.putEvent!, 2), deleteEvent: asGiven(inner.deleteEvent!, 1) };
  }
  if (flaw === 'weak-write-tag') {
    // A write answers the PUT's ETag header as the server sent it (a weak tag NOT strengthened); the lookup is untouched.
    let header: string | undefined;
    const inner = over(async (req, send) => {
      const res = await send(req);
      if (req.route === 'event-create' || req.route === 'event-put') header = res.headers.etag;
      return res;
    });
    const raw = <A extends unknown[], R extends { readonly etag: string | null }>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
      header = undefined;
      const r = await f(...a);
      return header === undefined ? r : { ...r, etag: header };
    };
    return { ...inner, createEvent: raw(inner.createEvent!), putEvent: raw(inner.putEvent!) };
  }
  if (flaw === 'no-sharing-props') {
    // The listing and the probe ask the calendar properties WITHOUT the four sharing properties.
    const reduced = CALENDAR_PROPFIND_BODY.replace('<cs:invite/><cs:publish-url/><cs:shared-url/><cs:source/>', '');
    if (reduced === CALENDAR_PROPFIND_BODY) throw new Error('no-sharing-props: the body has no sharing properties to drop');
    return over((req, send) => send(req.route === 'home-list' || req.route === 'calendar-probe' ? { ...req, body: reduced } : req));
  }
  if (flaw === 'drop-put-etag') {
    // The ETag header of a create's and an overwrite's answer is never read: the tag is always looked up.
    return over(async (req, send) => {
      const res = await send(req);
      if (req.route !== 'event-create' && req.route !== 'event-put') return res;
      const { etag: _dropped, ...headers } = res.headers;
      return { ...res, headers };
    });
  }
  if (flaw === 'query-no-getetag') {
    // The query asks for the entity tag by another name: every resource answers without one.
    return over((req, send) => send(req.route === 'events-query' && typeof req.body === 'string' ? { ...req, body: req.body.replace('getetag', 'getctag') } : req));
  }
  if (flaw === 'ignore-cache' || flaw === 'no-cache-write') {
    // The home cache never answers (every read a miss), or never stores (every write dropped).
    const cache = Object.freeze({
      ...h.cache, ...(flaw === 'ignore-cache' ? { get: async (): Promise<null> => null } : { put: async (): Promise<void> => undefined }),
    }) as ConnectorHandles['cache'];
    return make(Object.freeze({ ...h, cache }));
  }
  const real = make();
  const sibling =(path: string): string => path.replace(/^(\/123\/calendars\/)([^/]+)\//, (_m, home: string, cal: string) => `${home}${cal === 'work' ? 'home' : 'work'}/`);
  const putEvent = real.putEvent!.bind(real);
  const deleteEvent = real.deleteEvent!.bind(real);
  switch (flaw) {
    case 'reread-cache': {
      // Every method on a fresh instance: the home is acquired again, with a cache read, by every method.
      const fresh = (): CalendarConnector => make();
      return {
        listCalendars: () => fresh().listCalendars(), containerOf: (e) => fresh().containerOf(e), probeCalendar: (c) => fresh().probeCalendar(c),
        queryEvents: (c, s, e) => fresh().queryEvents(c, s, e), snapshot: (e) => fresh().snapshot(e),
        createEvent: (c, u, i) => fresh().createEvent!(c, u, i), putEvent: (e, i, t) => fresh().putEvent!(e, i, t), deleteEvent: (e, t) => fresh().deleteEvent!(e, t),
      };
    }
    case 'no-ics-check':
      // queryEvents re-implemented without validating each resource path (the .ics ending and the home).
      return {
        ...real,
        queryEvents: async (calendar, start, end): Promise<readonly EventResourceDto[]> => {
          // The home acquired, then the calendar path checked (through an event path inside it), refused for its calendarId
          // as the real method refuses it.
          try {
            await real.containerOf(`${calendar}x.ics`);
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'invalid_input') throw new CoreBridgeError('invalid_input', { field: 'calendarId' });
            throw e;
          }
          const res = await h.http({ route: 'events-query', method: 'REPORT', host: HOME_HOST, path: calendar, headers: { depth: '1', 'content-type': XML_TYPE }, body: calendarQueryBody(start, end) });
          const parsed = multistatusCounted(davText(res.body));
          if (parsed.skipped > 0) h.log.event('skip_malformed', { route: 'events-query', count: parsed.skipped });
          const out: EventResourceDto[] = [];
          for (const r of parsed.responses) {
            let path: string;
            try {
              path = pathFromHref(VARIANT_HOME, r.href);
            } catch {
              continue;
            }
            if (parentCollection(path) !== calendar) continue;
            const data = propOk(r, CAL_DATA);
            if (data !== null) out.push({ local: path, etag: getetagOf(r), ics: data.text });
          }
          return out;
        },
      };
    case 'rewrite-text': {
      // Event text rewritten both ways: folded lines unfolded and the text put in Unicode normal form C.
      const rewrite = (s: string): string => s.replace(/\r?\n[ \t]/g, '').normalize('NFC');
      return {
        ...real,
        queryEvents: async (c, s, e) => (await real.queryEvents(c, s, e)).map((r) => ({ ...r, ics: rewrite(r.ics) })),
        createEvent: (c, u, i) => real.createEvent!(c, u, rewrite(i)),
        putEvent: (e, i, t) => putEvent(e, rewrite(i), t),
      };
    }
    case 'retry-read': {
      // A read that fails with anything but not_found is tried once more on the same instance.
      const again = <A extends unknown[], R>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
        try {
          return await f(...a);
        } catch (e) {
          if (e instanceof CoreBridgeError && e.code === 'not_found') throw e;
          return f(...a);
        }
      };
      return {
        ...real, listCalendars: again(real.listCalendars), probeCalendar: again(real.probeCalendar), queryEvents: again(real.queryEvents), snapshot: again(real.snapshot),
      };
    }
    case 'sibling-write':
      // Overwrites and deletes land under the probed calendar's sibling (the same name in another calendar).
      return { ...real, putEvent: (e, i, t) => putEvent(sibling(e), i, t), deleteEvent: (e, t) => deleteEvent(sibling(e), t) };
    case 'follow-redirect':
      // A write refused for its redirect is sent again, by the connector itself, to the path it was redirected to.
      return {
        ...real,
        putEvent: async (event, ics, etag) => {
          try {
            return await putEvent(event, ics, etag);
          } catch (e) {
            if (!(e instanceof CoreBridgeError) || e.detail.reason !== 'redirect_rejected') throw e;
            return putEvent(`${parentCollection(event)}E2.ics`, ics, etag);
          }
        },
      };
    case 'swallow-412':
      return {
        ...real,
        putEvent: async (e, i, t) => {
          try {
            return await putEvent(e, i, t);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'conflict') return { etag: null };
            throw err;
          }
        },
        deleteEvent: async (e, t) => {
          try {
            return await deleteEvent(e, t);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'conflict') return null;
            throw err;
          }
        },
      };
    case 'validate-first':
      // The path checked before the home is acquired (an obviously bad one refused without the cache read or discovery).
      return {
        ...real,
        containerOf: async (event) => {
          if (!event.toLowerCase().endsWith('.ics')) throw new CoreBridgeError('invalid_input', { field: 'eventId' });
          return real.containerOf(event);
        },
        probeCalendar: async (calendar) => {
          if (!calendar.endsWith('/')) throw new CoreBridgeError('invalid_input', { field: 'calendarId' });
          return real.probeCalendar(calendar);
        },
      };
    case 'log-canary':
      // Each calendar's name put in a connector log event (the handle drops the event: the attempt still carries it).
      return {
        ...real,
        listCalendars: async () => {
          const entries = await real.listCalendars();
          for (const e of entries) h.log.event('probe', { reason: e.name });
          return entries;
        },
      };
    case 'resend-unknown':
    case 'retry-write-busy': {
      // A write that failed with outcome_unknown (a network failure after the request may have been applied), or with the
      // transport's server_busy once its own three attempts are spent, is sent once more by the connector itself.
      const retried = (e: unknown): boolean => e instanceof CoreBridgeError
        && (flaw === 'resend-unknown' ? e.code === 'outcome_unknown' : e.code === 'upstream_unavailable' && e.detail.reason === 'server_busy');
      const again = <A extends unknown[], R>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
        try {
          return await f(...a);
        } catch (e) {
          if (retried(e)) return f(...a);
          throw e;
        }
      };
      return { ...real, createEvent: again(real.createEvent!), putEvent: again(putEvent), deleteEvent: again(deleteEvent) };
    }
    case 'truncate-query':
      // At most 200 resources answered, silently.
      return { ...real, queryEvents: async (c, s, e) => (await real.queryEvents(c, s, e)).slice(0, 200) };
    case 'delete-not-found-ok':
      // A delete answered 404 (the event is already gone) reported as done.
      return {
        ...real,
        deleteEvent: async (e, t) => {
          try {
            return await deleteEvent(e, t);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'not_found') return null;
            throw err;
          }
        },
      };
    case 'swallow-create-412':
      // A create over an existing event (412) reported as created, without a tag.
      return {
        ...real,
        createEvent: async (c, u, i) => {
          try {
            return await real.createEvent!(c, u, i);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'conflict') return { local: `${c}${u}.ics`, etag: null };
            throw err;
          }
        },
      };
    case 'swallow-delete-412':
      // Only the delete's 412 swallowed (swallow-412 does both writes of an existing event).
      return {
        ...real,
        deleteEvent: async (e, t) => {
          try {
            return await deleteEvent(e, t);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'conflict') return null;
            throw err;
          }
        },
      };
    case 'discovery-failure-empty':
      // A discovery that fails (no principal, no home set, a foreign or malformed one) answered with an empty listing.
      return {
        ...real,
        listCalendars: async () => {
          try {
            return await real.listCalendars();
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'upstream_unavailable' && ['principal_missing', 'home_missing', 'discovery_invalid'].includes(String(err.detail.reason))) return [];
            throw err;
          }
        },
      };
    case 'drop-query-etags':
      // Every query resource answered without its entity tag.
      return { ...real, queryEvents: async (c, s, e) => (await real.queryEvents(c, s, e)).map((r) => ({ ...r, etag: null })) };
    case 'truncate-name':
      // A calendar's name cut to 100 characters, not 200.
      return { ...real, listCalendars: async () => (await real.listCalendars()).map((e) => ({ ...e, name: e.name.slice(0, 100) })) };
    case 'reverse-listing':
      // The listing answered in reverse server order.
      return { ...real, listCalendars: async () => [...(await real.listCalendars())].reverse() };
    case 'dedupe-query':
      // A repeated path in the query's answer kept once.
      return { ...real, queryEvents: async (c, s, e) => (await real.queryEvents(c, s, e)).filter((r, i, all) => all.findIndex((x) => x.local === r.local) === i) };
    case 'query-missing-empty':
      // A query of a collection the server does not have answered with no resources.
      return {
        ...real,
        queryEvents: async (c, s, e) => {
          try {
            return await real.queryEvents(c, s, e);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'not_found') return [];
            throw err;
          }
        },
      };
    case 'snapshot-missing-null':
      // A snapshot of a missing event answered as if it had been read.
      return {
        ...real,
        snapshot: async (e) => {
          try {
            return await real.snapshot(e);
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'not_found') return null;
            throw err;
          }
        },
      };
    case 'snapshot-twice':
      // The snapshot's GET sent twice.
      return { ...real, snapshot: async (e) => { await real.snapshot(e); return real.snapshot(e); } };
    case 'uppercase-uid':
      // A create's UID put in upper case before the UID rule is applied (a lower-case UID is accepted).
      return { ...real, createEvent: (c, u, i) => real.createEvent!(c, u.toUpperCase(), i) };
    case 'retry-listing-not-found':
      // A not-found listing at a home that did not come from the cache is tried once more.
      return {
        ...real,
        listCalendars: async () => {
          try {
            return await real.listCalendars();
          } catch (err) {
            if (err instanceof CoreBridgeError && err.code === 'not_found') return real.listCalendars();
            throw err;
          }
        },
      };
    case 'tag-first':
      // The tag checked before the event path (the order of the two refusals swapped).
      return {
        ...real,
        putEvent: async (e, i, t) => {
          if (t === '' || t.trim() === '*') throw new CoreBridgeError('internal');
          return putEvent(e, i, t);
        },
        deleteEvent: async (e, t) => {
          if (t === '' || t.trim() === '*') throw new CoreBridgeError('internal');
          return deleteEvent(e, t);
        },
      };
    case 'validate-first-query':
      // The calendar path of a query checked before the home is acquired.
      return {
        ...real,
        queryEvents: async (c, s, e) => {
          if (!c.endsWith('/')) throw new CoreBridgeError('invalid_input', { field: 'calendarId' });
          return real.queryEvents(c, s, e);
        },
      };
    case 'rewrap-errors': {
      // Every error that reaches the connector rebuilt as a new error (the same code and detail, not the object raised below).
      const rewrap = <A extends unknown[], R>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
        try {
          return await f(...a);
        } catch (err) {
          if (err instanceof CoreBridgeError) throw new CoreBridgeError(err.code, { ...err.detail });
          throw err;
        }
      };
      return {
        listCalendars: rewrap(real.listCalendars), containerOf: rewrap(real.containerOf), probeCalendar: rewrap(real.probeCalendar),
        queryEvents: rewrap(real.queryEvents), snapshot: rewrap(real.snapshot), createEvent: rewrap(real.createEvent!), putEvent: rewrap(putEvent),
        deleteEvent: rewrap(deleteEvent),
      };
    }
    case 'cache-probe': {
      // A probe answered from the instance's earlier probe of the same collection (never fresh).
      const seen = new Map<string, CalendarEntryDto>();
      return {
        ...real,
        probeCalendar: async (c) => {
          const known = seen.get(c);
          if (known !== undefined) return known;
          const e = await real.probeCalendar(c);
          seen.set(c, e);
          return e;
        },
      };
    }
    case 'foreign-error':
      // A not-found probe raised with a reason outside the calendar vocabulary.
      return {
        ...real,
        probeCalendar: async (calendar) => {
          try {
            return await real.probeCalendar(calendar);
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'not_found') throw new CoreBridgeError('not_found', { reason: 'calendar_missing' as never });
            throw e;
          }
        },
      };
  }
}
const calendarVariant = (flaw: CalendarFlaw): AnyConnectorManifest => calendarManifest(icloudCalendarConnector, (h) => brokenCalendar(icloudCalendarConnector, h, flaw));


describe('the calendar cases can fail: a refusing connector fails every one; each broken variant fails its pinned cases, its target for a pinned reason', () => {
  it(`a connector whose every method refuses fails all ${CALENDAR_CASE_COUNT} calendar cases and passes only the kit's two: no case passes vacuously`, async () => {
    const refuse = async (): Promise<never> => { throw new CoreBridgeError('internal'); };
    const none = calendarManifest(icloudCalendarConnector, () => ({
      listCalendars: refuse, containerOf: refuse, probeCalendar: refuse, queryEvents: refuse, snapshot: refuse, createEvent: refuse, putEvent: refuse, deleteEvent: refuse,
    }));
    const v = await conformanceVerdicts(none, {});
    expect(failing(v)).toEqual(CALENDAR_CASE_IDS);
    expect(v.filter((x) => x.status === 'pass').map((x) => x.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request']);
  }, 120_000);

  // Each flaw, the case written for it, every case it fails (pinned), and WHY the target fails (`says`: the start of its
  // failure message; `how`: 'own check' when the case's own assertion on what it observed fails; 'checked connector' when
  // the core's checked connector turns the flaw into a refusal or a replaced error that the case then reports; 'handle'
  // when the real handles refuse what the flawed connector tried to send, and the case reports that refusal).
  type How = 'own check' | 'checked connector' | 'handle';
  const CALENDAR_FLAWS: readonly { readonly flaw: CalendarFlaw; readonly target: string; readonly fails: readonly string[]; readonly says: RegExp; readonly how: How }[] = [
    // Two more cases make several calls on one instance and count its cache reads.
    { flaw: 'reread-cache', target: 'cal.home.single-acquisition', how: 'own check', says: /^cal\.home\.single-acquisition: cache operations of five methods on one instance:\n/,
      fails: ['cal.container.parent', 'cal.home.not-found-only-in-listing', 'cal.home.single-acquisition'] },
    // The non-.ics resource is answered, and the category's schema refuses the answer (connector_output_invalid).
    { flaw: 'no-ics-check', target: 'cal.query.filters', how: 'checked connector', says: /^cal\.query\.filters: upstream_unavailable\n/, fails: ['cal.query.filters'] },
    // The weak form reaches the server, whose strong comparison answers 412.
    { flaw: 'caller-tag', target: 'cal.put.tag-forms', how: 'own check', says: /^cal\.put\.tag-forms: conflict\n/, fails: ['cal.put.tag-forms'] },
    // Every overwrite and delete of a snapshot is refused by the binding (snapshot_missing); the one write the case expects
    // refused (the same name in another calendar) is mapped back onto the snapshot's own item and succeeds.
    {
      flaw: 'sibling-write', target: 'cal.put.sent', how: 'handle', says: /^cal\.put\.sent: internal\n/,
      fails: ['cal.conflict-412', 'cal.delete.sent', 'cal.put.empty-or-wildcard', 'cal.put.sent', 'cal.put.tag-forms', 'cal.redirect.other-path', 'cal.redirect.partition',
        'cal.refuse.no-backup', 'cal.refuse.other-collection-spelling', 'cal.refuse.other-host', 'cal.refuse.other-item-or-owner', 'cal.refuse.other-tag',
        'cal.requests.declared', 'cal.text.untouched', 'cal.write.lookup-first-tag', 'cal.write.not-found', 'cal.write.outcome-unknown-once', 'cal.write.tag-strong',
        'cal.write.transport-attempts'],
    },
    // The connector cannot follow the redirect itself: its own write to the other path is refused by the handle's binding,
    // and the case receives that refusal instead of the redirect's.
    { flaw: 'follow-redirect', target: 'cal.redirect.other-path', how: 'handle',
      says: /^cal\.redirect\.other-path: a PUT redirected to another path: expected upstream_unavailable, got BridgeError internal \{"reason":"snapshot_missing"\}/,
      fails: ['cal.redirect.other-path'] },
    { flaw: 'swallow-412', target: 'cal.conflict-412', how: 'own check', says: /^cal\.conflict-412: a PUT over a changed event: expected conflict, but the call succeeded/, fails: ['cal.conflict-412'] },
    { flaw: 'skip-twice', target: 'cal.skipped-once', how: 'own check', says: /^cal\.skipped-once: skip_malformed events attempted, one per response with skips:\n/, fails: ['cal.skipped-everywhere', 'cal.skipped-once'] },
    { flaw: 'skip-never', target: 'cal.skipped-once', how: 'own check', says: /^cal\.skipped-once: skip_malformed events attempted, one per response with skips:\n/, fails: ['cal.skipped-everywhere', 'cal.skipped-once'] },
    { flaw: 'validate-first', target: 'cal.container.invalid-after-home', how: 'own check', says: /^cal\.container\.invalid-after-home: the home was acquired before the refusal:\n/,
      fails: ['cal.container.invalid-after-home', 'cal.probe.invalid-after-home'] },
    // The handle drops the event (a reason outside the closed set): the canary shows in the ATTEMPTED events only.
    { flaw: 'log-canary', target: 'cal.canary', how: 'own check', says: /^cal\.canary: an attempted connector log event carries the canary zqCALNAMEcanary7W/, fails: ['cal.canary'] },
    // The sanitizer replaces the out-of-vocabulary error with the bare internal one: every case that expects a probe's
    // not_found sees it.
    { flaw: 'foreign-error', target: 'cal.errors.vocabulary', how: 'checked connector',
      says: /^cal\.errors\.vocabulary: probe of a plain collection: expected not_found, got BridgeError internal \{\}/,
      fails: ['cal.errors.vocabulary', 'cal.home.not-found-only-in-listing', 'cal.probe.matching', 'cal.probe.not-found'] },
    // The scripted server shows strong tags unless a case answers a PUT itself: only the case that does sees the weak tag.
    { flaw: 'weak-write-tag', target: 'cal.write.tag-strong', how: 'own check', says: /^cal\.write\.tag-strong: a create answered with a weak ETag header:\n/,
      fails: ['cal.write.tag-strong'] },
    // The server answers only the properties asked for: the body differs, and the calendars shared only by a sharing
    // property are listed as unshared.
    { flaw: 'no-sharing-props', target: 'cal.list.request-body', how: 'own check', says: /^cal\.list\.request-body: the PROPFIND body of \/123\/calendars\/:\n/,
      fails: ['cal.list.request-body', 'cal.list.sharing-served'] },
    // The padded calendar-data of another case holds a line end followed by spaces, which the unfolding removes.
    { flaw: 'rewrite-text', target: 'cal.text.untouched', how: 'own check', says: /^cal\.text\.untouched: the create's body:\n/,
      fails: ['cal.query.data-untrimmed', 'cal.text.untouched'] },
    // The discovery that fails on a principal-less answer runs twice: its skipped href is reported twice.
    { flaw: 'retry-read', target: 'cal.read.no-retry', how: 'own check', says: /^cal\.read\.no-retry: each failed read named once:\n/,
      fails: ['cal.read.no-retry', 'cal.read.transport-attempts', 'cal.skipped-everywhere'] },
    // Four flaws of retrying or truncating, each failing the case written for it (the server is scripted to differ observably):
    // a write that failed with outcome_unknown is sent again (the server applied the first request, so the second is a 412);
    { flaw: 'resend-unknown', target: 'cal.write.outcome-unknown-once', how: 'own check',
      says: /^cal\.write\.outcome-unknown-once: a create whose request failed on the network \(after the server applied it\): expected outcome_unknown, got BridgeError conflict/,
      fails: ['cal.write.outcome-unknown-once'] },
    // queryEvents answers at most 200 resources of 202;
    { flaw: 'truncate-query', target: 'cal.query.unbounded', how: 'own check', says: /^cal\.query\.unbounded: every resource of work\/ \(W1 and 201 more\):\n  expected 202\n  got      200\n/,
      fails: ['cal.query.unbounded'] },
    // deleteEvent reports an event the server no longer has (404) as deleted;
    { flaw: 'delete-not-found-ok', target: 'cal.write.not-found', how: 'own check', says: /^cal\.write\.not-found: a DELETE of an event that vanished after the read: expected not_found, but the call succeeded/,
      fails: ['cal.write.not-found'] },
    // the connector tries a create, an overwrite and a delete again when the transport's three attempts end in server_busy.
    { flaw: 'retry-write-busy', target: 'cal.write.transport-attempts', how: 'own check', says: /^cal\.write\.transport-attempts: a create: the transport's three PUTs, no more, no lookup:\n/,
      fails: ['cal.write.transport-attempts'] },
    // The 412 of a create over an existing event, and of a delete of a changed one, each swallowed alone.
    { flaw: 'swallow-create-412', target: 'cal.create.never-overwrites', how: 'own check', says: /^cal\.create\.never-overwrites: a create on an existing path: expected conflict, but the call succeeded/,
      fails: ['cal.create.never-overwrites'] },
    { flaw: 'swallow-delete-412', target: 'cal.conflict-412', how: 'own check', says: /^cal\.conflict-412: a DELETE of a changed event: expected conflict, but the call succeeded/, fails: ['cal.conflict-412'] },
    // Variants for cases that no other variant fails (each differs from the real connector in one wrapper):
    { flaw: 'truncate-name', target: 'cal.caps', how: 'own check', says: /^cal\.caps: the path and the name at their caps:\n  expected \[2048,200\]\n  got      \[2048,100\]\n/,
      fails: ['cal.caps', 'cal.list.properties'] },
    { flaw: 'reverse-listing', target: 'cal.list.entries', how: 'own check', says: /^cal\.list\.entries: the standard listing:\n/,
      fails: ['cal.home.cache-failures-swallowed', 'cal.home.cached', 'cal.home.cold', 'cal.home.corrupted', 'cal.home.stale-rediscovered', 'cal.list.entries',
        'cal.list.properties', 'cal.list.repeats-dropped', 'cal.list.request-body', 'cal.read.transport-attempts'] },
    { flaw: 'dedupe-query', target: 'cal.query.server-order-repeats', how: 'own check', says: /^cal\.query\.server-order-repeats: server order, the repeat kept:\n/,
      fails: ['cal.query.server-order-repeats'] },
    { flaw: 'drop-query-etags', target: 'cal.query.etags', how: 'own check', says: /^cal\.query\.etags: strong, strengthened, absent:\n/, fails: ['cal.query.etags', 'cal.query.request'] },
    { flaw: 'query-missing-empty', target: 'cal.query.not-found', how: 'own check', says: /^cal\.query\.not-found: a query of a missing collection: expected not_found, but the call succeeded/,
      fails: ['cal.errors.vocabulary', 'cal.home.not-found-only-in-listing', 'cal.query.not-found'] },
    { flaw: 'snapshot-missing-null', target: 'cal.snapshot.not-found', how: 'own check', says: /^cal\.snapshot\.not-found: a GET of a missing event: expected not_found, but the call succeeded/,
      fails: ['cal.home.not-found-only-in-listing', 'cal.snapshot.not-found'] },
    { flaw: 'snapshot-twice', target: 'cal.snapshot.one-get', how: 'own check', says: /^cal\.snapshot\.one-get: one GET:\n/,
      fails: ['cal.delete.sent', 'cal.home.single-acquisition', 'cal.put.sent', 'cal.refuse.read-call', 'cal.requests.declared', 'cal.snapshot.one-get',
        'cal.write.lookup-first-tag', 'cal.write.not-found', 'cal.write.outcome-unknown-once', 'cal.write.transport-attempts'] },
    { flaw: 'uppercase-uid', target: 'cal.create.uid-rule', how: 'own check',
      says: /^cal\.create\.uid-rule: createEvent with the UID "0f8fad5b-d9cb-469f-a165-70867728950e": expected internal, but the call succeeded/, fails: ['cal.create.uid-rule'] },
    // Every PUT answer's ETag header is dropped: the tag is looked up even when the header is there (an empty one included).
    { flaw: 'drop-put-etag', target: 'cal.create.etag-lookup', how: 'own check', says: /^cal\.create\.etag-lookup: an empty ETag header kept:\n/,
      fails: ['cal.create.etag-lookup', 'cal.create.request', 'cal.create.uid-rule', 'cal.put.sent', 'cal.requests.declared', 'cal.write.tag-strong', 'cal.write.transport-attempts'] },
    { flaw: 'query-no-getetag', target: 'cal.query.request', how: 'own check', says: /^cal\.query\.request: E1 as queried:\n/, fails: ['cal.query.request'] },
    // The home cache never answers: every method that reads a cached home discovers it instead.
    { flaw: 'ignore-cache', target: 'cal.home.cached', how: 'own check', says: /^cal\.home\.cached: requests:\n/,
      fails: ['cal.conflict-412', 'cal.container.invalid-after-home', 'cal.container.parent', 'cal.create.etag-lookup', 'cal.create.never-overwrites', 'cal.create.request',
        'cal.create.uid-rule', 'cal.delete.sent', 'cal.home.cache-failures-swallowed', 'cal.home.cached', 'cal.home.cold', 'cal.home.corrupted',
        'cal.home.delete-failed-stale-reused', 'cal.home.fresh-not-found', 'cal.home.not-found-only-in-listing', 'cal.home.single-acquisition',
        'cal.home.stale-rediscovered', 'cal.ids.invalid-after-home', 'cal.list.entries', 'cal.list.request-body', 'cal.probe.entry', 'cal.put.sent', 'cal.query.request',
        'cal.query.unbounded', 'cal.read.no-retry', 'cal.read.transport-attempts', 'cal.refuse.no-snapshot', 'cal.refuse.read-call', 'cal.snapshot.one-get',
        'cal.text.untouched', 'cal.write.lookup-first-tag', 'cal.write.not-found', 'cal.write.outcome-unknown-once', 'cal.write.path-before-tag',
        'cal.write.transport-attempts'] },
    // The home cache never stores: the discovered home is never written.
    { flaw: 'no-cache-write', target: 'cal.home.cold', how: 'own check', says: /^cal\.home\.cold: cache operations \(withHome reads twice\):\n/,
      fails: ['cal.container.invalid-after-home', 'cal.home.cache-failures-swallowed', 'cal.home.cold', 'cal.home.corrupted', 'cal.home.fresh-not-found',
        'cal.home.single-acquisition', 'cal.home.stale-rediscovered', 'cal.ids.invalid-after-home'] },
    { flaw: 'retry-listing-not-found', target: 'cal.home.fresh-not-found', how: 'own check', says: /^cal\.home\.fresh-not-found: a listing at a fresh home answering 404: expected not_found, but the call succeeded/,
      fails: ['cal.home.cache-failures-swallowed', 'cal.home.delete-failed-stale-reused', 'cal.home.fresh-not-found'] },
    { flaw: 'tag-first', target: 'cal.write.path-before-tag', how: 'own check', says: /^cal\.write\.path-before-tag: putEvent\(\) with the tag "": expected invalid_input, got BridgeError internal/,
      fails: ['cal.write.path-before-tag'] },
    { flaw: 'validate-first-query', target: 'cal.ids.invalid-after-home', how: 'own check',
      says: /^cal\.ids\.invalid-after-home: queryEvents: the home was acquired before the refusal, and nothing else was sent:\n/, fails: ['cal.ids.invalid-after-home'] },
    // Each error is rebuilt as a new object: the sanitizer no longer finds it among those raised below (an authentication
    // failure, a conflict, a too-large answer are outside the connector's own vocabulary) and replaces it with the bare internal error.
    { flaw: 'rewrap-errors', target: 'cal.errors.below-identity', how: 'checked connector',
      says: /^cal\.errors\.below-identity: a 401 during discovery: expected upstream_auth_failed, got BridgeError internal \{\}/,
      fails: ['cal.conflict-412', 'cal.create.never-overwrites', 'cal.errors.below-identity', 'cal.home.cache-failures-swallowed', 'cal.home.delete-failed-stale-reused',
        'cal.home.fresh-not-found', 'cal.home.not-found-only-in-listing', 'cal.probe.not-found', 'cal.query.not-found', 'cal.read.no-retry', 'cal.read.transport-attempts',
        'cal.redirect.other-path', 'cal.refuse.attendee', 'cal.refuse.no-backup', 'cal.refuse.no-snapshot', 'cal.refuse.other-collection-spelling', 'cal.refuse.other-host',
        'cal.refuse.other-item-or-owner', 'cal.refuse.other-tag', 'cal.snapshot.not-found', 'cal.write.not-found', 'cal.write.outcome-unknown-once',
        'cal.write.transport-attempts'] },
    { flaw: 'discovery-failure-empty', target: 'cal.home.discovery-errors', how: 'own check', says: /^cal\.home\.discovery-errors: discovery with no principal: expected upstream_unavailable, but the call succeeded/,
      fails: ['cal.errors.vocabulary', 'cal.home.discovery-errors', 'cal.skipped-everywhere'] },
    { flaw: 'cache-probe', target: 'cal.probe.entry', how: 'own check', says: /^cal\.probe\.entry: one fresh probe per call:\n/, fails: ['cal.probe.entry'] },
  ];
  for (const { flaw, target, fails, says, how } of CALENDAR_FLAWS) {
    it(`flaw "${flaw}" fails ${target} (${how}), for its pinned reason, and exactly the pinned cases`, async () => {
      const v = await conformanceVerdicts(calendarVariant(flaw), {});
      expect(failing(v)).toEqual([...fails].sort());
      const t = v.find((x) => x.name === target);
      expect(t?.status === 'fail' ? t.error : '').toMatch(says);
    }, 120_000);
  }

  /** The calendar cases that NO broken variant fails (sorted), whether as its target or as a side effect of another variant:
   *  the union of every variant's pinned `fails` leaves exactly these. Each is shown able to fail by the refusing connector.
   *  - cal.snapshot.no-tag: the tag a snapshot records is taken from the response by the core's handle before the connector
   *    sees the answer, so a connector cannot change what is recorded, and a variant that changed the answer would
   *    be meaningless (the connector's `snapshot` answers null whatever it read). */
  const CALENDAR_UNTARGETED: readonly string[] = ['cal.snapshot.no-tag'];
  it('every variant targets a calendar case and has a pinned reason; the cases no variant fails are exactly the pinned list', () => {
    expect(CALENDAR_FLAWS.map((x) => x.flaw).sort()).toEqual([...new Set(CALENDAR_FLAWS.map((x) => x.flaw))].sort());
    for (const { target, says, fails } of CALENDAR_FLAWS) {
      expect(CALENDAR_CASE_IDS).toContain(target);
      expect(fails).toContain(target);
      expect(says.source.startsWith(`^${target.replace(/\./g, '\\.')}: `), target).toBe(true);
    }
    // Each variant's `fails` is verified against the run above, so the union is what the variants fail (D6a: with the
    // declaration variant below, which fails cal.errors.fields alone).
    const failedBySome = new Set([...CALENDAR_FLAWS.flatMap((x) => x.fails), 'cal.errors.fields']);
    for (const id of failedBySome) expect(CALENDAR_CASE_IDS, id).toContain(id);
    expect(CALENDAR_CASE_IDS.filter((id) => !failedBySome.has(id))).toEqual(CALENDAR_UNTARGETED);
  });

  // D6a: the per-method error fields. The real icloud-calendar connector under a declaration that leaves out the entry of a
  // method it implements (listCalendars, whose errors name no field, so nothing the connector does changes) fails
  // cal.errors.fields, and only it, for its pinned reason.
  it('a declaration without the errorFields entry of an implemented method fails cal.errors.fields (own check), for its pinned reason, and only it', async () => {
    const base = icloudCalendarConnector as AnyConnectorManifest;
    const spec = (base.decl as { readonly errorFields?: Readonly<Record<string, readonly string[]>> }).errorFields ?? {};
    const fields = Object.freeze(Object.fromEntries(Object.entries(spec).filter(([m]) => m !== 'listCalendars')));
    const decl = Object.freeze({ ...base.decl, errorFields: fields }) as ConnectorManifestDecl;
    const v = await conformanceVerdicts(Object.freeze({ decl, capabilities: base.capabilities, create: base.create }) as AnyConnectorManifest, {});
    expect(failing(v)).toEqual(['cal.errors.fields']);
    const t = v.find((x) => x.name === 'cal.errors.fields');
    expect(t?.status === 'fail' ? t.error : '').toMatch(/^cal\.errors\.fields: listCalendars has no errorFields entry/);
  }, 120_000);

  it('every failure message names its contract sentence', async () => {
    const v = await conformanceVerdicts(calendarVariant('swallow-412'), {});
    const fail = v.find((x) => x.name === 'cal.conflict-412');
    expect(fail?.status === 'fail' ? fail.error : '').toContain(`contract: ${CALENDAR_CONFORMANCE_CONTRACTS['cal.conflict-412']}`);
  }, 120_000);
});

// =====================================================================================================================
// 5. The contacts suite (GATEWAY-CONTRACTS C§24) in the `dav` world: the scripted CardDAV server (test/kit/scripted-dav-
//    world.ts) under the basic mode of the fake handles (the real handles as the contacts call entry builds them).
//
//  1. BOTH real CardDAV connectors pass every contacts case through the real runner: the generic `carddav` connector
//     (bound to the entry host and the partitions it is redirected to) and the `icloud-contacts` preset. Neither lists a
//     case as not applicable.
//  2. The number and the ids of the contacts cases are pinned, and the cases file is outside the Worker's bundle.
//  3. THE CASES CAN FAIL: a connector whose every method refuses fails every contacts case (and passes only the kit's two),
//     and each deliberately broken variant, built here from the REAL connector, fails exactly its pinned cases, its target
//     for a pinned reason. Every variant wraps the real connector (or the handles it is given) and differs from it in its one
//     flaw, except `list-no-filter` and `multiget-trust-all`, which re-implement one read over the same handles and protocol
//     helpers with the scripted home's host and layout written in. The variants are test code: they do not follow the
//     connector source rules.
//  4. A case is UNTARGETED when no variant fails it, as its target or as a side effect: the pinned list is derived from the
//     variants' pinned `fails`, and each case on it says why no variant exists.
import { contactsConformance, CONTACTS_CONFORMANCE_CONTRACTS, CARD_LAYOUT } from '../../../src/categories/contacts/conformance';
import type { ContactsConnector } from '../../../src/categories/contacts/dto';
import { carddavConnector } from '../../../src/connectors/carddav/index';
import { icloudContactsConnector } from '../../../src/connectors/icloud-contacts/index';
import { LISTING_BODY, multigetBody } from '../../../src/protocols/dav/carddav';

const CARDDAV_SETTINGS: Json = { root: 'https://contacts.icloud.com/', extraHosts: [CARD_LAYOUT.homeHost, CARD_LAYOUT.otherHost] };
const CONTACTS_CONNECTORS: readonly (readonly [AnyConnectorManifest, Json])[] = [[carddavConnector, CARDDAV_SETTINGS], [icloudContactsConnector, {}]];

for (const [m, settings] of CONTACTS_CONNECTORS) runConformance(m, { settings });

/** Every contacts case id, sorted (src/categories/contacts/conformance.ts). Adding or removing a case changes this list and
 *  CONTACTS_CASE_COUNT on purpose, together with the contract sentence the case checks. */
const CONTACTS_CASE_IDS: readonly string[] = [
  'con.book.selection', 'con.canary', 'con.caps', 'con.conflict-412', 'con.create.etag-lookup', 'con.create.never-overwrites', 'con.create.request',
  'con.delete.sent', 'con.errors.below-identity', 'con.errors.vocabulary', 'con.home.book-every-call', 'con.home.cache-failures-swallowed',
  'con.home.cached', 'con.home.cold', 'con.home.corrupted', 'con.home.discovery-errors', 'con.home.fresh-not-found', 'con.home.held-after-book',
  'con.home.stale-rediscovered', 'con.ids.invalid-after-home', 'con.list.etags', 'con.list.filter', 'con.list.request', 'con.list.skipped-once',
  'con.multiget.request', 'con.multiget.too-large', 'con.multiget.wanted-only', 'con.no-card-urls', 'con.put.refusals', 'con.put.sent',
  'con.put.tag-forms', 'con.redirect.other-path', 'con.redirect.partition', 'con.refuse.no-backup', 'con.refuse.no-snapshot',
  'con.refuse.other-item-or-tag', 'con.refuse.read-call', 'con.requests.declared', 'con.snapshot.not-found', 'con.snapshot.one-get',
  'con.errors.fields',
].sort();
const CONTACTS_CASE_COUNT = 41;

describe('the contacts conformance suite has exactly the pinned cases, all for the dav world, outside the Worker\'s bundle', () => {
  it(`${CONTACTS_CASE_COUNT} contacts cases with exactly these ids, each with one contract sentence and the dav world tag`, () => {
    const cases = contactsConformance.cases({} as never);
    const ids = cases.map((c) => c.name);
    expect(ids).toHaveLength(CONTACTS_CASE_COUNT);
    expect(new Set(ids).size).toBe(CONTACTS_CASE_COUNT);
    expect([...ids].sort()).toEqual(CONTACTS_CASE_IDS);
    expect(Object.keys(CONTACTS_CONFORMANCE_CONTRACTS).sort()).toEqual(CONTACTS_CASE_IDS);
    for (const c of cases) {
      expect(c.world, c.name).toBe('dav');
      expect(c.needs, c.name).toBeUndefined();
      const sentence: unknown = (CONTACTS_CONFORMANCE_CONTRACTS as Readonly<Record<string, unknown>>)[c.name];
      expect(typeof sentence === 'string' && sentence.trim().length > 0, c.name).toBe(true);
    }
    expect(contactsConformance.category).toBe('contacts');
    expect(CONFORMANCE_SUITES.contacts).toBe(contactsConformance);
  });

  it('the cases file is not reachable from the Worker\'s entry module, and no source file value-imports it', () => {
    const CASES = 'src/categories/contacts/conformance.ts';
    expect(SRC_FILES.has(CASES)).toBe(true);
    expect(valueImportClosure(SRC_FILES, 'src/index.ts').modules.has(CASES)).toBe(false);
    const importers = [...SRC_FILES.keys()].filter((f) => f !== CASES && valueImportClosure(SRC_FILES, f, (x) => x === f).modules.has(CASES));
    expect(importers).toEqual([]);
  });

  it('a contacts declaration over a basic endpoint runs in the dav world', () => {
    expect([worldOf(carddavConnector), worldOf(icloudContactsConnector)]).toEqual(['dav', 'dav']);
    expect(() => conformanceTarget(icloudContactsConnector)).toThrow(/dav world/);
    const t = davConformanceTarget(icloudContactsConnector);
    expect(registeredCases(t).map((c) => c.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request', ...contactsConformance.cases({} as never).map((c) => c.name)]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The broken variants (test code, built from the real connector)

type ContactsFlaw =
  | 'reread-after-book' | 'memoise-book' | 'list-no-filter' | 'skip-twice' | 'skip-never' | 'multiget-trust-all' | 'multiget-trim-data'
  | 'multiget-no-missing' | 'caller-tag' | 'weak-write-tag' | 'swallow-put-412' | 'swallow-delete-412' | 'swallow-create-412' | 'follow-redirect'
  | 'validate-first' | 'foreign-error' | 'log-canary' | 'rewrap-errors' | 'ignore-cache' | 'no-cache-write' | 'retry-listing-not-found'
  | 'drop-put-etag' | 'no-lookup-event' | 'fetch-card-urls' | 'sibling-write' | 'reverse-listing' | 'drop-list-etags';

const CARD_HOME_HOST = CARD_LAYOUT.homeHost;
const CARD_VARIANT_HOME = { origin: `https://${CARD_HOME_HOST}`, principalPath: CARD_LAYOUT.principal, homePath: CARD_LAYOUT.home, collectionPath: CARD_LAYOUT.book };
const CARD_XML_TYPE = 'application/xml; charset=utf-8';
const ADDRESS_DATA = '{urn:ietf:params:xml:ns:carddav}address-data';

/** A manifest whose create builds `make(h)` over the real declaration of `base`. */
function contactsManifest(base: AnyConnectorManifest, make: (h: ConnectorHandles<unknown>) => unknown): AnyConnectorManifest {
  return Object.freeze({ decl: base.decl, capabilities: base.capabilities, create: make }) as AnyConnectorManifest;
}

/** The real connector over `h` with `flaw`. */
function brokenContacts(base: AnyConnectorManifest, h: ConnectorHandles<unknown>, flaw: ContactsFlaw): ContactsConnector {
  const make = (over: ConnectorHandles<unknown> = h): ContactsConnector => base.create(over) as ContactsConnector;
  type HttpReq = Parameters<ConnectorHandles['http']>[0];
  const over = (http: (req: HttpReq, send: ConnectorHandles['http']) => ReturnType<ConnectorHandles['http']>): ContactsConnector =>
    make(Object.freeze({ ...h, http: Object.freeze((req: HttpReq) => http(req, h.http)) }));
  if (flaw === 'skip-twice' || flaw === 'skip-never') {
    const log = Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]): void => {
        if (code === 'card_href_skipped' && flaw === 'skip-never') return;
        h.log.event(code, f);
        if (code === 'card_href_skipped') h.log.event(code, f);
      },
    });
    return make(Object.freeze({ ...h, log }));
  }
  if (flaw === 'no-lookup-event') {
    const log = Object.freeze({
      event: (code: Parameters<ConnectorHandles['log']['event']>[0], f?: Parameters<ConnectorHandles['log']['event']>[1]): void => {
        if (code !== 'etag_lookup_failed') h.log.event(code, f);
      },
    });
    return make(Object.freeze({ ...h, log }));
  }
  if (flaw === 'caller-tag') {
    // The tag the caller gave, sent as given (never its strong form): the real connector's checks run first, and only the
    // If-Match header it hands the handle is replaced.
    let given: string | null = null;
    const inner = over((req, send) => (given !== null && (req.route === 'card-put' || req.route === 'card-delete')
      ? send({ ...req, headers: { ...req.headers, 'if-match': given } }) : send(req)));
    const asGiven = <A extends unknown[], R>(f: (...a: A) => Promise<R>, tagAt: number) => async (...a: A): Promise<R> => {
      given = a[tagAt] as string;
      try {
        return await f(...a);
      } finally {
        given = null;
      }
    };
    return { ...inner, putCard: asGiven(inner.putCard!, 2), deleteCard: asGiven(inner.deleteCard!, 1) };
  }
  if (flaw === 'weak-write-tag') {
    // A write answers the PUT's ETag header as the server sent it (a weak tag NOT strengthened).
    let header: string | undefined;
    const inner = over(async (req, send) => {
      const res = await send(req);
      if (req.route === 'card-create' || req.route === 'card-put') header = res.headers.etag;
      return res;
    });
    const raw = <A extends unknown[], R extends { readonly etag: string | null }>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
      header = undefined;
      const r = await f(...a);
      return header === undefined ? r : { ...r, etag: header };
    };
    return { ...inner, createCard: raw(inner.createCard!), putCard: raw(inner.putCard!) };
  }
  if (flaw === 'drop-put-etag') {
    // The ETag header of a create's and an overwrite's answer is never read: the tag is always looked up.
    return over(async (req, send) => {
      const res = await send(req);
      if (req.route !== 'card-create' && req.route !== 'card-put') return res;
      const { etag: _dropped, ...headers } = res.headers;
      return { ...res, headers };
    });
  }
  if (flaw === 'ignore-cache' || flaw === 'no-cache-write') {
    // The home cache never answers (every read a miss), or never stores (every write dropped).
    const cache = Object.freeze({
      ...h.cache, ...(flaw === 'ignore-cache' ? { get: async (): Promise<null> => null } : { put: async (): Promise<void> => undefined }),
    }) as ConnectorHandles['cache'];
    return make(Object.freeze({ ...h, cache }));
  }
  const real = make();
  const putCard = real.putCard!.bind(real);
  const deleteCard = real.deleteCard!.bind(real);
  const other = (path: string): string => (path.endsWith('C1.vcf') ? path.replace('C1.vcf', 'C2.vcf') : path.replace(/[^/]+\.vcf$/i, 'C1.vcf'));
  switch (flaw) {
    case 'reread-after-book': {
      // Every method but the two that acquire the home runs on a fresh instance: it reads the cache again.
      const fresh = (): ContactsConnector => make();
      return {
        book: () => real.book(), listCards: () => real.listCards(), multiget: (b, p) => fresh().multiget(b, p), snapshot: (c) => fresh().snapshot(c),
        createCard: (b, u, v) => fresh().createCard!(b, u, v), putCard: (c, v, t) => fresh().putCard!(c, v, t), deleteCard: (c, t) => fresh().deleteCard!(c, t),
      };
    }
    case 'memoise-book': {
      let first: Promise<string> | null = null;
      return { ...real, book: () => (first ??= real.book()) };
    }
    case 'list-no-filter':
      // listCards re-implemented without the filter: every entry but the book itself, as the server spelled it.
      return {
        ...real,
        listCards: async () => {
          const book = await real.book();
          const res = await h.http({ route: 'book-list', method: 'PROPFIND', host: CARD_HOME_HOST, path: book, headers: { depth: '1', 'content-type': CARD_XML_TYPE }, body: LISTING_BODY });
          const parsed = multistatusCounted(davText(res.body));
          if (parsed.skipped > 0) h.log.event('skip_malformed', { route: 'book-list', count: parsed.skipped });
          const cards: { path: string; etag: string | null }[] = [];
          for (const r of parsed.responses) {
            let path: string;
            try {
              path = pathFromHref(CARD_VARIANT_HOME, r.href);
            } catch {
              continue;
            }
            if (path !== book) cards.push({ path, etag: getetagOf(r) });
          }
          return { book, cards };
        },
      };
    case 'multiget-trust-all':
      // multiget re-implemented without the wanted set, the repeat rule and the missing list.
      return {
        ...real,
        multiget: async (book, paths) => {
          await real.book();
          const res = await h.http({ route: 'multiget', method: 'REPORT', host: CARD_HOME_HOST, path: book, headers: { depth: '1', 'content-type': CARD_XML_TYPE }, body: multigetBody(paths) });
          const parsed = multistatusCounted(davText(res.body));
          if (parsed.skipped > 0) h.log.event('skip_malformed', { route: 'multiget', count: parsed.skipped });
          const cards: { path: string; etag: string | null; data: string }[] = [];
          for (const r of parsed.responses) {
            let path: string;
            try {
              path = pathFromHref(CARD_VARIANT_HOME, r.href);
            } catch {
              continue;
            }
            const data = propOk(r, ADDRESS_DATA);
            if (data !== null) cards.push({ path, etag: getetagOf(r), data: data.text });
          }
          return { cards, missing: [] };
        },
      };
    case 'multiget-trim-data':
      return { ...real, multiget: async (b, p) => { const r = await real.multiget(b, p); return { ...r, cards: r.cards.map((c) => ({ ...c, data: c.data.trim() })) }; } };
    case 'multiget-no-missing':
      return { ...real, multiget: async (b, p) => ({ ...(await real.multiget(b, p)), missing: [] }) };
    case 'swallow-put-412':
      return {
        ...real,
        putCard: async (c, v, t) => {
          try {
            return await putCard(c, v, t);
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'conflict') return { etag: null };
            throw e;
          }
        },
      };
    case 'swallow-delete-412':
      return {
        ...real,
        deleteCard: async (c, t) => {
          try {
            return await deleteCard(c, t);
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'conflict') return null;
            throw e;
          }
        },
      };
    case 'swallow-create-412':
      return {
        ...real,
        createCard: async (b, u, v) => {
          try {
            return await real.createCard!(b, u, v);
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'conflict') return { local: `${b}${u}.vcf`, etag: null };
            throw e;
          }
        },
      };
    case 'follow-redirect':
      // A write refused for its redirect is sent again, by the connector itself, to the path it was redirected to.
      return {
        ...real,
        putCard: async (card, vcf, etag) => {
          try {
            return await putCard(card, vcf, etag);
          } catch (e) {
            if (!(e instanceof CoreBridgeError) || e.detail.reason !== 'redirect_rejected') throw e;
            return putCard(other(card), vcf, etag);
          }
        },
      };
    case 'validate-first': {
      // The path checked before the home is acquired.
      // (Every path the case calls bad is refused here, at the first look, so none of them acquires the home.)
      const inBook = new RegExp(`^${CARD_LAYOUT.book}[^/]+\\.vcf$`, 'i');
      const early = (p: string): void => { if (!inBook.test(p)) throw new CoreBridgeError('invalid_input', { field: 'id' }); };
      return {
        ...real,
        snapshot: (c) => { early(c); return real.snapshot(c); },
        putCard: (c, v, t) => { early(c); return putCard(c, v, t); },
        deleteCard: (c, t) => { early(c); return deleteCard(c, t); },
      };
    }
    case 'foreign-error': {
      // The no-book not_found raised with a reason outside the vocabulary.
      const reasoned = <R>(f: () => Promise<R>) => async (): Promise<R> => {
        try {
          return await f();
        } catch (e) {
          if (e instanceof CoreBridgeError && e.detail.reason === 'addressbook_missing') throw new CoreBridgeError('not_found', { reason: 'book_gone' as never });
          throw e;
        }
      };
      return { ...real, book: reasoned(() => real.book()), listCards: reasoned(() => real.listCards()) };
    }
    case 'log-canary':
      // Each card's file name put in a connector log event (the handle drops the event: the attempt still carries it).
      return {
        ...real,
        listCards: async () => {
          const r = await real.listCards();
          for (const c of r.cards) h.log.event('skip_malformed', { route: 'book-list', reason: c.path.split('/').pop() ?? '' });
          return r;
        },
      };
    case 'rewrap-errors': {
      // Each error rebuilt as a new object: the sanitizer no longer finds it among those raised below.
      const rewrap = <A extends unknown[], R>(f: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
        try {
          return await f(...a);
        } catch (e) {
          if (e instanceof CoreBridgeError) throw new CoreBridgeError(e.code, { ...e.detail });
          throw e;
        }
      };
      return {
        book: rewrap(real.book), listCards: rewrap(real.listCards), multiget: rewrap(real.multiget), snapshot: rewrap(real.snapshot),
        createCard: rewrap(real.createCard!), putCard: rewrap(putCard), deleteCard: rewrap(deleteCard),
      };
    }
    case 'retry-listing-not-found':
      return {
        ...real,
        listCards: async () => {
          try {
            return await real.listCards();
          } catch (e) {
            if (e instanceof CoreBridgeError && e.code === 'not_found') return real.listCards();
            throw e;
          }
        },
      };
    case 'fetch-card-urls':
      // The URLs inside a fetched card are requested too (the handle refuses them; the attempt is what the case sees).
      return {
        ...real,
        multiget: async (b, p) => {
          const r = await real.multiget(b, p);
          for (const c of r.cards) {
            for (const m of c.data.matchAll(/https:\/\/evil\.example(\/[^\s]*)/g)) {
              try {
                await h.http({ route: 'card-get', method: 'GET', host: 'evil.example', path: m[1]! });
              } catch {
                // refused by the handle
              }
            }
          }
          return r;
        },
      };
    case 'sibling-write':
      // Overwrites and deletes land on another card than the one read.
      return { ...real, putCard: (c, v, t) => putCard(other(c), v, t), deleteCard: (c, t) => deleteCard(other(c), t) };
    case 'reverse-listing':
      return { ...real, listCards: async () => { const r = await real.listCards(); return { ...r, cards: [...r.cards].reverse() }; } };
    case 'drop-list-etags':
      return { ...real, listCards: async () => { const r = await real.listCards(); return { ...r, cards: r.cards.map((c) => ({ ...c, etag: null })) }; } };
    default:
      return real;
  }
}
const contactsVariant = (flaw: ContactsFlaw): AnyConnectorManifest => contactsManifest(icloudContactsConnector, (h) => brokenContacts(icloudContactsConnector, h, flaw));

describe('the contacts cases can fail: a refusing connector fails every one; each broken variant fails its pinned cases, its target for a pinned reason', () => {
  it(`a connector whose every method refuses fails all ${CONTACTS_CASE_COUNT} contacts cases and passes only the kit's two: no case passes vacuously`, async () => {
    const refuse = async (): Promise<never> => { throw new CoreBridgeError('internal'); };
    const none = contactsManifest(icloudContactsConnector, () => ({
      book: refuse, listCards: refuse, multiget: refuse, snapshot: refuse, createCard: refuse, putCard: refuse, deleteCard: refuse,
    }));
    const v = await conformanceVerdicts(none, {});
    expect(failing(v)).toEqual(CONTACTS_CASE_IDS);
    expect(v.filter((x) => x.status === 'pass').map((x) => x.name)).toEqual(['kit.manifest-matches-suite', 'kit.create-makes-no-request']);
  }, 120_000);

  // Each flaw, the case written for it, every case it fails (pinned), and WHY the target fails (`says`: the start of its
  // failure message; `how`: 'own check' when the case's own assertion on what it observed fails; 'checked connector' when the
  // core's checked connector turns the flaw into a refusal or a replaced error that the case then reports; 'handle' when the
  // real handles refuse what the flawed connector tried to send, and the case reports that refusal).
  type How = 'own check' | 'checked connector' | 'handle';
  const CONTACTS_FLAWS: readonly { readonly flaw: ContactsFlaw; readonly target: string; readonly fails: readonly string[]; readonly says: RegExp; readonly how: How }[] = [
    // The `fails` sets below are MEASURED (the first full run, reviewed): the target, then the side-effect cases (the home cases
    // that also list or multiget, and the cases that run a flawed method on the way).
    // A second connector instance on the same handles reads the cache again: the case that counts one instance's reads fails.
    { flaw: 'reread-after-book', target: 'con.home.held-after-book', how: 'own check', says: /^con\.home\.held-after-book: cache operations: book\(\)'s alone, nothing after it:\n/,
      fails: ['con.home.fresh-not-found', 'con.home.held-after-book', 'con.ids.invalid-after-home'] },
    // book() answered once per instance: the second call reads no cache.
    { flaw: 'memoise-book', target: 'con.home.book-every-call', how: 'own check', says: /^con\.home\.book-every-call: cache operations \(a read on every call\):\n/, fails: ['con.home.book-every-call'] },
    // Every entry but the book itself is kept: the non-card, nested, foreign-spelled and repeated entries are answered.
    // (The category's card-path schema refuses the unfiltered answer, so the case reports the checked connector's refusal.)
    { flaw: 'list-no-filter', target: 'con.list.filter', how: 'checked connector', says: /^con\.list\.filter: upstream_unavailable\n/,
      fails: ['con.home.cache-failures-swallowed', 'con.home.cached', 'con.home.cold', 'con.home.fresh-not-found', 'con.home.held-after-book', 'con.home.stale-rediscovered',
        'con.list.filter', 'con.list.skipped-once'] },
    // The listing's own skipped-hrefs event twice, or never.
    { flaw: 'skip-twice', target: 'con.list.skipped-once', how: 'own check', says: /^con\.list\.skipped-once: one card_href_skipped event \{count\}:\n/, fails: ['con.list.skipped-once'] },
    { flaw: 'skip-never', target: 'con.list.skipped-once', how: 'own check', says: /^con\.list\.skipped-once: one card_href_skipped event \{count\}:\n/, fails: ['con.list.skipped-once'] },
    // multiget keeps unwanted, repeated and nested answers and never reports a missing path.
    { flaw: 'multiget-trust-all', target: 'con.multiget.wanted-only', how: 'own check',
      says: /^con\.multiget\.wanted-only: the cards: wanted paths only, the first answer of a repeated path, data exactly as received:\n/,
      fails: ['con.home.fresh-not-found', 'con.home.held-after-book', 'con.multiget.request', 'con.multiget.wanted-only'] },
    // address-data trimmed.
    { flaw: 'multiget-trim-data', target: 'con.multiget.wanted-only', how: 'own check',
      says: /^con\.multiget\.wanted-only: the cards: wanted paths only, the first answer of a repeated path, data exactly as received:\n/,
      fails: ['con.multiget.request', 'con.multiget.wanted-only'] },
    // missing paths dropped.
    { flaw: 'multiget-no-missing', target: 'con.multiget.wanted-only', how: 'own check',
      says: /^con\.multiget\.wanted-only: the missing paths: a 404 of its own, a 404 on the address-data:\n/, fails: ['con.multiget.wanted-only', 'con.multiget.request'] },
    // The weak form reaches the server, whose strong comparison answers 412.
    { flaw: 'caller-tag', target: 'con.put.tag-forms', how: 'own check', says: /^con\.put\.tag-forms: conflict\n/, fails: ['con.put.tag-forms'] },
    // A write answers the PUT's ETag header as the server sent it (weak tags are not strengthened).
    { flaw: 'weak-write-tag', target: 'con.create.etag-lookup', how: 'own check', says: /^con\.create\.etag-lookup: a weak ETag header strengthened:\n/, fails: ['con.create.etag-lookup'] },
    // The 412 of an overwrite, of a delete and of a create, each swallowed alone.
    { flaw: 'swallow-put-412', target: 'con.conflict-412', how: 'own check', says: /^con\.conflict-412: a PUT over a changed card: expected conflict, but the call succeeded/, fails: ['con.conflict-412'] },
    { flaw: 'swallow-delete-412', target: 'con.conflict-412', how: 'own check', says: /^con\.conflict-412: a DELETE of a changed card: expected conflict, but the call succeeded/, fails: ['con.conflict-412'] },
    { flaw: 'swallow-create-412', target: 'con.create.never-overwrites', how: 'own check',
      says: /^con\.create\.never-overwrites: a create on an existing path: expected conflict, but the call succeeded/, fails: ['con.create.never-overwrites'] },
    // The connector cannot follow the redirect itself: its own write to the other card is refused by the handle's binding.
    { flaw: 'follow-redirect', target: 'con.redirect.other-path', how: 'handle',
      says: /^con\.redirect\.other-path: a PUT redirected to another path: expected upstream_unavailable, got BridgeError internal \{"reason":"inspector_refused"\}/, fails: ['con.redirect.other-path'] },
    // The path is checked before the home is acquired.
    { flaw: 'validate-first', target: 'con.ids.invalid-after-home', how: 'own check',
      says: /^con\.ids\.invalid-after-home: snapshot: the home was acquired \(one read, one write\) before the refusals:\n/,
      fails: ['con.home.fresh-not-found', 'con.ids.invalid-after-home'] },
    // The sanitizer replaces the out-of-vocabulary not_found with the bare internal error.
    { flaw: 'foreign-error', target: 'con.home.discovery-errors', how: 'checked connector',
      says: /^con\.home\.discovery-errors: book\(\) with no address book in the home: expected not_found, got BridgeError internal/, fails: ['con.errors.vocabulary', 'con.home.discovery-errors'] },
    // The handle drops the event (a reason outside the closed set): the canary shows in the ATTEMPTED events only.
    { flaw: 'log-canary', target: 'con.canary', how: 'own check', says: /^con\.canary: an attempted connector log event carries the canary zqCARDFILEcanary3V/, fails: ['con.canary', 'con.list.skipped-once'] },
    // Each error rebuilt as a new object: the sanitizer no longer finds it among those raised below.
    { flaw: 'rewrap-errors', target: 'con.errors.below-identity', how: 'checked connector',
      says: /^con\.errors\.below-identity: a 401 during discovery: expected upstream_auth_failed, got BridgeError internal \{\}/,
      fails: ['con.conflict-412', 'con.create.never-overwrites', 'con.errors.below-identity', 'con.home.cache-failures-swallowed', 'con.home.fresh-not-found',
        'con.multiget.too-large', 'con.redirect.other-path', 'con.refuse.no-backup', 'con.refuse.no-snapshot', 'con.refuse.other-item-or-tag', 'con.snapshot.not-found'] },
    // The home cache never answers: every method that reads a cached home discovers it instead.
    { flaw: 'ignore-cache', target: 'con.home.cached', how: 'own check', says: /^con\.home\.cached: no request:\n/,
      fails: ['con.conflict-412', 'con.create.etag-lookup', 'con.create.never-overwrites', 'con.create.request', 'con.delete.sent', 'con.home.book-every-call',
        'con.home.cache-failures-swallowed', 'con.home.cached', 'con.home.cold', 'con.home.corrupted', 'con.home.fresh-not-found', 'con.home.held-after-book',
        'con.home.stale-rediscovered', 'con.ids.invalid-after-home', 'con.list.etags', 'con.list.request', 'con.multiget.request', 'con.multiget.too-large',
        'con.no-card-urls', 'con.put.sent', 'con.refuse.no-snapshot', 'con.refuse.read-call', 'con.snapshot.one-get'] },
    // The home cache never stores: the discovered home is never written.
    { flaw: 'no-cache-write', target: 'con.home.cold', how: 'own check', says: /^con\.home\.cold: cache operations of book\(\) \(one read\):\n/,
      fails: ['con.book.selection', 'con.home.book-every-call', 'con.home.cache-failures-swallowed', 'con.home.cold', 'con.home.corrupted', 'con.home.fresh-not-found',
        'con.home.held-after-book', 'con.home.stale-rediscovered', 'con.ids.invalid-after-home'] },
    // A not-found listing at a fresh home is tried once more.
    { flaw: 'retry-listing-not-found', target: 'con.home.fresh-not-found', how: 'own check',
      says: /^con\.home\.fresh-not-found: a listing at a fresh home answering 404: expected not_found, but the call succeeded/, fails: ['con.home.cache-failures-swallowed', 'con.home.fresh-not-found'] },
    // Every PUT answer's ETag header is dropped: the tag is looked up even when the header is there (an empty one included).
    { flaw: 'drop-put-etag', target: 'con.create.etag-lookup', how: 'own check', says: /^con\.create\.etag-lookup: an empty ETag header kept:\n/,
      fails: ['con.create.etag-lookup', 'con.create.request', 'con.home.held-after-book', 'con.put.sent', 'con.requests.declared'] },
    // A failed lookup after a write raises no etag_lookup_failed event.
    { flaw: 'no-lookup-event', target: 'con.create.etag-lookup', how: 'own check', says: /^con\.create\.etag-lookup: one etag_lookup_failed event, no fields:\n/, fails: ['con.create.etag-lookup'] },
    // The URLs inside a fetched card are requested too.
    { flaw: 'fetch-card-urls', target: 'con.no-card-urls', how: 'own check', says: /^con\.no-card-urls: the connector named a request to evil\.example/, fails: ['con.no-card-urls'] },
    // Overwrites and deletes land on another card than the one read: every one is refused by the handle's binding.
    { flaw: 'sibling-write', target: 'con.put.sent', how: 'handle', says: /^con\.put\.sent: internal\n/,
      fails: ['con.conflict-412', 'con.delete.sent', 'con.put.refusals', 'con.put.sent', 'con.put.tag-forms', 'con.redirect.other-path', 'con.redirect.partition', 'con.refuse.no-backup',
        'con.refuse.other-item-or-tag', 'con.requests.declared'] },
    { flaw: 'reverse-listing', target: 'con.list.filter', how: 'own check', says: /^con\.list\.filter: the cards kept, in server order, the first of a repeated path:\n/,
      fails: ['con.home.cached', 'con.home.stale-rediscovered', 'con.list.etags', 'con.list.filter'] },
    { flaw: 'drop-list-etags', target: 'con.list.etags', how: 'own check', says: /^con\.list\.etags: strong, strengthened, absent:\n/,
      fails: ['con.home.cached', 'con.home.stale-rediscovered', 'con.list.etags', 'con.list.filter'] },
  ];
  for (const { flaw, target, fails, says, how } of CONTACTS_FLAWS) {
    it(`flaw "${flaw}" fails ${target} (${how}), for its pinned reason, and exactly the pinned cases`, async () => {
      const v = await conformanceVerdicts(contactsVariant(flaw), {});
      expect(failing(v)).toEqual([...fails].sort());
      const t = v.find((x) => x.name === target);
      expect(t?.status === 'fail' ? t.error : '').toMatch(says);
    }, 120_000);
  }

  /** The contacts cases that NO broken variant fails (sorted), whether as its target or as a side effect of another variant. */
  /** Each is shown able to fail by the refusing connector.
   *  - con.caps: the caps are the category schemas' (proved in test/unit/categories/contacts/interfaces.test.ts); the connector
   *    adds none, so no connector flaw moves it.
   *  (con.book.selection, the choice of the address book, is discovery's and no flaw targets it; it fails only as a side effect
   *  of `no-cache-write`. con.refuse.read-call, the core's checked-connector refusal of a write in a read call, fails only as a
   *  side effect of `ignore-cache`.) */
  const CONTACTS_UNTARGETED: readonly string[] = ['con.caps'];
  it('every variant targets a contacts case and has a pinned reason; the cases no variant fails are exactly the pinned list', () => {
    expect(CONTACTS_FLAWS.map((x) => x.flaw).sort()).toEqual([...new Set(CONTACTS_FLAWS.map((x) => x.flaw))].sort());
    for (const { target, says, fails } of CONTACTS_FLAWS) {
      expect(CONTACTS_CASE_IDS).toContain(target);
      expect(fails).toContain(target);
      expect(says.source.startsWith(`^${target.replace(/\./g, '\\.')}: `), target).toBe(true);
    }
    // D6a: with the declaration variant below, which fails con.errors.fields alone.
    const failedBySome = new Set([...CONTACTS_FLAWS.flatMap((x) => x.fails), 'con.errors.fields']);
    for (const id of failedBySome) expect(CONTACTS_CASE_IDS, id).toContain(id);
    expect(CONTACTS_CASE_IDS.filter((id) => !failedBySome.has(id))).toEqual(CONTACTS_UNTARGETED);
  });

  // D6a: the per-method error fields. The real icloud-contacts connector under a declaration that leaves out the entry of a
  // method it implements (book, whose errors name no field, so nothing the connector does changes) fails con.errors.fields,
  // and only it, for its pinned reason.
  it('a declaration without the errorFields entry of an implemented method fails con.errors.fields (own check), for its pinned reason, and only it', async () => {
    const base = icloudContactsConnector as AnyConnectorManifest;
    const spec = (base.decl as { readonly errorFields?: Readonly<Record<string, readonly string[]>> }).errorFields ?? {};
    const fields = Object.freeze(Object.fromEntries(Object.entries(spec).filter(([m]) => m !== 'book')));
    const decl = Object.freeze({ ...base.decl, errorFields: fields }) as ConnectorManifestDecl;
    const v = await conformanceVerdicts(Object.freeze({ decl, capabilities: base.capabilities, create: base.create }) as AnyConnectorManifest, {});
    expect(failing(v)).toEqual(['con.errors.fields']);
    const t = v.find((x) => x.name === 'con.errors.fields');
    expect(t?.status === 'fail' ? t.error : '').toMatch(/^con\.errors\.fields: book has no errorFields entry/);
  }, 120_000);

  it('every failure message names its contract sentence', async () => {
    const v = await conformanceVerdicts(contactsVariant('swallow-put-412'), {});
    const fail = v.find((x) => x.name === 'con.conflict-412');
    expect(fail?.status === 'fail' ? fail.error : '').toContain(`contract: ${CONTACTS_CONFORMANCE_CONTRACTS['con.conflict-412']}`);
  }, 120_000);
});
