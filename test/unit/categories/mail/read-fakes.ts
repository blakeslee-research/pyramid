// Test helpers for the mail read operations and the iCloud presenter: a scripted fake of the CHECKED mail connector (every
// result goes through the real DTO schema of the module's method table, so the operation sees a validated fresh copy, as
// the call context's wrapper gives it), a call context that records any use, and builders of model data from raw
// messages (the values the IMAP connector reads from the wire, converted with the IMAP client's functions).
import { MAIL_CONNECTOR_METHODS } from '../../../../src/categories/mail/module';
import type {
  MailConnector, MailContainerDto, MailEnvelopeDto, MailFetchedDto, MailFlagsDto, MailRole,
} from '../../../../src/categories/mail/dto';
import { LIMITS } from '../../../../src/core/limits';
import type { CallContext, Checked, MailCapability } from '../../../../src/gateway/contract';
import { internalDateToIso, toMailFlags } from '../../../../src/protocols/imap/client';
import { packMailboxLocal, packMessageLocal } from '../../../../src/protocols/imap/local-id';
import { bytes, headerFields, UV, type StoredMessage } from '../../mail/helpers';

export type ReadMethod = 'listContainers' | 'resolveContainer' | 'search' | 'fetchMessage';
/** One scripted answer: a value (parsed by the method's real output schema) or an error to throw. */
export type Reply = { readonly value: unknown } | { readonly throws: unknown };
export interface RecordedCall { readonly method: ReadMethod; readonly args: readonly unknown[] }

export interface FakeConnector {
  readonly connector: Checked<MailConnector>;
  /** Every call, in order, with a structured clone of its arguments taken when it was made. */
  readonly calls: RecordedCall[];
  /** Answers scripted but never asked for. */
  unused(): number;
}

/** A checked mail connector answering from `script` (per method, in order); an unscripted call fails the test. */
export function fakeConnector(script: Partial<Record<ReadMethod, Reply[]>>): FakeConnector {
  const calls: RecordedCall[] = [];
  const queues = new Map<ReadMethod, Reply[]>();
  for (const [m, replies] of Object.entries(script) as [ReadMethod, Reply[]][]) queues.set(m, [...replies]);
  const method = (name: ReadMethod) => async (...args: unknown[]): Promise<unknown> => {
    calls.push({ method: name, args: structuredClone(args) });
    const r = queues.get(name)?.shift();
    if (r === undefined) throw new Error(`unscripted call of ${name}`);
    if ('throws' in r) throw r.throws;
    return MAIL_CONNECTOR_METHODS[name].output.parse(r.value);
  };
  const connector = {
    listContainers: method('listContainers'),
    resolveContainer: method('resolveContainer'),
    search: method('search'),
    fetchMessage: method('fetchMessage'),
  } as unknown as Checked<MailConnector>;
  return { connector, calls, unused: () => [...queues.values()].reduce((n, q) => n + q.length, 0) };
}

/** A call context that answers nothing and records every property read or probe (the read operations use none). */
export function recordingContext(): { readonly ctx: CallContext<MailCapability>; readonly touched: (string | symbol)[] } {
  const touched: (string | symbol)[] = [];
  const ctx = new Proxy({}, {
    get: (_t, k) => { touched.push(k); return undefined; },
    has: (_t, k) => { touched.push(k); return false; },
    ownKeys: () => { touched.push('ownKeys'); return []; },
    getOwnPropertyDescriptor: (_t, k) => { touched.push(k); return undefined; },
  }) as CallContext<MailCapability>;
  return { ctx, touched };
}

// ---------------------------------------------------------------------------------------------------------------------
// Model data

export interface ContainerSpec {
  name: string;
  role?: MailRole | null;
  roleHints?: MailRole[];
  selectable?: boolean;
  messages?: number | null;
  unseen?: number | null;
}

/** A container DTO as the IMAP connector describes a listed folder (delimiter '/'). */
export function container(c: ContainerSpec): MailContainerDto {
  const path = c.name.split('/');
  return {
    local: packMailboxLocal(c.name)!,
    name: path[path.length - 1]!,
    fullName: c.name,
    path,
    kind: 'folder',
    role: c.role ?? null,
    roleHints: c.roleHints ?? [],
    selectable: c.selectable ?? true,
    messages: c.messages ?? null,
    unseen: c.unseen ?? null,
  } as MailContainerDto;
}

/** The default INTERNALDATE in the scripted listings (test/unit/mail/helpers.ts fetchSummaries). */
export const DEFAULT_INTERNAL_DATE = '10-Nov-2026 12:00:00 +0000';

/** The FLAGS list the IMAP client hands toMailFlags for a scripted `FLAGS (…)` value. */
export function flagList(flags: string | undefined): string[] {
  return (flags ?? '').split(' ').filter((f) => f.length > 0);
}

export function flagsDto(flags: string | undefined): MailFlagsDto {
  return toMailFlags(flagList(flags));
}

export interface EnvelopeOptions { mailbox?: string; uv?: number; snippet?: boolean; containerName?: string }

/**
 * The block-form envelope the IMAP connector builds from the listing FETCH of `m` (as the scripted server answers it):
 * the header block the server returns, INTERNALDATE through internalDateToIso, FLAGS through toMailFlags, RFC822.SIZE,
 * and the first snippetFetchBytes bytes when snippets were asked for.
 */
export function envelopeOf(m: StoredMessage, o: EnvelopeOptions = {}): MailEnvelopeDto {
  const raw = bytes(m.raw);
  const mailbox = o.mailbox ?? 'INBOX';
  return {
    local: packMessageLocal(mailbox, o.uv ?? UV, m.uid)!,
    containers: [packMailboxLocal(mailbox)!],
    containerName: o.containerName ?? mailbox,
    receivedAt: internalDateToIso(m.internalDate ?? DEFAULT_INTERNAL_DATE),
    flags: flagsDto(m.flags),
    sizeBytes: m.size ?? raw.byteLength,
    hasAttachments: null,
    snippet: o.snippet === true ? { kind: 'mime', bytes: raw.slice(0, LIMITS.snippetFetchBytes) } : null,
    headerBlock: headerFields(raw),
  } as MailEnvelopeDto;
}

/** The `get` fetch result for `m`: the whole message up to fullParseMaxBytes, else its first partialFetchBytes. */
export function fetchedGet(m: StoredMessage, o: EnvelopeOptions = {}): MailFetchedDto {
  const raw = bytes(m.raw);
  const size = m.size ?? raw.byteLength;
  const body = size <= LIMITS.fullParseMaxBytes ? raw : raw.slice(0, LIMITS.partialFetchBytes);
  return { mode: 'get', bytes: body, sizeBytes: size, envelope: envelopeOf(m, o) } as MailFetchedDto;
}

/** The `attachment` fetch result for a message of at most fullParseMaxBytes. */
export function fetchedAttachment(raw: string | Uint8Array, size?: number): MailFetchedDto {
  const b = bytes(raw);
  return { mode: 'attachment', bytes: b, sizeBytes: size ?? b.byteLength } as MailFetchedDto;
}

/** The real checked parse of a value, as the operation would receive it. */
export function checked<M extends ReadMethod>(method: M, v: unknown): Awaited<ReturnType<MailConnector[M]>> {
  return MAIL_CONNECTOR_METHODS[method].output.parse(v) as Awaited<ReturnType<MailConnector[M]>>;
}
