// Gateway contract types for P4b (GATEWAY-CONTRACTS C§1 primitives; the C§4 IMAP session, account descriptor and cache
// types). Types only: this module has no runtime code and imports nothing, so core, categories and connectors can all
// depend on it. Route specs, the HTTP handle, inspectors and manifests (C§3, C§5, the rest of C§4) arrive with the first
// REST connectors in D4c-mail and are deliberately absent here.
//
// Amendments to C§4 made in P4b (GATEWAY-P4b plan §4(c), §9 item 6; to be folded into the design documents):
//  1. `ImapReadSession.usable`: true while the connection can still carry a command (today's `ImapClient.usable`).
//  2. `ImapReadSession.hasCapability(name)`: a synchronous check against the capabilities cached at login
//     (today's `ImapClient.hasCapability`); `capability()` stays and never sends a command.
//  3. `ImapMoveResult.newUids` is plain data, `[source uid, destination uid]` pairs, never a Map, so a result can cross a
//     later RPC boundary. The P4b handle converts today's `ImapClient.move` Map inside the handle.
// The P4b session handle also differs from C§4 in what it leaves to the session helpers: `folders`/`resolveFolder`
// stay on today's session object (src/mail/session.ts) until P4c, so they are not part of the handle types below.

// ---------------------------------------------------------------------------------------------------------------------
// C§1 Conventions and shared primitives

export type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
/** /^[a-z][a-z0-9-]{1,30}$/ (no '.', so global ids parse). */
export type AccountId = string;
/** /^[a-z][a-z0-9-]{0,23}$/, declared in config. */
export type Tag = string;
export type OpClass = 'read' | 'write' | 'send';
export type Targeting = 'fanout' | 'byId' | 'account';
export type LocalId = string & { readonly __local: unique symbol };
/** 'YYYY-MM-DDTHH:MM:SSZ' (timed, UTC) | 'YYYY-MM-DD' (all-day). */
export type RecurrenceId = string;
/** Shared per call. */
export interface Counter { take(n: number): boolean; readonly remaining: number }
export interface SourceLabel { readonly account: AccountId; readonly tags: readonly Tag[] }
/** Every agent-visible item; set by the core only (SEC-88). */
export type Sourced<T> = T & SourceLabel;

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The account descriptor a connector receives (no label and no tags: a connector needs neither)

export interface AccountDescriptor {
  readonly id: AccountId;
  readonly address: string | null;
  readonly selfAddresses: readonly string[];
  readonly timeZone: string;
}

// ---------------------------------------------------------------------------------------------------------------------
// C§4 IMAP: the core runs circuit, login quota, lease, TLS and login (D§6.4); a connector only sees a session handle.

export type ImapSessionKind = 'read' | 'write';
export type ImapStoreFlag = '\\Seen' | '\\Flagged';
export type ImapAppendFlag = '\\Seen' | '\\Draft';

export interface ImapHandle {
  <T>(kind: 'read', fn: (s: ImapReadSession) => Promise<T>): Promise<T>;
  <T>(kind: 'write', fn: (s: ImapWriteSession) => Promise<T>): Promise<T>;
}
export type ImapSessionHandle = ImapReadSession | ImapWriteSession;

/** A read session: no command that changes the mailbox can be named (and the client refuses one, SEC-100). */
export interface ImapReadSession {
  /** Uppercase atoms, as cached after login; never sends a command. */
  capability(): Promise<readonly string[]>;
  /** Amendment 2: synchronous, against the capabilities cached after login. */
  hasCapability(name: string): boolean;
  /** Amendment 1: whether the connection can still carry a command. */
  readonly usable: boolean;
  status(mailbox: string): Promise<ImapMailboxStatus>;
  /** A mismatching UIDVALIDITY → stale_id. */
  examine(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;
  /** In the examined (or selected) mailbox; newest first. */
  search(c: ImapSearchCriteria, limit: number): Promise<ImapSearchResult>;
  fetchSummaries(uids: readonly number[], o?: { snippetBytes?: number }): Promise<readonly ImapSummary[]>;
  fetchSize(uid: number): Promise<number | null>;
  /** null: the message no longer exists. */
  fetchBody(uid: number, o?: { partialBytes?: number }): Promise<Uint8Array | null>;
}

export interface ImapWriteSession extends ImapReadSession {
  select(mailbox: string, o?: { expectUidValidity?: number }): Promise<ImapSelected>;
  storeFlags(uids: readonly number[], op: '+' | '-', flags: readonly ImapStoreFlag[]): Promise<void>;
  /** MOVE, else the UIDPLUS COPY fallback (UID EXPUNGE of exactly the copied UIDs, SEC-21). */
  move(uids: readonly number[], dest: string): Promise<ImapMoveResult>;
  append(mailbox: string, message: Uint8Array, flags: readonly ImapAppendFlag[]): Promise<ImapAppended | null>;
}

export interface ImapFolder { readonly name: string; readonly delimiter: string | null; readonly flags: readonly string[] }
export interface ImapSelected {
  readonly name: string; readonly mode: 'examine' | 'select'; readonly uidValidity: number; readonly exists: number | null;
}
export interface ImapMailboxStatus { readonly messages: number | null; readonly unseen: number | null; readonly uidValidity: number | null }
/** Today's SearchCriteria (src/protocols/imap/commands.ts). */
export interface ImapSearchCriteria {
  /** YYYY-MM-DD, SINCE inclusive, BEFORE exclusive. */
  readonly since?: string; readonly before?: string;
  readonly from?: string; readonly to?: string; readonly subject?: string; readonly text?: string;
  readonly unseen?: boolean; readonly flagged?: boolean; readonly uidBelow?: number;
}
/** Newest first. */
export interface ImapSearchResult { readonly uids: readonly number[]; readonly more: boolean; readonly total: number }
export interface ImapSummary {
  readonly uid: number; readonly flags: readonly string[] | null; readonly size: number | null;
  /** ISO instant. */
  readonly internalDate: string | null;
  /** FROM TO CC SUBJECT DATE MESSAGE-ID CONTENT-TYPE fields. */
  readonly header: Uint8Array | null;
  readonly snippet: Uint8Array | null;
}
/** Amendment 3: today's MoveResult with the Map made plain data. */
export interface ImapMoveResult {
  readonly method: 'move' | 'copy'; readonly uidValidity: number | null;
  /** [source uid, destination uid]. */
  readonly newUids: readonly (readonly [number, number])[];
}
export interface ImapAppended { readonly uidValidity: number; readonly uid: number }

// ---------------------------------------------------------------------------------------------------------------------
// C§4 The per-account DO cache (namespaced through storageKeyFor; the `icloud` account keeps today's bare keys)

export interface CacheHandle {
  /** key /^[a-z0-9:_-]{1,64}$/. */
  get(key: string): Promise<Json | null>;
  /** ≤ 64 KiB serialized, ttl 1..86 400. */
  put(key: string, value: Json, ttlSec: number): Promise<void>;
  delete(key: string): Promise<void>;
}
