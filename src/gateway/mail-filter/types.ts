// The mail filter's shared types and the signatures its modules implement. TYPES ONLY: nothing here exists at run time.
//
// THE THREE STATES OF THE SETTINGS VIEW. `SettingsView.mailFilter` (src/settings/doc.ts) is `MailFilterView | null`:
//  - null: no `mailFilter` section is stored (PANEL_SETTINGS=off keeps a stored filter: src/settings/store.ts). Nothing is
//    filtered, no runtime is built and an operation gets the checked connector itself;
//  - `{state:'ready', defaults, accounts, ai}`: the validated filter;
//  - `{state:'unreadable', cause}`: a filter is stored, or may be, and cannot be applied. `cause:'section'`: the stored
//    section or document cannot be read by this code (MAIL_FILTER_HINT). `cause:'settings'`: the settings store did not
//    answer (MAIL_FILTER_UNKNOWN_HINT). Every call that reads or names stored mail is refused, for every account.
// It REPLACES the rollback marker `SettingsView.mailFilterPresent`, which is GONE: what used to be
// `view.mailFilterPresent === true` is now `view.mailFilter?.state === 'unreadable'`, and a readable filter is applied, not
// refused. The former `mailFilterUnknown` of the tool layer is `cause === 'settings'`.
//
// WHERE THINGS LIVE. The settings types, the normalisation and the per-account lookup are src/settings/mail-filter-doc.ts;
// the filter core may import that module at run time (it is pure and imports no gateway code). Its functions used here:
//   normalizeFilterText, foldFilterText, canonicalDomain, canonicalAddr   the ONE normalisation, for rules and for mail
//   accountFilter(view | null, account)   'off' | 'on' (with the policy) | the unreadable view
//   policyFor, policyIsOff, policyAsksModel, mailFilterVersion, ruleDigest, CATEGORY_IDS, FOLDER_ROLE_WORDS
// The function types below name the module that exports the function (`export const decideFacts: DecideFacts = ...`, or a
// function declaration with that signature). A published signature changes only with the type owner's agreement.
import type {
  MailConnector, MailContainerDto, MailContainerRef, MailEnvelopeDto, MailRole,
} from '../../categories/mail/dto';
import type { ServiceContext } from '../../core/context';
import type { BridgeError } from '../../core/errors';
import type { Logger } from '../../core/log';
import type { BridgeStateApi } from '../../core/state';
import type { CategoryId, FilterAi, FilterRule, FrozenFilterPolicy, MailFilterView } from '../../settings/mail-filter-doc';
import type { Checked } from '../contract';

export type {
  AccountFilter, AiModel, CategoryId, FilterAi, FilterMode, FilterPolicy, FilterRule, FrozenFilterPolicy, MailFilterItems,
  MailFilterView, ReadyMailFilter, RuleEffect, RuleField, RuleKind, UnreadableMailFilter,
} from '../../settings/mail-filter-doc';

// =====================================================================================================================
// Facts (facts.ts builds them; rules.ts and categories.ts judge only these)

/** A parsed address in its compared form (canonicalAddr): the local part normalised, the domain as A-labels. */
export interface Addr { readonly local: string; readonly domain: string }
/** One folder or label a message is in, or a folder being listed or resolved. */
export interface FolderFact {
  /** The provider's full name, as `mail_list_folders` shows it (MailContainerDto.fullName; not normalised). */
  readonly path: string;
  /** The segments of `path` from the root (MailContainerDto.path): a path rule covers a folder's subfolders by segments. */
  readonly segments: readonly string[];
  readonly role: MailRole | null;
  readonly roleHints: readonly MailRole[];
  /** The roles and role hints of the folders above it in the listing (listingFactsOf); absent: none, or not known. */
  readonly within?: readonly MailRole[];
}
/** What the recognisers know of one message: only what a listing carries, so a search and a by-id read judge the same. */
export interface Facts {
  /** The parsed From addresses; a display name is never read as an address. An address that cannot be read is left out and
   *  its field is marked in `unreadable`. */
  readonly from: readonly Addr[];
  /** The From display names as decoded (categories and the model read them, rules never do). */
  readonly fromNames: readonly string[];
  readonly to: readonly Addr[];
  readonly cc: readonly Addr[];
  /** Set only when a field holds an address that could not be read (or more of them than are read, or a list the provider's
   *  answer cut): true for each such field. Every address and domain BLOCK rule that looks at the field then matches, because
   *  the unread address may be the blocked one; no allow rule matches on it. Categories do not use it (a stated limit). */
  readonly unreadable?: { readonly from: boolean; readonly to: boolean; readonly cc: boolean };
  /** Set only when the message's headers were missing or could not be parsed at all: the members above and the subject are
   *  then empty for want of an answer, and the message cannot be judged by them (enforce.ts leaves it undecided). */
  readonly headersUnread?: true;
  /** Decoded exactly as the presenter decodes it; '' when there is none. */
  readonly subject: string;
  /** IMAP: the mailbox; Graph: the parent folder; Gmail: every label. Empty when no folder rule needs them. */
  readonly folders: readonly FolderFact[];
  /** True only when the envelope carries as many containers as the DTO's cap allows, so some may have been cut: every folder
   *  block rule then matches and no folder allow rule does. A container the listing does not hold is another matter: it is
   *  left out of `folders` and matches no rule, because Gmail messages carry system labels that no listing shows. On every
   *  other connector a message has one container, its folder, and enforce.ts hides it when that folder is not listed and the
   *  policy needs to know it (needsKnownFolder). */
  readonly labelsTruncated: boolean;
  readonly receivedAt: string | null;
  /** The provider's short preview, HTML entities decoded, at most 300 characters; null when it was not read. */
  readonly preview: string | null;
}

// =====================================================================================================================
// Decisions and verdicts

/** What the rules and categories say, in this order: allow mode and no allow rule matches; the first matching block rule
 *  (its index in the policy); the first matching ticked category; else the model is needed, or the message is visible. */
export type FactsDecision =
  | { readonly kind: 'visible' }
  | { readonly kind: 'hidden'; readonly by: 'allow' }
  | { readonly kind: 'hidden'; readonly by: 'rule'; readonly index: number }
  | { readonly kind: 'hidden'; readonly by: 'category'; readonly category: CategoryId; readonly via: CategoryVia }
  | { readonly kind: 'needsModel' };
/** What matched a category: one of its words, or its sender domains. */
export type CategoryVia = 'words' | 'domain';

/** Why the model gave no answer (ClassifyResult 'failed'). */
export type ClassifyFailure = 'timeout' | 'busy' | 'quota' | 'model' | 'malformed' | 'binding_missing';
/** Why a message could not be judged. 'timeout' also stands for "too little time left to ask". */
export type FailReason = ClassifyFailure | 'budget' | 'circuit' | 'describe_missing';
/** The `reason` of a `mail_filter` log line. */
export type FilterLogReason = FailReason | 'section_unreadable' | 'cache_read_failed' | 'cache_write_failed';

/** The final word on one message. Hidden and undecided are both withheld. `category` and `score` only by 'ai', and `score`
 *  only when the model was just asked (a cached verdict has none); they are for the owner's test box, never for a tool. */
export type Verdict =
  | { readonly kind: 'visible' }
  | { readonly kind: 'hidden'; readonly by: 'allow' | 'rule' | 'category' | 'ai'; readonly category?: CategoryId | 'instruction_like'; readonly score?: number }
  | { readonly kind: 'undecided'; readonly reason: FailReason };

// ----- src/gateway/mail-filter/rules.ts (pure) -----

/** `decideFacts`: see FactsDecision. MONOTONE, which the settings' change classifier relies on: adding a block rule, a
 *  category or AI, widening a block rule's field from 'from' to 'any', or removing or narrowing an allow rule in allow mode
 *  never makes a message visible that was not. Allow rules have no effect in block mode; an allow-mode policy with no allow
 *  rule hides everything. */
export type DecideFacts = (policy: FrozenFilterPolicy, facts: Facts) => FactsDecision;
/** `ruleMatches`: one rule against the facts, its effect deciding how addresses and domains widen (FilterRule). */
export type RuleMatches = (rule: Readonly<FilterRule>, facts: Facts) => boolean;
/** `folderVisible`: whether a folder may be listed and resolved. False when a block folder rule covers it. In allow mode when
 *  EVERY allow rule is a folder rule (no allow rule at all included: then no folder is) only what those rules cover is
 *  visible; in any other mode the rest is. */
export type FolderVisible = (policy: FrozenFilterPolicy, folder: FolderFact) => boolean;
/** `needsFolderFacts`: whether the policy has a folder rule that can matter (a by-id read then lists the containers once). */
export type NeedsFolderFacts = (policy: FrozenFilterPolicy) => boolean;
/** `needsKnownFolder`: whether a message whose folder is not known must be hidden (a block folder rule, or allow mode with no
 *  allow rule but folder rules). */
export type NeedsKnownFolder = (policy: FrozenFilterPolicy) => boolean;
/** `needsPreview`: whether a category or the model reads the preview (the filter then asks for snippets). */
export type NeedsPreview = (policy: FrozenFilterPolicy) => boolean;

// ----- src/gateway/mail-filter/categories.ts (pure, frozen data) -----

/** One built-in category. `CATEGORIES: Readonly<Record<CategoryId, CategoryDef>>`; `CATEGORY_LIST_VERSION: number`. */
export interface CategoryDef {
  readonly id: CategoryId;
  readonly label: string;
  /** Shown to the owner. */
  readonly description: string;
  /** Words and phrases, in the subject-rule grammar (a final `*` is a prefix). */
  readonly words: readonly string[];
  /** Sender domains (each covers its subdomains) and public-suffix entries. */
  readonly domains: readonly string[];
  /** The model's fixed question about this category. */
  readonly question: string;
}
/** `categoryMatch`: what matched, or null. */
export type CategoryMatch = (id: CategoryId, facts: Facts) => CategoryVia | null;

// ----- src/gateway/mail-filter/facts.ts (pure) -----

/** `folderFactOf`. */
export type FolderFactOf = (container: MailContainerDto) => FolderFact;
/** `listingFactsOf`: the facts of every folder of one listing, by local, each with `within`. */
export type ListingFactsOf = (listing: readonly MailContainerDto[]) => Map<string, FolderFact>;
/** `factsOf`: `containers` maps a container local to its fact; a local it does not hold matches no block rule and no allow
 *  rule. Never throws: a header block that is missing or cannot be parsed gives empty facts marked `headersUnread`. */
export type FactsOf = (envelope: MailEnvelopeDto, containers: ReadonlyMap<string, FolderFact>) => Promise<Facts>;
/** `classifyInputOf`: the bounded model input (PLAN: name 80, subject 300, preview 300 characters, controls removed, NFC). */
export type ClassifyInputOf = (facts: Facts, categories: readonly CategoryId[]) => ClassifyInput;
/** `testFactsOf`: the facts of the owner's test box. `from` is a bare address or `Name <address>`; `text` is the preview. */
export type TestFactsOf = (input: { readonly from: string; readonly subject: string; readonly text: string }) => Facts;

// =====================================================================================================================
// The classifier

export interface ClassifyInput {
  /** `Name <address>`, or the bare address. */
  readonly from: string;
  readonly subject: string;
  readonly preview: string;
  /** The ticked categories, in CATEGORY_IDS order; at least one. */
  readonly categories: readonly CategoryId[];
}
export type ClassifyResult =
  /** `scores` holds exactly the asked categories; every number is from 0 to 1. */
  | { readonly kind: 'scores'; readonly scores: Readonly<Partial<Record<CategoryId, number>>>; readonly instructionLike: number }
  | { readonly kind: 'failed'; readonly reason: ClassifyFailure };
export interface MailClassifier {
  /** Model and prompt version (`clef-flash@v1`): part of the verdict key. */
  readonly id: string;
  /** One model call, bounded by its own timer and `deadlineAt` (epoch ms). Never throws and never retries. */
  classify(input: ClassifyInput, signal: { readonly deadlineAt: number }): Promise<ClassifyResult>;
}
/** The part of the Workers AI binding the classifier uses (src/core/env.ts `AI?`). */
export interface AiBinding { run(model: string, input: unknown, options?: unknown): Promise<unknown> }

// ----- src/gateway/mail-filter/classifier.ts (the only caller of AI.run) -----

/** `createClassifier`: null when the binding is absent (every message that needs the model is then undecided,
 *  `binding_missing`). */
export type CreateClassifier = (ai: AiBinding | undefined, model: FilterAi['model']) => MailClassifier | null;
/** `circuitReason`: 'circuit' while the isolate's circuit is open at `now` (epoch ms), else null. */
export type CircuitReason = (now: number) => 'circuit' | null;

// ----- src/gateway/mail-filter/verdicts.ts -----

/** What one tool call's model side needs (createModelJudge) and the test box's one call (testVerdict). */
export interface ModelJudgeOptions {
  readonly account: string;
  /** A policy that asks the model (policyAsksModel). */
  readonly policy: FrozenFilterPolicy;
  readonly ai: Readonly<FilterAi>;
  readonly runtime: MailFilterRuntime;
  readonly deadlineAt: number;
}
/**
 * The model's verdicts for one tool call: the verdict cache (read at most once, on the first judge), then the budget
 * (consumeQuotas on the mf-classify keys), then the classifier (at most 4 in flight and 100 per request, its accounts together, none
 * started with less than 10 s left). Everything it cannot answer is undecided. Never throws.
 */
export interface ModelJudge {
  /** One verdict per input, in order: 'visible', 'hidden' by 'ai', or 'undecided'. */
  judge(inputs: readonly ClassifyInput[]): Promise<readonly Verdict[]>;
  /** Why the model is KNOWN to be unavailable before any message is looked at (no binding, circuit open, budget spent),
   *  else null. A by-id call then answers "could not be checked" for missing ids too. */
  unavailable(): Promise<FailReason | null>;
  /** Once, at the end of the call: writes the cache row if verdicts were added, and adds `withheld` to the account's
   *  mf-withheld counter when it is above 0, and `unchecked` (those of them that could not be judged) to mf-unchecked. */
  finish(withheld: number, unchecked?: number): Promise<void>;
  readonly stats: { readonly asked: number; readonly cached: number; readonly failed: number; readonly reason: FilterLogReason | null };
}
/** `createModelJudge`. */
export type CreateModelJudge = (o: ModelJudgeOptions) => ModelJudge;
/** `countWithheld`: the same counter for a call whose policy never asks the model. Never throws. */
export type CountWithheld = (state: BridgeStateApi, account: string, withheld: number, unchecked?: number) => Promise<void>;
/** `modelVerdict` (pure): hidden when a ticked category scores at least `threshold` or `instructionLike` is at least 0.5. */
export type ModelVerdict = (result: ClassifyResult, categories: readonly CategoryId[], threshold: number) => Verdict;
/** `testVerdict`: the test box's one model call: charged to mf-classify (account and global) and mf-test@g (100 a day),
 *  no cache read or write; a hidden verdict carries its category and score. Never throws. */
export type TestVerdict = (o: ModelJudgeOptions, input: ClassifyInput) => Promise<Verdict>;
/** Today's counters (UTC day), for the panel. */
export interface FilterUsage {
  readonly classifiedGlobal: number;
  readonly tests: number;
  readonly accounts: Readonly<Record<string, { readonly classified: number; readonly withheld: number; readonly unchecked: number | null }>>;
}
/** `readFilterUsage`: consumeQuotas with amount 0, in batches; null when the store does not answer. */
export type ReadFilterUsage = (state: BridgeStateApi, accounts: readonly string[]) => Promise<FilterUsage | null>;

// =====================================================================================================================
// The enforcement point

/**
 * `AppDeps.mailFilter` for one /mcp request (built by src/mcp/handler.ts): null when SettingsView.mailFilter is null (then
 * nothing is built and no call is added); undefined only where nothing wired it, which outside tests is
 * `internal{reason:'mail_filter_unwired'}`.
 */
export interface MailFilterRuntime {
  readonly view: MailFilterView;
  /** The classifier of `view.ai.model`; null without the binding or with an unreadable view. */
  readonly classifier: MailClassifier | null;
  readonly state: BridgeStateApi;
  now(): number;
}
/** `ServiceContext.notes`: what the filter tells the fan-out. PER ACCOUNT, because every mail entry of one request shares one
 *  service context: a single counter would mark every source of a search over several accounts. */
export interface FilterNotes {
  /** Account id to the number of its messages left out because they could not be judged; no entry: none. */
  readonly undecided: Map<string, number>;
}
export type MailFilterConnectorId = 'icloud-mail' | 'imap' | 'graph-mail' | 'gmail-mail';
export interface FilterCallCtx {
  readonly account: string;
  readonly connector: MailFilterConnectorId;
  readonly runtime: MailFilterRuntime;
  readonly tool: string;
  /** Its deadline, its correlation id and its `notes`. */
  readonly sctx: ServiceContext;
  /** The request's logger (the `mail_filter` line, one per filtered call: counts and closed reasons only). */
  readonly log: Logger;
  /** Whether the containers of the connector's messages are labels, several to a message, some of them never listed (the
   *  declaration's capability `mail.containers.labels`). Absent or false: a message is in exactly one folder. */
  readonly labels?: boolean;
  /** The declaration's limits.requestsPerCall, which the connector's handles enforce (absent: no ceiling). */
  readonly requestsPerCall?: number | undefined;
}

// ----- src/gateway/mail-filter/enforce.ts -----

/** `withMailFilter`: the filtered connector, for an account whose filter is on (accountFilter 'on') or unreadable. */
export type WithMailFilter = (conn: Checked<MailConnector>, ctx: FilterCallCtx) => Checked<MailConnector>;
/** `mailConnectorFor`: the two call sites' function. The checked connector ITSELF when `runtime` is null or the account's
 *  filter is off; else withMailFilter. */
export type MailConnectorFor = (conn: Checked<MailConnector>, runtime: MailFilterRuntime | null | undefined, ctx: Omit<FilterCallCtx, 'runtime'>) => Checked<MailConnector>;

// ----- src/gateway/mail-filter/missing.ts (pure) -----

/** What the filter is asked about by id: the mode of the call and, for an original, the input field that named it. */
export type DescribeMode = 'get' | 'attachment' | 'original' | 'update' | 'thread';
export type OriginalField = 'replyToId' | 'forwardId';
/** Why `describe` found no message (the not-found members of MailDescribeDto, src/categories/mail/dto.ts). */
export interface DescribeMiss { readonly error: 'not_found' | 'stale_id'; readonly reason?: 'mailbox' }
/** `missingMessage`: exactly what the connector answers for a message that does not exist, in that mode. `miss` null: the
 *  message was found and is withheld, answered as absent (`not_found`). */
export type MissingMessage = (connector: MailFilterConnectorId, mode: DescribeMode, field: OriginalField | null, miss: DescribeMiss | null) => BridgeError;
/** `missingFolder`: exactly what the connector answers when that reference names no folder. */
export type MissingFolder = (connector: MailFilterConnectorId, ref: MailContainerRef) => BridgeError;
