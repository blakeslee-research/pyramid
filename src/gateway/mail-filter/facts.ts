// From one envelope of the mail model to the facts the mail filter judges, and from the facts to the bounded text the model
// reads. A search result and a message described by id carry the same envelope, so both give the same facts.
//
// The subject and the display names are decoded by the functions the mail presenters use, so the filter judges what the agent
// would see: IMAP and Gmail header blocks by the presenters' parser (parseRawHeaderFields), Graph's decoded fields through
// the header hygiene of the Graph presenter. The preview is the provider's own: IMAP's first bytes through
// snippetFromPartial, Gmail's snippet with its HTML escaping undone, Graph's bodyPreview.
//
// ADDRESSES are only ever parsed addresses, and they are NOT the presenters' ones: a presenter leaves out what it does not
// accept (an underscore in a domain, a final dot, a quoted or long or non-ASCII local part, a Unicode domain, everything
// after the 200th recipient), and an address left out would pass every block rule. Here each address goes through
// canonicalAddr as the message states it, and a field with one that still cannot be read is marked `unreadable`, which
// every address and domain block rule on that field matches (rules.ts). A header block that is missing or cannot be parsed
// gives facts marked `headersUnread`: the message cannot be judged by its headers.
import type { MailContainerDto, MailEnvelopeDto, MailRole } from '../../categories/mail/dto';
import { sanitizeText, truncateChars } from '../../core/content';
import { PROVIDER_HEADER_MAX, unescapeHtmlText } from '../../protocols/mailrest/common';
import { HEADER_VALUE_MAX, safeDisplayName, sanitizeHeaderValue } from '../../protocols/mime/headers';
import { parseRawHeaderFields, snippetFromPartial } from '../../protocols/mime/parse';
import { canonicalAddr, CATEGORY_IDS, normalizeFilterText } from '../../settings/mail-filter-doc';
import type { Addr, CategoryId, ClassifyInput, Facts, FolderFact } from './types';

/** Characters of the preview kept in the facts and shown to the model. */
export const PREVIEW_MAX = 300;
/** Characters of the subject shown to the model (the rules and categories read the whole subject). */
export const MODEL_SUBJECT_MAX = 300;
/** Characters of the sender's name, and of the address, shown to the model. */
export const MODEL_NAME_MAX = 80;
export const MODEL_ADDRESS_MAX = 254;
/** The longest sender text: a name, ` <`, an address, `>`. */
export const MODEL_FROM_MAX = MODEL_NAME_MAX + MODEL_ADDRESS_MAX + 3;

/** The most containers one envelope lists (src/categories/mail/dto.ts MAIL_DTO_CAPS.envelopeContainers; a test ties the two):
 *  an envelope with that many may have had more. */
export const ENVELOPE_CONTAINERS_CAP = 50;
/** Addresses read per field, so that a crafted header of megabytes costs a bounded time; a field with more is `unreadable`. */
export const MAX_FACT_ADDRESSES = 2_000;

// ---------------------------------------------------------------------------------------------
// Facts

export function folderFactOf(container: MailContainerDto): FolderFact {
  return { path: container.fullName, segments: [...container.path], role: container.role, roleHints: [...container.roleHints] };
}

/** One segment of the folder tree: the roles of the folder there (none when no listed folder is), and what is below it. */
interface TreeNode { roles: readonly MailRole[]; readonly below: Map<string, TreeNode> }

/**
 * The facts of a whole listing, by the containers' locals, each with the roles held by the folders above it (`within`). A
 * folder is above another when its segments are the start of the other's, so a label, which is one segment, has none.
 */
export function listingFactsOf(listing: readonly MailContainerDto[]): Map<string, FolderFact> {
  const root: TreeNode = { roles: [], below: new Map() };
  for (const x of listing) {
    let node = root;
    for (const s of x.path) {
      let next = node.below.get(s);
      if (next === undefined) {
        next = { roles: [], below: new Map() };
        node.below.set(s, next);
      }
      node = next;
    }
    node.roles = [...node.roles, ...(x.role === null ? [] : [x.role]), ...x.roleHints];
  }
  const out = new Map<string, FolderFact>();
  for (const x of listing) {
    const within = new Set<MailRole>();
    let node = root;
    for (const s of x.path) {
      for (const r of node.roles) within.add(r);
      node = node.below.get(s)!;
    }
    out.set(x.local, { ...folderFactOf(x), ...(within.size > 0 ? { within: [...within] } : {}) });
  }
  return out;
}

interface RawAddress { readonly name: string | null; readonly address: string }

/** An address as a message states it, in its compared form: without a `mailto:` (which the presenters drop too), and a quoted
 *  local part as the text it stands for (`"alice"@` is `alice@`). Null when it cannot be read. */
function addrOf(raw: string): Addr | null {
  const s = raw.trim().replace(/^mailto:/i, '');
  const at = s.lastIndexOf('@');
  if (at < 1) return null;
  const local = s.slice(0, at).trim();
  const quoted = /^"(.*)"$/s.exec(local);
  return canonicalAddr(`${quoted === null ? local : quoted[1]!.replace(/\\(.)/gs, '$1')}${s.slice(at)}`);
}

/** The addresses of one field, and whether it holds one that cannot be read. An entry with no address in it at all (a bare
 *  name, `undisclosed-recipients`, an empty `<>`) hides none, so it does not count; one that only spells an address where a
 *  name belongs does. */
function readAddresses(list: readonly RawAddress[]): { readonly addrs: Addr[]; readonly unreadable: boolean } {
  const addrs: Addr[] = [];
  let unreadable = list.length > MAX_FACT_ADDRESSES;
  for (const x of list.slice(0, MAX_FACT_ADDRESSES)) {
    const a = addrOf(x.address);
    if (a !== null) addrs.push(a);
    else if (x.address.trim() !== '' || normalizeFilterText(x.name ?? '').includes('@')) unreadable = true;
  }
  return { addrs, unreadable };
}

type FieldFlags = NonNullable<Facts['unreadable']>;
/** The address members of the facts; `cut`: the fields whose list the provider's answer may have cut. */
function addressFacts(f: { readonly from: readonly RawAddress[]; readonly to: readonly RawAddress[]; readonly cc: readonly RawAddress[] }, cut: FieldFlags): Pick<Facts, 'from' | 'fromNames' | 'to' | 'cc' | 'unreadable'> {
  const [from, to, cc] = [readAddresses(f.from), readAddresses(f.to), readAddresses(f.cc)];
  const unreadable: FieldFlags = { from: from.unreadable || cut.from, to: to.unreadable || cut.to, cc: cc.unreadable || cut.cc };
  return {
    from: from.addrs, fromNames: namesOf(f.from), to: to.addrs, cc: cc.addrs,
    ...(unreadable.from || unreadable.to || unreadable.cc ? { unreadable } : {}),
  };
}

const NOT_CUT: FieldFlags = { from: false, to: false, cc: false };
/** The address fields of a Gmail header block that were cut: a value of exactly the length it is cut to (headerBlock,
 *  src/protocols/mailrest/gmail.ts). An IMAP block has folded lines, never one that long unless the sender wrote it so. */
function cutFields(block: Uint8Array): FieldFlags {
  if (block.byteLength < PROVIDER_HEADER_MAX) return NOT_CUT;
  const cut = { ...NOT_CUT };
  for (const line of new TextDecoder().decode(block).split('\r\n')) {
    const field = /^(from|to|cc): /i.exec(line);
    if (field !== null && line.length - field[0].length === PROVIDER_HEADER_MAX) cut[field[1]!.toLowerCase() as keyof FieldFlags] = true;
  }
  return cut;
}

function namesOf(list: readonly RawAddress[]): string[] {
  return list.map((x) => safeDisplayName(x.name)).filter((n): n is string => n !== null);
}

const oneLine = (s: string): string => sanitizeText(s).replace(/\s+/g, ' ').trim();

async function previewOf(e: MailEnvelopeDto): Promise<string | null> {
  if (e.snippet === null) return null;
  if (e.snippet.kind === 'mime') return (await snippetFromPartial(e.snippet.bytes, PREVIEW_MAX))?.text ?? null;
  // Gmail (a header block and a text snippet) escapes its snippet as HTML; Graph (decoded headers) sends plain text.
  const text = 'headerBlock' in e ? unescapeHtmlText(e.snippet.text) : e.snippet.text;
  return truncateChars(oneLine(text), PREVIEW_MAX).text;
}

/**
 * The facts of one envelope. `containers` maps a container's local to its fact; a local it does not hold is left out, so it
 * matches no folder rule (enforce.ts hides a message in such a container where a folder rule could have been about it, except
 * with labels). A header block that is missing or cannot be parsed gives empty facts marked `headersUnread`.
 */
export async function factsOf(envelope: MailEnvelopeDto, containers: ReadonlyMap<string, FolderFact>): Promise<Facts> {
  const folders = envelope.containers.map((c) => containers.get(c)).filter((f): f is FolderFact => f !== undefined);
  const common = {
    folders, labelsTruncated: envelope.containers.length >= ENVELOPE_CONTAINERS_CAP, receivedAt: envelope.receivedAt, preview: await previewOf(envelope),
  };
  if ('headersDecoded' in envelope) {
    const subject = truncateChars(sanitizeText(sanitizeHeaderValue(envelope.subject ?? '')), HEADER_VALUE_MAX).text;
    return { ...addressFacts(envelope.addresses, NOT_CUT), subject, ...common };
  }
  const h = envelope.headerBlock === null ? null : await parseRawHeaderFields(envelope.headerBlock);
  if (envelope.headerBlock === null || h === null) return { from: [], fromNames: [], to: [], cc: [], headersUnread: true, subject: '', ...common };
  return { ...addressFacts(h, cutFields(envelope.headerBlock)), subject: h.subject.text, ...common };
}

/** The facts of the owner's test box: `from` is a bare address or `Name <address>`, `text` stands for the preview. */
export function testFactsOf(input: { readonly from: string; readonly subject: string; readonly text: string }): Facts {
  const typed = sanitizeHeaderValue(input.from);
  const angle = /^([^<>]*)<([^<>]*)>$/.exec(typed);
  const from: RawAddress[] = [angle === null
    ? { name: null, address: typed.includes(' ') ? '' : typed }   // `Name a@b.example` without brackets is no address
    : { name: angle[1]!.trim().replace(/^"(.*)"$/, '$1'), address: angle[2]! }];
  const preview = truncateChars(oneLine(input.text), PREVIEW_MAX).text;
  return {
    from: readAddresses(from).addrs, fromNames: namesOf(from), to: [], cc: [],
    subject: truncateChars(sanitizeText(sanitizeHeaderValue(input.subject)), HEADER_VALUE_MAX).text,
    folders: [], labelsTruncated: false, receivedAt: null, preview: preview === '' ? null : preview,
  };
}

// ---------------------------------------------------------------------------------------------
// The model's input

const BREAKS_RE = /[\p{Cc}\p{Zl}\p{Zp}]+/gu;
const HIDDEN_RE = /[\p{Cf}\p{Cs}]/gu;

/** A text as the model may read it: controls and line separators become one space, format characters (zero-width and
 *  bidirectional ones included) and lone surrogates are removed, NFC, cut to `max` characters. Nothing else is changed. */
export function modelText(s: string, max: number): string {
  return truncateChars(s.replace(BREAKS_RE, ' ').replace(HIDDEN_RE, '').normalize('NFC').trim(), max).text;
}

/** The sender as the model reads it; '' when the message states one that could not be read (its text is never sent). */
function senderOf(facts: Facts): string {
  const first = facts.from[0];
  if (first === undefined && facts.unreadable?.from === true) return '';
  const name = modelText(facts.fromNames[0] ?? '', MODEL_NAME_MAX);
  if (first === undefined) return name;
  const address = modelText(`${first.local}@${first.domain}`, MODEL_ADDRESS_MAX);
  return name === '' ? address : `${name} <${address}>`;
}

/** What the model reads of a message (at most about 940 characters), and the ticked categories in their fixed order. */
export function classifyInputOf(facts: Facts, categories: readonly CategoryId[]): ClassifyInput {
  return {
    from: senderOf(facts),
    subject: modelText(facts.subject, MODEL_SUBJECT_MAX),
    preview: modelText(facts.preview ?? '', PREVIEW_MAX),
    categories: CATEGORY_IDS.filter((c) => categories.includes(c)),
  };
}
