// The `vcard-contact` body inspector and snapshot parser (GATEWAY-CONTRACTS C§5, C§8 provenance; SEC-46, SEC-113;
// D4c-contacts plan §3). CATEGORY code, pure: it imports contract types, core helpers and the unchanged vCard protocol
// modules only, never src/gateway/inspect.ts or the handles (src/gateway/inspect.ts registers it in INSPECTORS). The
// CardDAV declarations name it on `card-get` (snapshot.parse) and `card-put` (inspect).
//
// MINIMAL on purpose. A contact write sends nothing to anyone, and every later Pyramid reader of the card reads it with
// this same parser (VCardDoc, src/protocols/vcard/vcard.ts, which the category edits with), so a line hidden from this
// parser is hidden from every reader: there is no hidden-line machinery here (the calendar's exists because a
// scheduling server may act on a line its parser does not see). No group check either: the category refuses
// `contact_group` before any write.
//
// RULES on a `card-put` body, checked against the snapshot recorded in this call (its `parsed`, from parse below):
//  1. The body is valid UTF-8 and an editable card to VCardDoc (assertEditable: one BEGIN:VCARD first, one END:VCARD
//     last, VERSION 3.0, no unparseable line inside). Else refused `unparseable` (also without a well-formed snapshot).
//  2. Provenance (SEC-113): the lines named in PROVENANCE_MARKERS (any case, grouped or not) are byte-equal to the
//     snapshot's (raw text, folding and terminator included), in the same order and number. Else refused
//     `forbidden_field`. Harm prevented: a body that adds a marker would lift the add-only protection from a foreign card.
//  3. Add-only (SEC-46): when the snapshot is not gateway-created (isBridgeCreated), every snapshot EMAIL, TEL, URL, ADR
//     and IMPP line with a non-blank value, and every UID line, still occurs in the body as the same unfolded logical
//     line (group, name, parameters and value byte for byte; order not required; counted, so two equal lines need two).
//     Else refused `body_mismatch`. Harm prevented: a dropped or redirected contact point on a real person's card.
//  Log rules: the framework logs the verdict reason, so rule 2 logs `forbidden_field` (plan name provenance_changed)
//  and rule 3 `body_mismatch` (plan name protected_line_removed); with the inspector id the line is unambiguous. The
//  client sees internal{inspector_refused} for all three.
//
// WHY THIS IS ALWAYS TRUE OF THE OLD CODE'S UPDATES (src/contacts/service.ts and applyFields at 60195b3): on a foreign
// card applyFields only appends contact points before END:VCARD; it never removes, replaces or re-renders an existing
// EMAIL/TEL/URL/ADR/IMPP line, never touches UID, and never touches a provenance line (setSingle and remove act on other
// names and take only X-ABLabel/X-ABADR siblings). Untouched lines keep their raw text.
//
// STATED LIMIT: identity lines (FN, N, NICKNAME, ORG) are NOT checked here. The old code legitimately rewrites N and ORG
// on a foreign card (filling an empty N component, changing the department re-renders the whole line) and drops
// duplicate FN/NICKNAME lines behind an empty first one, so no byte rule holds for them; they are protected by the
// category's add-only code (protectIdentity) and its tests, not repeated here.
//
// COST. Linear in the body: VCardDoc.parse splits and unfolds in one pass (its per-line regular expressions are anchored);
// the marker and protected-line comparisons use one pass over the lines and one count map. A work meter (parse's second
// argument, check's third; the framework never passes one) adds one per loop step and is read only by the tests.
// No clock, no randomness, no state kept between calls.
import { freeze, hasOwn, isArray, mapGet, mapSet, newMap, setHas, utf8Decode } from '../../core/intrinsics';
import type { InspectedRequest, InspectionContext, InspectorRefusal, InspectorSpec, InspectorVerdict, Json } from '../../gateway/contract';
import { VCardDoc, type VLine } from '../../protocols/vcard/vcard';
import { isBridgeCreated, PROVENANCE_MARKERS } from '../../protocols/vcard/vcard-map';

/** A work meter: every loop step below adds one to `steps` (COST in the header). */
interface Meter { steps: number }

function meterOf(m: unknown): Meter {
  return m !== null && typeof m === 'object' && typeof (m as Meter).steps === 'number' ? m as Meter : { steps: 0 };
}

/** Contact-point property names (rule 3 keeps their non-blank lines). */
const CONTACT_POINTS: ReadonlySet<string> = new Set(['EMAIL', 'TEL', 'URL', 'ADR', 'IMPP']);
/** Upper-cased provenance names. */
const MARKERS: ReadonlySet<string> = new Set(PROVENANCE_MARKERS.map((n) => n.toUpperCase()));

const TERMINATOR_END = /(?:\r\n|\n|\r)$/;
const FOLD = /\r\n[ \t]|\n[ \t]|\r[ \t]/g;

/** A parsed line's unfolded logical text (VCardDoc's unfolding: a line end followed by one space or tab is removed). */
function logical(l: VLine): string {
  const raw = l.raw ?? '';
  return raw.replace(TERMINATOR_END, '').replace(FOLD, '');
}

/** True for a line rule 3 keeps: a contact point with a non-blank value, or any UID line. */
function isKept(l: VLine): boolean {
  const n = l.name.toUpperCase();
  return n === 'UID' || (setHas(CONTACT_POINTS, n) && l.value.trim().length > 0);
}

/** The snapshot summary rule 2 and rule 3 compare with. */
interface Summary {
  readonly provenance: boolean;
  readonly markers: readonly string[];
  readonly kept: readonly string[];
}

function summaryOf(doc: VCardDoc, m: Meter): Summary {
  const provenance = isBridgeCreated(doc);
  const markers: string[] = [];
  const kept: string[] = [];
  for (const l of doc.lines) {
    m.steps++;
    if (!l.ok) continue;
    if (setHas(MARKERS, l.name.toUpperCase())) markers.push(l.raw ?? '');
    else if (!provenance && isKept(l)) kept.push(logical(l));
  }
  return { provenance, markers, kept };
}

/** A recorded summary read back (own data only); null when it is not one. */
function summaryView(j: Json | null, m: Meter): Summary | null {
  if (j === null || typeof j !== 'object' || isArray(j)) return null;
  const o = j as { readonly [k: string]: Json };
  if (!hasOwn(o, 'provenance') || !hasOwn(o, 'markers') || !hasOwn(o, 'kept')) return null;
  const { provenance, markers, kept } = o;
  if (typeof provenance !== 'boolean' || !isArray(markers) || !isArray(kept)) return null;
  for (const x of [...markers as readonly Json[], ...kept as readonly Json[]]) {
    m.steps++;
    if (typeof x !== 'string') return null;
  }
  return { provenance, markers: markers as readonly string[], kept: kept as readonly string[] };
}

const refuse = (reason: InspectorRefusal): InspectorVerdict => freeze({ ok: false as const, reason });
const APPROVED: InspectorVerdict = freeze({ ok: true as const });

function checkBody(req: InspectedRequest, cx: InspectionContext, m: Meter): InspectorVerdict {
  const snap = summaryView(cx.snapshot, m);
  if (snap === null || req.body === null) return refuse('unparseable');
  let doc: VCardDoc;
  try {
    doc = VCardDoc.parse(utf8Decode(req.body, { fatal: true, ignoreBOM: false }));
    doc.assertEditable();
  } catch {
    return refuse('unparseable');
  }
  // Rule 2: provenance lines byte-equal, in order. Rule 3's count map is built in the same pass.
  const counts = newMap<string, number>();
  let i = 0;
  for (const l of doc.lines) {
    m.steps++;
    if (!l.ok) continue;
    if (setHas(MARKERS, l.name.toUpperCase())) {
      if (i >= snap.markers.length || snap.markers[i] !== l.raw) return refuse('forbidden_field');
      i++;
    } else if (!snap.provenance && isKept(l)) {
      const k = logical(l);
      mapSet(counts, k, (mapGet(counts, k) ?? 0) + 1);
    }
  }
  if (i !== snap.markers.length) return refuse('forbidden_field');
  if (snap.provenance) return APPROVED;
  // Rule 3: every kept snapshot line still occurs (counted).
  for (const k of snap.kept) {
    m.steps++;
    const n = mapGet(counts, k) ?? 0;
    if (n === 0) return refuse('body_mismatch');
    mapSet(counts, k, n - 1);
  }
  return APPROVED;
}

/**
 * id `vcard-contact`, format `vcard`, needsOutbound false.
 *  - parse(body): `{ provenance, markers, kept }` of a snapshot body, decoded as the egress decodes every response the
 *    old code read (invalid sequences replaced, a leading byte-order mark dropped) and read with VCardDoc: whether the
 *    card is gateway-created (isBridgeCreated), the raw text of its provenance lines in order, and (foreign cards only)
 *    the unfolded text of the lines rule 3 keeps. Read leniently (no editability check: a server's own card is never
 *    refused here). Null only on a failure. Never throws.
 *  - check(req, cx): rules 1-3 of the header, in that order. A refusal names only the reason. Never throws.
 */
export const vcardContactInspector: InspectorSpec = freeze({
  id: 'vcard-contact',
  format: 'vcard' as const,
  needsOutbound: false,
  parse(body: Uint8Array, meter?: unknown): Json | null {
    try {
      const m = meterOf(meter);
      const s = summaryOf(VCardDoc.parse(utf8Decode(body, { fatal: false, ignoreBOM: false })), m);
      return { provenance: s.provenance, markers: [...s.markers], kept: [...s.kept] };
    } catch {
      return null;
    }
  },
  check(req: InspectedRequest, cx: InspectionContext, meter?: unknown): InspectorVerdict {
    try {
      return checkBody(req, cx, meterOf(meter));
    } catch {
      return refuse('unparseable');
    }
  },
});
