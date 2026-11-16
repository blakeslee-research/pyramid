// The `ics-participants` body inspector and snapshot parser (GATEWAY-CONTRACTS C§5, C§23.6; SEC-86).
// CATEGORY code, pure: it imports contract types, core helpers and the unchanged iCalendar protocol modules only, never
// src/gateway/inspect.ts or the handles (src/gateway/inspect.ts registers it in INSPECTORS; the category's hooks list it
// too). The CalDAV declarations name it on `event-get` (snapshot.parse), `event-create` and `event-put` (inspect).
//
// A calendar server sends mail on the owner's behalf when it receives an event with participants (invitations, updates,
// cancellations, replies), so this is the last check on who an outgoing calendar write can reach. The connector that
// produced the body is untrusted; the decision it is checked against was recorded by the category from the gate.
//
// HOW A BODY IS READ (and why no participant the server acts on can be invisible here)
//  - The participant set is what the project's own parser sees: ical.js through parseIcs (src/protocols/ical/
//    recurrence.ts, which the old service used on every snapshot) and participantKey (src/protocols/ical/ical-map.ts, which
//    assertParticipants used). So the set is exactly the one the old code computed and the category's `allowed` holds.
//  - On an OUTGOING body (check), an independent strict scanner (scanBody below) reads the same text by the RFC 5545
//    grammar and the two readings must agree: the same component tree (each component's name and parent, in document
//    order) and, component by component, the same ORGANIZER/ATTENDEE lines in the same order (name, value, PARTSTAT).
//    Anything ical.js reads leniently (an END that names another component, a property name with a space, a BEGIN with
//    parameters, a duplicated parameter, a malformed quoted value, an unbalanced component, a grouped participant) makes
//    them disagree, and the body is refused. ical.js's serialization of a typed event always satisfies this grammar; what
//    typed text or a server's own event can carry through an edit and the scanner refuses is listed under STRICTER THAN
//    THE OLD CODE.
//  - HIDDEN LINES. A reader that splits lines at a character other than LF (a bare CR, VT, FF, the separators
//    U+001C-U+001E, NEL, U+2028 or U+2029: a "hidden break") reads what follows it as a new line, where ical.js reads more
//    of the same value. The scanner refuses a logical line that holds either of two hidden lines (hiddenIn states both
//    tests exactly): a hidden BEGIN, whatever follows it, and a hidden participant line (ORGANIZER or ATTENDEE) whose text
//    names someone a server could reach (an `@`, or a mail, URN, URL, telephone or SIP scheme, anywhere in its value; or a
//    value that begins with a path). Anything else after a hidden break is text: `End: 10:00`, `END:VALARM`, `Begin 9am`,
//    `Beginning: now`, `Organizer: Jane`.
//    PLAIN AND FOLD READING (hiddenLine). Such a reader may unfold first and split afterwards: then a hidden break and a
//    space after it are a line end and a blank, and it reads the logical line as it is (the plain reading). Or it may
//    split first and unfold afterwards, as many line-based readers do: then a hidden break followed by a space or a tab
//    continues the line before it, so `ATT` + break + space + `ENDEE:mailto:x@y` is one ATTENDEE line, and `BE` + break +
//    space + `GIN:VALARM` one BEGIN. So both tests also read the FOLD READING (foldReading): the line with every fold run
//    removed, a fold run being a run of blanks that holds a hidden break followed by a space or a tab, or that touches a
//    real fold (a reader that drops an empty line before unfolding joins `ATT` + break + CRLF + space + `ENDEE`). The
//    whole run is removed, so a reader that also drops blank lines, or trims the end of each line, before it unfolds is
//    read too. Where a removed run held a hidden break the fold reading keeps a SEAM, at which a hidden line also starts:
//    a reader that unfolds after one kind of break may split at another (it treats one as a line end and another as a
//    fold), so a hidden line can begin at a break that joins the rest of the text, as in `x` + U+2028 + space + `ATT` +
//    CR + space + `ENDEE:mailto:x@y` for a reader that unfolds CR but not U+2028. A seam counts like a hidden break in a
//    participant line's parameters (kept strict, LIMITS). No reader of that kind (each kind of break read as text, as a
//    line end, or as a line end that a following space or tab continues, in either order) reads a hidden BEGIN, or a
//    hidden participant line with an address, that the plain or the fold reading does not show, except where a second
//    kind of break stays text inside the address (LIMITS).
//    Why a hidden BEGIN is refused whatever its value: some readers open a component for ANY BEGIN value and let an END
//    close whatever is open (Python's icalendar library does both), so `begin: the meeting at ten` in a visible alarm's
//    text would keep that alarm open past its own END, and the event's attendees after it, with a hidden ACTION:EMAIL in
//    the alarm, would become an email alarm's recipients (a hidden `BEGIN:VALARM` before them would open one outright).
//    Why a hidden END alone is not: with no hidden BEGIN under either reading, every component any such reader opens was
//    opened by a visible BEGIN both readers checked, so at every line its stack of open components is a subsequence of
//    the checked stack, whether its END closes the innermost component, closes down to the one it names, or is ignored
//    when it names none that is open. So each line lands in its own component or in an ANCESTOR of it: never in an alarm,
//    never in another event, never under another organizer; and a participant line, which the stray rule allows only
//    directly in a VEVENT of the VCALENDAR, lands there or in the VCALENDAR. What a hidden END can do is move lines OUT:
//    the lines after it, up to its component's visible END, land in an ancestor (LIMITS below). The test that tries one
//    or two hidden ENDs in every pair of text properties is a sample of this argument, not its proof.
//  - Property names must be ASCII (a server that case-folds Unicode could read a lookalike name as ATTENDEE). Folded
//    lines are unfolded exactly as RFC 5545 says (CRLF or LF followed by one space or tab), which is what every server
//    must do to read any long property.
//  - A snapshot body (parse) is server data: it is read with ical.js alone, as leniently as the old code read it, so a
//    response is never refused because the server's own copy is untidy. Participants outside a direct VEVENT do not count
//    there (collectParticipants' semantics); the outgoing body is the one held to the strict rules.
//  - Addresses compare as the gate compares them: participantKey (normalizeAddress, src/core/address.ts: trim, one leading
//    `mailto:` in any case, ASCII only, lower case; anything else is the distinct `invalid:` form, never equal to a valid
//    address). Percent-escapes are not decoded: `a%40b@c` is its own address, as it is to the gate and the allowlist.
//  - Not read here: addresses in parameters (EMAIL, SENT-BY, DELEGATED-TO, DELEGATED-FROM, MEMBER) of the lines both
//    readers see. Scheduling messages go to ORGANIZER and ATTENDEE values (RFC 6638 §3.2); a delegate the server should
//    invite appears as an ATTENDEE. (On a hidden participant line an `@` in a parameter is refused, see above.)
//
// STRICTER THAN THE OLD CODE (assertParticipants passed these bodies; each is refused with the closed reason named):
//  - unparseable: a hidden BEGIN or a hidden participant line that carries an address (in the plain or the fold reading);
//    a line that carries more than MAX_LINE_PARAMETERS parameters as the iCalendar library counts them (libraryParameters;
//    COST below); a property name outside [A-Za-z0-9_.-] (a non-ASCII character, a space, an empty name); an ORGANIZER or
//    ATTENDEE with a group prefix (`x.ATTENDEE`, which ical.js reads as another property); a BEGIN or END with a group
//    prefix or parameters, or naming a component outside [A-Za-z0-9_-]; participant parameters outside participantTail's
//    grammar; a value or PARTSTAT that ical.js decodes to other text than the scanner reads (a backslash escape in a
//    PARTSTAT, or in the value of a VALUE=TEXT participant).
//  - (parse, not a refusal) a snapshot body with a line over MAX_LINE_PARAMETERS parses to null, so a response to such
//    an event is refused body_mismatch when its own body is under the cap (unparseable when it is not).
//  - participant_mismatch: an ORGANIZER or ATTENDEE in a VEVENT that is not a direct child of the VCALENDAR (the old stray
//    rule exempted every component named VEVENT, at any depth).
//  - forbidden_field: a VALARM with any ACTION property whose value is EMAIL, also where it is not the alarm's first ACTION
//    (the old stripping read the first one only) or carries a group prefix.
//
// LIMITS (documented): addresses in parameters of the lines both readers see are not read (above); in mode `respond` only
// the participants and their statuses are compared, so a response may change anything else; statuses are compared per
// role over all the VEVENTs together, so a co-invitee's status can move between occurrences. For a reader that splits
// lines at hidden breaks:
//  - a hidden END can close an event early, so that its lines after the hidden END (an ORGANIZER among them) land in the
//    VCALENDAR while its ATTENDEE lines before it stay; that reader then sees an event with attendees and no organizer,
//    which RFC 6638 (3.1) treats as no scheduling object (a conforming server sends nothing; a server that made the
//    calendar's owner the organizer of such an event would invite the attendees left in it). A hidden END before the
//    participants can also make it read an update in which the organizer AND the attendees have left the event: a
//    scheduling server would then send cancellations to people who were already attendees. Nobody new is reached.
//  - a hidden ACTION:EMAIL is not refused: `BEGIN:VALARM`, `ACTION:DISPLAY`, `TRIGGER:-PT5M`, `DESCRIPTION:Reminder` +
//    CR + `ACTION:EMAIL`, `END:VALARM` passes in both modes, and so does a hidden END that lifts a visible `ACTION:EMAIL`
//    line out of a nested X- component into its VALARM. Only a stored event written by someone else can have this shape
//    (the gateway's own alarms carry fixed text, and typed fields only reach VEVENT properties); the alarm has no
//    recipients of its own (visible alarm participants are refused by the stray rule, hidden ones with an address by the
//    address test); harm needs a server that both splits at the break and executes an EMAIL alarm without an ATTENDEE.
//    Refusing a hidden `Action: email ...` line would refuse ordinary typed notes.
//  - a hidden participant line is read only up to the next hidden break that remains in the reading, so an address split
//    by a second hidden break of another kind (one that reader keeps as text) passes. The realistic reader for it is a
//    client that receives the event through an XML transport (where a bare CR or U+2028 can change on the way); harm
//    needs that client to save the event again.
//  - a principal's path is recognised only where its value begins (after blanks and opening marks), not after a word or
//    a list separator (`Attendee: Jane, /123/principal/` passes), and only as an absolute path (`ATTENDEE:../principals/x/`
//    passes); a name is read only from the name class, so a group prefix with another character passes (`x/y.ATTENDEE:`,
//    `X Y.BEGIN:VALARM`, a non-ASCII letter before `.BEGIN`); schemes outside the list pass; and only the letter i has
//    look-alikes here (U+0130, U+0131): other characters a Unicode case mapping turns into ASCII letters (U+017F to S,
//    U+212A to k, the ligatures U+FB00-U+FB06) are not read as letters.
//  - the fold reading takes a space or a tab after a break as the continuation, as RFC 5545 does; a reader that also
//    continues a line after another blank (a no-break space) is not read.
//  - kept strict on purpose: a hidden break or a seam inside the parameters of a hidden participant line counts as an
//    address (`Attendee; see list below` + break + `Bob` is refused); the scheme words are found anywhere in the value,
//    so a hidden `Attendee:` line whose text holds `hotel:` or `gossip:` is refused; and the fold reading removes whole
//    runs of blanks, so `ATT` + break + two spaces + `ENDEE:` + an address is refused though a reader that removes one
//    space reads `ATT ENDEE`.
//
// COST. The inspector's own steps are linear in the length of the body: one pass splits and unfolds the lines; the
// hidden-line tests look only at the positions after a hidden break or at a seam and pass each character a bounded
// number of times, in the plain and in the fold reading (built only for a line that may hold a fold run);
// the parameter count passes each character of a line at most twice per design set; the jCal tree and the scanner's
// components are walked with explicit stacks, so depth costs memory, not call stack (ical.js's own parser keeps an
// explicit stack too, so a tree of any depth the 8 MiB body bound allows is read); the two readings are compared
// component by component without sorting; the participant set keeps, per VEVENT, a map from each participant to the
// statuses it carries. The iCalendar library's parse is NOT linear: its parameter loop searches the rest of the line for
// the value's `:` once per parameter, so a line with n parameters costs it about n times the line's length (the square
// of n for short parameters). So both entry points count every line's parameters as the library would
// (libraryParameters) BEFORE calling it, and a body with a line over MAX_LINE_PARAMETERS is never shown to it (parse
// answers null, check refuses unparseable): a body it is shown costs it at most MAX_LINE_PARAMETERS times the body's
// length in those searches, plus linear work. A work meter (parse's second argument, check's third; the framework never
// passes one) adds one per loop step and is read only by the tests, which pin with it that the work grows linearly with
// the body.
//
// Time zones: the inspector runs OUTSIDE the time-zone wrapper (withZones) of src/protocols/ical/recurrence.ts, so it must
// not touch the iCalendar library's time-zone service or its caches. It parses to raw jCal (strings, no ICAL.Time is ever
// built), reads property values and parameters only, and never expands a recurrence. No clock, no randomness, no state
// kept between calls (every regular expression below is non-global and non-sticky).
import { normalizeAddress } from '../../core/address';
import { freeze, hasOwn, isArray, keys, mapGet, mapSet, newMap, newSet, nullObject, regExpTest, setAdd, setHas, utf8Decode } from '../../core/intrinsics';
import type { InspectedRequest, InspectionContext, InspectorRefusal, InspectorSpec, InspectorVerdict, Json, OutboundDecision } from '../../gateway/contract';
import { participantKey } from '../../protocols/ical/ical-map';
import { parseIcs } from '../../protocols/ical/recurrence';

// ---------------------------------------------------------------------------------------------------------------------
// One reading of a body

/** A work meter: every loop step below adds one to `steps`; nothing here reads it (COST in the header). */
interface Meter { steps: number }

/** The meter the tests pass, or a fresh one that is dropped (the framework passes none). */
function meterOf(m: unknown): Meter {
  return m !== null && typeof m === 'object' ? (m as Meter) : { steps: 0 };
}

type Role = 'organizer' | 'attendee';

/** One ORGANIZER or ATTENDEE property. */
interface PLine {
  /** The component it belongs to: that component's index in document order (the VCALENDAR is 0). */
  readonly comp: number;
  readonly role: Role;
  /** The raw property value (jCal value; for the scanner, the text after the parameters). */
  readonly value: string;
  /** The PARTSTAT parameter as written (RFC 6868 decoded), or null. */
  readonly partstat: string | null;
  /** True when the property belongs directly to a VEVENT that is a direct child of the VCALENDAR. */
  readonly direct: boolean;
  /** Index of that VEVENT among the VCALENDAR's direct VEVENTs (document order), or -1. */
  readonly vevent: number;
}

interface Reading {
  /** The participant lines, by component in document order, and in document order within a component. */
  readonly lines: readonly PLine[];
  /** Per component, in document order: the index of its parent (-1 for the VCALENDAR) and its lower-case name. */
  readonly parents: readonly number[];
  readonly names: readonly string[];
  /** A VALARM carries an ACTION whose value is EMAIL (trimmed, any case). */
  readonly emailAlarm: boolean;
  /** Number of direct VEVENTs of the VCALENDAR. */
  readonly vevents: number;
}

const ASCII_ONLY = /^[\x00-\x7f]*$/;

/** ASCII-only upper case (a non-ASCII string is returned unchanged, so no Unicode case mapping can make two differ-
 *  ent strings equal). */
function asciiUpper(s: string): string {
  return regExpTest(ASCII_ONLY, s) ? s.toUpperCase() : s;
}

function isEmailAction(v: string): boolean {
  return asciiUpper(v.trim()) === 'EMAIL';
}

/** The comparison key of a participant value (the gate's normalization; see the header). */
function keyOf(raw: string): string {
  return participantKey(raw);
}

/** A participant's status for comparison: PARTSTAT trimmed and in ASCII upper case, or null when absent. */
function statusOf(partstat: string | null): string | null {
  return partstat === null ? null : asciiUpper(partstat.trim());
}

// ---------------------------------------------------------------------------------------------------------------------
// The real parser's reading (ical.js through parseIcs, walked as raw jCal)

/** jCal of `text`, or null when the old code's parser refuses it (not exactly one VCALENDAR, or a parse error). */
function jcalOf(text: string): unknown[] | null {
  try {
    const root = parseIcs(text);
    const j: unknown = root.jCal;
    return isArray(j) ? j : null;
  } catch {
    return null;
  }
}

/** A component still to visit: the jCal value, its parent's index, its index among the direct VEVENTs or -1. */
interface Pending { readonly c: unknown; readonly parent: number; readonly vevent: number }

/** The participant lines of a jCal tree, in document order of components and properties. The tree is walked with an
 *  explicit stack (pre-order, children in document order), so its depth costs memory, not call stack. */
function readJcal(root: unknown[], m: Meter): Reading {
  const lines: PLine[] = [];
  const parents: number[] = [];
  const names: string[] = [];
  let emailAlarm = false;
  let vevents = 0;
  const todo: Pending[] = [{ c: root, parent: -1, vevent: -1 }];
  while (todo.length > 0) {
    m.steps++;
    const { c, parent, vevent } = todo.pop()!;
    const index = names.length;
    const name = isArray(c) && typeof c[0] === 'string' ? c[0] : '';
    names.push(name);
    parents.push(parent);
    if (!isArray(c)) continue;
    const props: unknown = c[1];
    const comps: unknown = c[2];
    if (isArray(props)) {
      for (const p of props as unknown[]) {
        m.steps++;
        if (!isArray(p)) continue;
        const pname = p[0];
        if (name === 'valarm' && pname === 'action') {
          for (let i = 3; i < p.length; i++) {
            m.steps++;
            if (typeof p[i] === 'string' && isEmailAction(p[i] as string)) emailAlarm = true;
          }
        }
        if (pname !== 'organizer' && pname !== 'attendee') continue;
        const params: unknown = p[1];
        let partstat: string | null = null;
        if (params !== null && typeof params === 'object' && hasOwn(params, 'partstat')) {
          const v = (params as Record<string, unknown>).partstat;
          partstat = typeof v === 'string' ? v : String(v);
        }
        const raw: unknown = p.length > 3 ? p[3] : '';
        const value = p.length > 4 ? `\u0000multi:${String(raw)}` : typeof raw === 'string' ? raw : String(raw ?? '');
        lines.push({ comp: index, role: pname as Role, value, partstat, direct: vevent >= 0, vevent });
      }
    }
    if (isArray(comps)) {
      const list = comps as unknown[];
      // The VCALENDAR's direct VEVENTs are numbered in document order; the children are pushed last to first, so they
      // are visited first to last.
      let k = 0;
      if (parent === -1) {
        for (const sub of list) {
          m.steps++;
          if (isArray(sub) && sub[0] === 'vevent') k++;
        }
        vevents += k;
      }
      for (let i = list.length - 1; i >= 0; i--) {
        m.steps++;
        const sub = list[i];
        const direct = parent === -1 && isArray(sub) && sub[0] === 'vevent';
        todo.push({ c: sub, parent: index, vevent: direct ? --k : -1 });
      }
    }
  }
  return { lines, parents, names, emailAlarm, vevents };
}

// ---------------------------------------------------------------------------------------------------------------------
// Hidden lines (outgoing bodies only)

/** A hidden break: a bare CR, VT, FF, U+001C-U+001E, NEL, U+2028 or U+2029 (written as code points: no raw control
 *  character in this file). */
function isHiddenBreak(c: number): boolean {
  return c === 0x0d || c === 0x0b || c === 0x0c || (c >= 0x1c && c <= 0x1e) || c === 0x85 || c === 0x2028 || c === 0x2029;
}

/** What a lenient reader may trim before a name, around a delimiter or before a value: every ASCII control character and
 *  the space, NEL, the no-break and other Unicode spaces, the zero-width space, U+2028, U+2029 and the byte-order mark (a
 *  superset of what the trim functions of common languages remove; every hidden break is one). */
function isBlank(c: number): boolean {
  return c <= 0x20 || c === 0x85 || c === 0xa0 || c === 0x1680 || c === 0x180e || (c >= 0x2000 && c <= 0x200b)
    || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
}

/** A character a lenient reader may take into a property name or its group prefixes: ASCII letters, digits, `-`, `_`,
 *  `.`, the dotless i (U+0131), which upper-cases to I, and the dotted capital I (U+0130), which a case-insensitive
 *  comparison in some runtimes reads as I (Java's equalsIgnoreCase; a Turkish lower-casing). */
function isNameChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x5f || c === 0x2e
    || c === 0x131 || c === 0x130;
}

/** True when `s` holds `word` (lower-case ASCII) at `at`: ASCII letters in any case, the dotless i (U+0131) and the
 *  dotted capital I (U+0130) matching i. */
function wordAt(s: string, at: number, word: string, m: Meter): boolean {
  if (at < 0 || at + word.length > s.length) return false;
  for (let i = 0; i < word.length; i++) {
    m.steps++;
    let c = s.charCodeAt(at + i);
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    else if (c === 0x131 || c === 0x130) c = 0x69;
    if (c !== word.charCodeAt(i)) return false;
  }
  return true;
}

/** The words that name a calendar user a server can reach, wherever they stand in a hidden participant line's value:
 *  mail, a principal's URN or URL, a telephone or SIP address (matched by wordAt). */
const SCHEME_WORDS: readonly string[] = freeze(['mailto:', 'urn:', 'http:', 'https:', 'tel:', 'sip:', 'sips:']);

/** hiddenIn's answers: no hidden break seen; hidden breaks, none followed by a space or a tab; such a break seen (the
 *  start of a possible fold run); a refused hidden line. */
const CLEAN = 0;
const BREAKS_ONLY = 1;
const FOLD_PAIRS = 2;
const REFUSED = 3;

/** No seams (the plain reading). */
const NO_SEAMS: readonly number[] = freeze([] as number[]);

/**
 * True when the logical line `line` holds a hidden line that is refused, under either of two readings (the header says
 * why both). `folds` are the places in `line` where the RFC 5545 unfolding that made it removed a line break and its
 * space or tab (ascending), or null when it was one physical line.
 *  - The plain reading: `line` itself, without seams. It is what a reader sees that unfolds first and then splits at
 *    hidden breaks.
 *  - The fold reading (foldReading): `line` with every fold run removed, and a seam where each removed run held a
 *    hidden break. It is what a reader sees that splits at hidden breaks first and then unfolds (a break followed by a
 *    space or a tab continues the line before it), also one that drops empty or blank lines, or trims the end of each
 *    line, before it unfolds; and, through the seams, one that unfolds after some kinds of break and before others.
 *    Built only when the line holds a fold run (the plain reading saw a hidden break followed by a space or a tab, or the
 *    line was folded and holds a hidden break).
 */
function hiddenLine(line: string, folds: readonly number[] | null, m: Meter): boolean {
  const plain = hiddenIn(line, NO_SEAMS, m);
  if (plain === REFUSED) return true;
  if (plain === CLEAN || (plain === BREAKS_ONLY && folds === null)) return false;
  const f = foldReading(line, folds, m);
  return f !== null && hiddenIn(f.text, f.seams, m) === REFUSED;
}

/**
 * The fold reading of `line`, or null when it equals the plain one. A run is a maximal sequence of consecutive blanks
 * (isBlank; every hidden break is one). A FOLD RUN is a run that holds a hidden break immediately followed by a space
 * (U+0020) or a tab (U+0009), or that a real fold touches (one of `folds` lies inside it or at either of its ends). The
 * fold reading is `line` with every fold run removed; its seams are the positions, in that text, where a removed fold run
 * held a hidden break. One pass; each character is passed twice at most.
 */
function foldReading(line: string, folds: readonly number[] | null, m: Meter): { text: string; seams: number[] } | null {
  const n = line.length;
  const parts: string[] = [];
  const seams: number[] = [];
  /** The start of the text not yet copied, and the length of what was copied. */
  let from = 0;
  let length = 0;
  let f = 0;
  for (let i = 0; i < n;) {
    m.steps++;
    if (!isBlank(line.charCodeAt(i))) {
      i++;
      continue;
    }
    const a = i;
    let hidden = false;
    let pair = false;
    while (i < n) {
      const c = line.charCodeAt(i);
      if (!isBlank(c)) break;
      m.steps++;
      if (isHiddenBreak(c)) {
        hidden = true;
        const d = line.charCodeAt(i + 1);
        if (d === 0x20 || d === 0x09) pair = true;
      }
      i++;
    }
    while (folds !== null && f < folds.length && folds[f]! < a) {
      m.steps++;
      f++;
    }
    if (!pair && !(folds !== null && f < folds.length && folds[f]! <= i)) continue;
    parts.push(line.slice(from, a));
    length += a - from;
    from = i;
    if (hidden) seams.push(length);
  }
  if (parts.length === 0) return null;
  parts.push(line.slice(from));
  return { text: parts.join(''), seams };
}

/** One pass of hiddenIn: what its tests have learnt so far (every position in it only moves forward). */
interface Scan {
  /** The first seam not yet behind the parameter test (an index into the seams). */
  seam: number;
  /** The current name run (isNameChar characters from a start): its end, and its last `.` or -1. */
  runEnd: number;
  runDot: number;
  /** The name start last tested in that run, the run's delimiter position (after its blanks; -1 until read) and its
   *  address answer (null until read): every start inside one run shares the run's end, so these too. */
  lastName: number;
  delim: number;
  address: boolean | null;
  /** [clearFrom, clearTo): a value span read to its next hidden break (or the end) without an `@` or a scheme word. */
  clearFrom: number;
  clearTo: number;
}

/**
 * The hidden-line tests on one reading `t` with its `seams` (ascending positions; none for the plain reading). A hidden
 * line starts at every hidden break, after the blanks that follow it (isBlank, further breaks included), and at every
 * seam. What follows is read as a NAME: the run of isNameChar characters there, the name being what follows the run's
 * last `.` (so group prefixes are allowed), compared by wordAt (ASCII letters in any case, U+0130 and U+0131 counting as
 * i); then optional blanks; then a delimiter. Refused:
 *  1. a hidden BEGIN: the name is BEGIN and the delimiter is `:` or `;`, whatever follows (`begin: the meeting at ten`,
 *     `x.BEGIN;X=1:VALARM`); or
 *  2. a hidden participant line that carries an address: the name is ORGANIZER or ATTENDEE, the delimiter (at `d`) is
 *     `;` or `:`, and carriesAddress(t, d).
 * Not refused: anything else, a hidden END included (the header says what one can and cannot do). Answers REFUSED, else
 * FOLD_PAIRS when `t` holds a hidden break followed by a space or a tab, else BREAKS_ONLY when it holds a hidden break,
 * else CLEAN. Linear: the scan passes each character once; a name run is read once, however many starts (seams) lie
 * inside it, and its delimiter and address test run once; the parameter test stops at the first hidden break or seam; a
 * value span read without finding an address is not read again.
 */
function hiddenIn(t: string, seams: readonly number[], m: Meter): number {
  const n = t.length;
  const sc: Scan = { seam: 0, runEnd: -1, runDot: -1, lastName: -1, delim: -1, address: null, clearFrom: 0, clearTo: 0 };
  let next = 0;
  let saw = CLEAN;
  let i = 0;
  while (i < n) {
    m.steps++;
    while (next < seams.length && seams[next]! < i) {
      m.steps++;
      next++;
    }
    if (next < seams.length && seams[next] === i) {
      next++;
      if (refusedHiddenLine(t, i, seams, sc, m)) return REFUSED;
    }
    if (!isHiddenBreak(t.charCodeAt(i))) {
      i++;
      continue;
    }
    if (saw === CLEAN) saw = BREAKS_ONLY;
    // The break and the blanks after it; a hidden break among them followed by a space or a tab begins a fold run.
    let j = i;
    for (;;) {
      if (isHiddenBreak(t.charCodeAt(j))) {
        const d = t.charCodeAt(j + 1);
        if (d === 0x20 || d === 0x09) saw = FOLD_PAIRS;
      }
      j++;
      if (j >= n || !isBlank(t.charCodeAt(j))) break;
      m.steps++;
    }
    if (j < n && refusedHiddenLine(t, j, seams, sc, m)) return REFUSED;
    i = j;
  }
  return saw;
}

/** At `at` (a hidden line's first character): a hidden BEGIN, or a participant name, its delimiter and an address
 *  (hiddenIn, 1 and 2). */
function refusedHiddenLine(t: string, at: number, seams: readonly number[], sc: Scan, m: Meter): boolean {
  const n = t.length;
  if (at >= sc.runEnd) {
    let k = at;
    let dot = -1;
    while (k < n && isNameChar(t.charCodeAt(k))) {
      m.steps++;
      if (t.charCodeAt(k) === 0x2e) dot = k;
      k++;
    }
    sc.runEnd = k;
    sc.runDot = dot;
    sc.lastName = -1;
    sc.delim = -1;
    sc.address = null;
  }
  const name = sc.runDot >= at ? sc.runDot + 1 : at;
  if (name === sc.lastName) return false;
  sc.lastName = name;
  const len = sc.runEnd - name;
  const begin = len === 5 && wordAt(t, name, 'begin', m);
  if (!begin && !(len === 8 && wordAt(t, name, 'attendee', m)) && !(len === 9 && wordAt(t, name, 'organizer', m))) return false;
  if (sc.delim < 0) {
    let k = sc.runEnd;
    while (k < n && isBlank(t.charCodeAt(k))) {
      m.steps++;
      k++;
    }
    sc.delim = k;
  }
  const c = t.charCodeAt(sc.delim);
  if (c !== 0x3b && c !== 0x3a) return false;
  if (begin) return true;
  if (sc.address === null) sc.address = carriesAddress(t, sc.delim, seams, sc, m);
  return sc.address;
}

/**
 * The address test for the participant line whose delimiter (the `;` or `:` after its name) is at `d`. The line
 * carries an address when
 *  a. the delimiter is `;` and its parameters (to the first `:` outside double quotes, or to the end of the line) hold a
 *     hidden break, a seam (at a position after `d`, up to and including that `:` or the end), an `@` or `mailto:`; or
 *  b. its value, read from just after the first `:` after the name (where a reader that ignores quotes starts it), with
 *     blanks (hidden breaks included) skipped at its start, up to the next hidden break or the end of the line (a seam
 *     does not end it), holds an `@` or one of SCHEME_WORDS anywhere (`"mailto:a@b.example"`, `Jane, a@b.example`,
 *     `Jane (a@b.example)`, `<urn:uuid:...>`, `<https://.../principal/>`, `tel:+15550100`, `sip:a.example`); or
 *  c. that value, or the value read from just after the first `:` outside double quotes, begins with `/` (a principal's
 *     path) after blanks and any of the opening marks `"`, `'`, `<` and `(` (pathFirst).
 */
function carriesAddress(line: string, d: number, seams: readonly number[], sc: Scan, m: Meter): boolean {
  const n = line.length;
  /** The first `:` after the name (where a reader that ignores quotes starts the value), or -1. */
  let first = -1;
  /** The `:` outside double quotes that starts the value, or n when there is none. */
  let colon = d;
  if (line.charCodeAt(d) === 0x3b) {
    while (sc.seam < seams.length && seams[sc.seam]! <= d) {
      m.steps++;
      sc.seam++;
    }
    /** The first seam after the delimiter (n + 1: none). */
    const seam = sc.seam < seams.length ? seams[sc.seam]! : n + 1;
    let quoted = false;
    for (colon = d + 1; colon < n; colon++) {
      m.steps++;
      if (colon === seam) return true;
      const c = line.charCodeAt(colon);
      if (isHiddenBreak(c) || c === 0x40) return true;
      if ((c === 0x6d || c === 0x4d) && wordAt(line, colon, 'mailto:', m)) return true;
      if (c === 0x22) {
        quoted = !quoted;
      } else if (c === 0x3a) {
        if (first < 0) first = colon;
        if (!quoted) break;
      }
    }
    if (colon === n && seam === n) return true;
  } else {
    first = d;
  }
  if (first < 0) return false;
  return valueAddress(line, first + 1, sc, m) || (colon < n && colon !== first && pathFirst(line, colon + 1, m));
}

/** carriesAddress b and c for the value at `v`: blanks skipped, it begins with a path, or it holds before the next
 *  hidden break an `@` or one of SCHEME_WORDS. One pass up to that break, never twice over one span (Scan). */
function valueAddress(line: string, v: number, sc: Scan, m: Meter): boolean {
  const n = line.length;
  let s = v;
  while (s < n && isBlank(line.charCodeAt(s))) {
    m.steps++;
    s++;
  }
  if (pathFirst(line, s, m)) return true;
  if (s >= sc.clearFrom && s < sc.clearTo) return false;
  let t = s;
  for (; t < n; t++) {
    m.steps++;
    const c = line.charCodeAt(t);
    if (isHiddenBreak(c)) break;
    if (c === 0x40) return true;
    // A scheme word starts with m, u, h, t or s (in either case).
    const lower = c | 0x20;
    if (lower === 0x6d || lower === 0x75 || lower === 0x68 || lower === 0x74 || lower === 0x73) {
      for (const w of SCHEME_WORDS) if (w.charCodeAt(0) === lower && wordAt(line, t, w, m)) return true;
    }
  }
  sc.clearFrom = s;
  sc.clearTo = t;
  return false;
}

/** At `v`, after blanks and any of the opening marks `"`, `'`, `<` and `(`, the next character is `/`. */
function pathFirst(line: string, v: number, m: Meter): boolean {
  const n = line.length;
  let s = v;
  while (s < n) {
    const c = line.charCodeAt(s);
    if (!isBlank(c) && c !== 0x22 && c !== 0x27 && c !== 0x3c && c !== 0x28) break;
    m.steps++;
    s++;
  }
  return s < n && line.charCodeAt(s) === 0x2f;
}

// ---------------------------------------------------------------------------------------------------------------------
// The parameter cap (both entry points: no line over it is ever shown to the iCalendar library)

/**
 * The most parameters one logical line may carry, counted as the iCalendar library counts them (libraryParameters). The
 * library's parameter loop searches the rest of the line for the value's `:` once per parameter, so a line with n
 * parameters costs it about n times the line's length; under this cap any body it is shown costs it at most
 * MAX_LINE_PARAMETERS times the body's length in those searches (COST in the header). 100 is generous: the events of
 * this repository's fixtures, recordings and corpora carry at most 5 on a line (an invitation's ATTENDEE with CN,
 * CUTYPE, PARTSTAT, ROLE and RSVP), and the common producers about ten (an attendee's CN, CUTYPE, ROLE, PARTSTAT, RSVP,
 * EMAIL, SCHEDULE-STATUS, X-NUM-GUESTS and the like; a structured location's six).
 */
const MAX_LINE_PARAMETERS = 100;

/** The parameter names whose quoted values the library's loop joins across `","`: those of its iCalendar design set,
 *  and that of its vCard design sets, which it switches to for the rest of a parse inside a VCARD component (a line is
 *  counted with both, and the larger count is capped). */
const ICAL_JOINED: readonly string[] = freeze(['member', 'delegated-to', 'delegated-from']);
const VCARD_JOINED: readonly string[] = freeze(['type']);

/**
 * How many parameters the iCalendar library reads on the logical line `line`: the iterations of its parameter loop
 * (ICAL.parse._parseParameters in ical.js 2.2.1), with `joined` the names whose quoted values it joins, counted up to
 * `cap + 1` by the library's own steps, with searches that only move forward:
 *  - none unless the line's first `;` comes before its first `:` (or it has no `:`); the loop starts at that `;`;
 *  - each parameter: the next `=` after the resume point (none: the loop ends); a name that is empty (that `=` right
 *    after the parameter's `;`, or before it) ends the parse (the library throws); a value that begins with `"` runs to
 *    the next `"` (none: the library throws) and, for a name in `joined` (ASCII letters in any case), on across each
 *    `","` that follows to the next `"`; then, from the value's start (unquoted) or its closing quote (quoted), the next
 *    `;` or `:`, whichever comes first: a `;` starts another parameter (resuming after that `;`, or after the closing
 *    quote), anything else ends the loop.
 * Each character is passed at most twice.
 */
function libraryParameters(line: string, joined: readonly string[], cap: number, m: Meter): number {
  const n = line.length;
  let semi = 0;
  for (; semi < n; semi++) {
    m.steps++;
    const c = line.charCodeAt(semi);
    if (c === 0x3a) return 0;
    if (c === 0x3b) break;
  }
  if (semi >= n) return 0;
  let count = 0;
  /** The `;` before the current parameter's name. */
  let last = semi;
  /** The search for the next `=` starts after this position. */
  let resume = semi;
  for (;;) {
    let eq = resume + 1;
    while (eq < n && line.charCodeAt(eq) !== 0x3d) {
      m.steps++;
      eq++;
    }
    if (eq >= n) return count;
    count++;
    if (count > cap || eq <= last + 1) return count;
    let end = eq + 1;
    const quoted = line.charCodeAt(end) === 0x22;
    if (quoted) {
      end = eq + 2;
      while (end < n && line.charCodeAt(end) !== 0x22) {
        m.steps++;
        end++;
      }
      if (end < n && joinedName(line, last + 1, eq, joined)) {
        while (end + 2 < n && line.charCodeAt(end + 1) === 0x2c && line.charCodeAt(end + 2) === 0x22) {
          end += 3;
          while (end < n && line.charCodeAt(end) !== 0x22) {
            m.steps++;
            end++;
          }
        }
      }
      if (end >= n) return count;
    }
    let t = end;
    while (t < n) {
      m.steps++;
      const c = line.charCodeAt(t);
      if (c === 0x3b || c === 0x3a) break;
      t++;
    }
    if (t >= n || line.charCodeAt(t) === 0x3a) return count;
    last = t;
    resume = quoted ? end : t;
  }
}

/** line[a..b) is one of `names` (lower-case ASCII) once lower-cased, as the library compares it (a name of another
 *  length never lower-cases into one of them: the one lower-casing that changes a length, U+0130's, adds U+0307). */
function joinedName(line: string, a: number, b: number, names: readonly string[]): boolean {
  for (const w of names) if (b - a === w.length && line.slice(a, b).toLowerCase() === w) return true;
  return false;
}

/** The logical line `line` carries more than MAX_LINE_PARAMETERS parameters under either design set. */
function overParameterCap(line: string, m: Meter): boolean {
  if (libraryParameters(line, ICAL_JOINED, MAX_LINE_PARAMETERS, m) > MAX_LINE_PARAMETERS) return true;
  // The design sets differ only in the names whose values they join, which matters only on a line that holds `","`.
  return line.indexOf('","') >= 0 && libraryParameters(line, VCARD_JOINED, MAX_LINE_PARAMETERS, m) > MAX_LINE_PARAMETERS;
}

/** `text` has a logical line over the cap, its lines split as the library splits them: at LF, a CR right before it
 *  dropped, a line that begins with a space or a tab joined to the one before without that character. Refuses nothing
 *  else; holds one logical line at a time. */
function bodyOverParameterCap(text: string, m: Meter): boolean {
  const n = text.length;
  let pieces: string[] | null = null;
  for (let start = 0; start <= n;) {
    m.steps++;
    const lf = text.indexOf('\n', start);
    const stop = lf < 0 ? n : lf;
    const l = text.slice(start, lf > start && text.charCodeAt(lf - 1) === 0x0d ? lf - 1 : stop);
    const c = l.charCodeAt(0);
    if (pieces !== null && (c === 0x20 || c === 0x09)) {
      pieces.push(l.slice(1));
    } else {
      if (pieces !== null && overParameterCap(pieces.join(''), m)) return true;
      pieces = [l];
    }
    if (lf < 0) break;
    start = lf + 1;
  }
  return pieces !== null && overParameterCap(pieces.join(''), m);
}

// ---------------------------------------------------------------------------------------------------------------------
// The strict scanner (outgoing bodies only)

/** Property names: ASCII letters, digits, `-`, `_`, and `.` (a group prefix). */
const PROP_NAME = /^[A-Za-z0-9_.-]+$/;
/** Component names after BEGIN: / END:. */
const COMP_NAME = /^[A-Za-z0-9_-]+$/;
const PARAM_NAME_CHAR = /^[A-Za-z0-9_-]$/;
const UNQUOTED_STOP = '";:,';

/** RFC 6868 decoding, as ical.js does it: ^' → ", ^n → LF, ^^ → ^ (any other ^ is kept). */
function rfc6868(s: string, m: Meter): string {
  if (s.indexOf('^') < 0) return s;
  const out: string[] = [];
  let from = 0;
  for (let i = 0; i < s.length; i++) {
    m.steps++;
    if (s[i] !== '^') continue;
    const nx = s[i + 1];
    if (nx !== "'" && nx !== 'n' && nx !== '^') continue;
    out.push(s.slice(from, i), nx === "'" ? '"' : nx === 'n' ? '\n' : '^');
    i++;
    from = i + 1;
  }
  out.push(s.slice(from));
  return out.join('');
}

/** The parameters and value of a participant line after its name (at `from`, a `;` or `:`), by the RFC 5545 grammar.
 *  null for anything else: a parameter name outside the token set, a missing `=`, an unterminated or misplaced quote, a
 *  duplicated parameter, a PARTSTAT with more than one value. */
function participantTail(line: string, from: number, m: Meter): { value: string; partstat: string | null } | null {
  let i = from;
  const seen = newSet<string>();
  let partstat: string | null = null;
  while (line[i] === ';') {
    m.steps++;
    i++;
    const start = i;
    while (i < line.length && regExpTest(PARAM_NAME_CHAR, line[i]!)) {
      m.steps++;
      i++;
    }
    if (i === start || line[i] !== '=') return null;
    const pname = line.slice(start, i).toLowerCase();
    if (setHas(seen, pname)) return null;
    setAdd(seen, pname);
    i++;
    const values: string[] = [];
    for (;;) {
      m.steps++;
      if (line[i] === '"') {
        const end = line.indexOf('"', i + 1);
        if (end < 0) return null;
        values.push(line.slice(i + 1, end));
        i = end + 1;
      } else {
        const s = i;
        while (i < line.length && UNQUOTED_STOP.indexOf(line[i]!) < 0) {
          m.steps++;
          i++;
        }
        values.push(line.slice(s, i));
      }
      if (line[i] !== ',') break;
      i++;
    }
    if (pname === 'partstat') {
      if (values.length !== 1) return null;
      partstat = rfc6868(values[0]!, m);
    }
  }
  if (line[i] !== ':') return null;
  return { value: line.slice(i + 1), partstat };
}

/** `lines` ordered by component (document order), keeping their order within a component (a counting sort). */
function byComponent(lines: readonly PLine[], components: number, m: Meter): PLine[] {
  const next: number[] = [];
  for (let i = 0; i <= components; i++) {
    m.steps++;
    next.push(0);
  }
  for (const x of lines) {
    m.steps++;
    next[x.comp + 1] = next[x.comp + 1]! + 1;
  }
  for (let i = 1; i <= components; i++) {
    m.steps++;
    next[i] = next[i]! + next[i - 1]!;
  }
  const out = lines.slice();
  for (const x of lines) {
    m.steps++;
    const at = next[x.comp]!;
    out[at] = x;
    next[x.comp] = at + 1;
  }
  return out;
}

/** An open component of the scanner: its lower-case name, index (document order) and direct-VEVENT index or -1. */
interface Open { readonly name: string; readonly index: number; readonly vevent: number }

/** The strict reading of `text`, or null when it is not a single well-formed VCALENDAR by the grammar above. */
function scanBody(text: string, m: Meter): Reading | null {
  const physical = text.split('\n');
  // A final line break is allowed (servers send one; ical.js's own serialization has none). No other empty line is.
  if (physical.length > 1 && physical[physical.length - 1] === '') physical.pop();
  // Unfolding: the pieces of one logical line are joined once; where they were joined (a real fold) is kept for the
  // fold reading of the hidden-line tests (hiddenLine), only for lines that were folded.
  const logical: string[] = [];
  const foldsOf: (number[] | null)[] = [];
  let pieces: string[] | null = null;
  const finish = (p: string[]): void => {
    let folds: number[] | null = null;
    if (p.length > 1) {
      folds = [];
      let at = 0;
      for (let i = 0; i < p.length - 1; i++) {
        m.steps++;
        at += p[i]!.length;
        folds.push(at);
      }
    }
    logical.push(p.join(''));
    foldsOf.push(folds);
  };
  for (let k = 0; k < physical.length; k++) {
    m.steps++;
    let l = physical[k]!;
    if (l.endsWith('\r')) l = l.slice(0, -1);
    if (l.length === 0) return null;
    const first = l[0];
    if (first === ' ' || first === '\t') {
      if (pieces === null) return null;
      pieces.push(l.slice(1));
    } else {
      if (pieces !== null) finish(pieces);
      pieces = [l];
    }
  }
  if (pieces !== null) finish(pieces);
  const lines: PLine[] = [];
  const parents: number[] = [];
  const names: string[] = [];
  let emailAlarm = false;
  const stack: Open[] = [];
  let vevents = 0;
  let closed = false;
  for (let k = 0; k < logical.length; k++) {
    m.steps++;
    const l = logical[k]!;
    if (closed) return null;
    // Before the library ever sees the body (readOutgoing calls it only on a scanned body): the parameter cap.
    if (overParameterCap(l, m)) return null;
    if (hiddenLine(l, foldsOf[k] ?? null, m)) return null;
    const semi = l.indexOf(';');
    const colon = l.indexOf(':');
    const end = semi < 0 ? colon : colon < 0 ? semi : semi < colon ? semi : colon;
    if (end <= 0) return null;
    const name = l.slice(0, end);
    if (!regExpTest(PROP_NAME, name)) return null;
    const lower = name.toLowerCase();
    const base = lower.slice(lower.lastIndexOf('.') + 1);
    if (base === 'begin' || base === 'end') {
      if (lower !== base || l[end] !== ':') return null;
      const comp = l.slice(end + 1);
      if (!regExpTest(COMP_NAME, comp)) return null;
      const cname = comp.toLowerCase();
      if (base === 'begin') {
        if (stack.length === 0 && (k !== 0 || cname !== 'vcalendar')) return null;
        const parent = stack.length === 0 ? -1 : stack[stack.length - 1]!.index;
        const vevent = stack.length === 1 && cname === 'vevent' ? vevents++ : -1;
        stack.push({ name: cname, index: names.length, vevent });
        names.push(cname);
        parents.push(parent);
      } else {
        const top = stack.pop();
        if (top === undefined || top.name !== cname) return null;
        if (stack.length === 0) closed = true;
      }
      continue;
    }
    const top = stack[stack.length - 1];
    if (top === undefined) return null;
    if (base === 'attendee' || base === 'organizer') {
      const tail = participantTail(l, end, m);
      if (tail === null) return null;
      // A grouped name (`x.ATTENDEE`) is recorded under its base name: ical.js does not read groups in iCalendar, so the
      // two readings disagree and the body is refused, whatever a server makes of the group.
      lines.push({ comp: top.index, role: base, value: tail.value, partstat: tail.partstat, direct: top.vevent >= 0, vevent: top.vevent });
    } else if (base === 'action' && top.name === 'valarm') {
      const v = colon >= 0 ? l.slice(colon + 1) : '';
      if (isEmailAction(v)) emailAlarm = true;
    }
  }
  if (!closed) return null;
  return { lines: byComponent(lines, names.length, m), parents, names, emailAlarm, vevents };
}

/** Whether two readings agree: the same component tree, and the same participant lines in the same order. */
function sameReading(a: Reading, b: Reading, m: Meter): boolean {
  if (a.names.length !== b.names.length || a.lines.length !== b.lines.length || a.vevents !== b.vevents) return false;
  for (let i = 0; i < a.names.length; i++) {
    m.steps++;
    if (a.names[i] !== b.names[i] || a.parents[i] !== b.parents[i]) return false;
  }
  for (let i = 0; i < a.lines.length; i++) {
    m.steps++;
    const x = a.lines[i]!;
    const y = b.lines[i]!;
    if (x.comp !== y.comp || x.role !== y.role || x.value !== y.value || x.partstat !== y.partstat) return false;
  }
  return true;
}

/** The outgoing body's reading: both readers, and they must agree. null when either refuses or they differ. */
function readOutgoing(body: Uint8Array | null, m: Meter): Reading | null {
  if (body === null) return null;
  let text: string;
  try {
    // Fatal: invalid UTF-8 is refused. A byte-order mark is kept, so it fails both readers like any stray character.
    text = utf8Decode(body, { fatal: true, ignoreBOM: true });
  } catch {
    return null;
  }
  const scanned = scanBody(text, m);
  if (scanned === null) return null;
  const j = jcalOf(text);
  if (j === null) return null;
  const parsed = readJcal(j, m);
  if (!sameReading(scanned, parsed, m)) return null;
  return { ...parsed, emailAlarm: parsed.emailAlarm || scanned.emailAlarm };
}

// ---------------------------------------------------------------------------------------------------------------------
// The ParticipantSet of a snapshot

/** Key prefix, inside a `statuses` record, of an ORGANIZER line's entry (an attendee's entry is its bare key). A key
 *  from participantKey never starts with it (an address cannot contain `:`; the other form starts `invalid:`). */
const ORGANIZER_PREFIX = 'organizer:';

/** One record key's statuses within a VEVENT: those already placed, and how many (the next one's record index). */
interface Placed { readonly seen: Set<string | null>; count: number }

/** Per direct VEVENT: its status records, and what each record key has placed in them. */
interface VeventRecords {
  readonly recs: Record<string, string | null>[];
  readonly placed: Map<string, Placed>;
}

/**
 * The ParticipantSet of the direct VEVENTs of a reading:
 *  - organizer: the first ORGANIZER's key, or null;
 *  - attendees: every ATTENDEE's key, in order of first appearance;
 *  - statuses: one record per direct VEVENT, in document order, mapping each ATTENDEE's key (and each ORGANIZER's key
 *    under `organizer:`) to its status (PARTSTAT trimmed, ASCII upper case, or null). When one VEVENT repeats a
 *    participant with a different status, the extra status goes into an additional record right after that VEVENT's
 *    own, so the records together hold every status every participant carries: a key's n-th distinct status is in its
 *    VEVENT's n-th record. Each line costs a constant number of map operations (no record is searched).
 */
function participantSetOf(r: Reading, m: Meter): Json {
  let organizer: string | null = null;
  const attendees: string[] = [];
  const seenAttendees = newSet<string>();
  const perVevent = newMap<number, VeventRecords>();
  for (const x of r.lines) {
    m.steps++;
    if (!x.direct) continue;
    const key = keyOf(x.value);
    if (x.role === 'organizer') {
      if (organizer === null) organizer = key;
    } else if (!setHas(seenAttendees, key)) {
      setAdd(seenAttendees, key);
      attendees.push(key);
    }
    let ev = mapGet(perVevent, x.vevent);
    if (ev === undefined) {
      ev = { recs: [nullObject<Record<string, string | null>>()], placed: newMap<string, Placed>() };
      mapSet(perVevent, x.vevent, ev);
    }
    const rk = x.role === 'organizer' ? `${ORGANIZER_PREFIX}${key}` : key;
    const st = statusOf(x.partstat);
    let slot = mapGet(ev.placed, rk);
    if (slot === undefined) {
      slot = { seen: newSet<string | null>(), count: 0 };
      mapSet(ev.placed, rk, slot);
    }
    if (setHas(slot.seen, st)) continue;
    setAdd(slot.seen, st);
    const at = slot.count++;
    if (at === ev.recs.length) ev.recs.push(nullObject<Record<string, string | null>>());
    ev.recs[at]![rk] = st;
  }
  // A VEVENT without participants still has its (empty) record, so the records follow the VEVENTs in document order.
  const statuses: Json[] = [];
  for (let v = 0; v < r.vevents; v++) {
    m.steps++;
    const ev = mapGet(perVevent, v);
    if (ev === undefined) {
      statuses.push(freeze(nullObject<Record<string, string | null>>()));
    } else {
      for (const rec of ev.recs) {
        m.steps++;
        statuses.push(freeze(rec));
      }
    }
  }
  return freeze({ organizer, attendees: freeze(attendees), statuses: freeze(statuses) });
}

// ---------------------------------------------------------------------------------------------------------------------
// Checking

const refuse = (reason: InspectorRefusal): InspectorVerdict => freeze({ ok: false as const, reason });
const APPROVED: InspectorVerdict = freeze({ ok: true as const });

/** The recorded decision, if it is a well-formed `attendee` decision; else null. */
function attendeeDecision(o: OutboundDecision | null, m: Meter): { mode: 'write' | 'respond'; allowed: ReadonlySet<string> } | null {
  if (o === null || typeof o !== 'object' || o.kind !== 'attendee') return null;
  const mode: unknown = o.mode;
  const allowed: unknown = o.allowed;
  if ((mode !== 'write' && mode !== 'respond') || !isArray(allowed)) return null;
  const set = newSet<string>();
  for (const a of allowed as unknown[]) {
    m.steps++;
    if (typeof a !== 'string') return null;
    setAdd(set, a);
    const n = normalizeAddress(a);
    if (n !== null) setAdd(set, n);
  }
  return { mode, allowed: set };
}

/** The owner's own addresses, normalized by the gate's function (an entry that is not an address is dropped). */
function selfSet(self: ReadonlySet<string>, m: Meter): ReadonlySet<string> {
  const out = newSet<string>();
  for (const s of self) {
    m.steps++;
    const n = typeof s === 'string' ? normalizeAddress(s) : null;
    if (n !== null) setAdd(out, n);
  }
  return out;
}

interface SnapshotView {
  readonly organizers: ReadonlySet<string>;
  readonly attendees: ReadonlySet<string>;
  /** Status-record key (attendee key, or `organizer:` + key) → every status it carries. */
  readonly statuses: Map<string, ReadonlySet<string | null>>;
}

/** A recorded ParticipantSet read back (own data only); null when it is not one. */
function snapshotView(j: Json | null, m: Meter): SnapshotView | null {
  if (j === null || typeof j !== 'object' || isArray(j)) return null;
  const o = j as { readonly [k: string]: Json };
  if (!hasOwn(o, 'organizer') || !hasOwn(o, 'attendees') || !hasOwn(o, 'statuses')) return null;
  const organizer = o.organizer;
  const attendeesJ = o.attendees;
  const statusesJ = o.statuses;
  if ((organizer !== null && typeof organizer !== 'string') || !isArray(attendeesJ) || !isArray(statusesJ)) return null;
  const organizers = newSet<string>();
  const attendees = newSet<string>();
  const statuses = newMap<string, Set<string | null>>();
  if (organizer !== null) setAdd(organizers, organizer);
  for (const a of attendeesJ as readonly Json[]) {
    m.steps++;
    if (typeof a !== 'string') return null;
    setAdd(attendees, a);
  }
  for (const rec of statusesJ as readonly Json[]) {
    m.steps++;
    if (rec === null || typeof rec !== 'object' || isArray(rec)) return null;
    const r = rec as { readonly [k: string]: Json };
    for (const k of keys(r)) {
      m.steps++;
      const v = r[k];
      if (v !== null && typeof v !== 'string') return null;
      if (k.startsWith(ORGANIZER_PREFIX)) setAdd(organizers, k.slice(ORGANIZER_PREFIX.length));
      else setAdd(attendees, k);
      let s = mapGet(statuses, k);
      if (s === undefined) {
        s = newSet<string | null>();
        mapSet(statuses, k, s);
      }
      setAdd(s, v);
    }
  }
  return { organizers, attendees, statuses };
}

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>, m: Meter): boolean {
  if (a.size !== b.size) return false;
  for (const x of a) {
    m.steps++;
    if (!setHas(b, x)) return false;
  }
  return true;
}

function checkBody(req: InspectedRequest, cx: InspectionContext, m: Meter): InspectorVerdict {
  // 1. A decision of kind `attendee` must have been recorded in this call.
  const decision = attendeeDecision(cx.outbound, m);
  if (decision === null) return refuse('body_mismatch');
  // 2. The body must read the same to the real parser and to the strict scanner.
  const r = readOutgoing(req.body, m);
  if (r === null) return refuse('unparseable');
  // 3. Today's stray rule: no ORGANIZER or ATTENDEE anywhere but directly in a VEVENT of the VCALENDAR (an alarm, a
  //    time zone, a to-do, the calendar itself, a VEVENT nested in another component).
  for (const x of r.lines) {
    m.steps++;
    if (!x.direct) return refuse('participant_mismatch');
  }
  // 4. No EMAIL alarm (SEC-20): every write the old code made stripped them.
  if (r.emailAlarm) return refuse('forbidden_field');
  const self = selfSet(cx.self, m);
  if (decision.mode === 'write') {
    // 5w. Every participant is allowed by the gate or is the owner.
    for (const x of r.lines) {
      m.steps++;
      const k = keyOf(x.value);
      if (!setHas(decision.allowed, k) && !setHas(self, k)) return refuse('participant_mismatch');
    }
    return APPROVED;
  }
  // 5r. A response: the organizers and the attendees are exactly the snapshot's (each role on its own, so a response
  //     cannot make the owner the organizer and send invitations), and everyone but the owner keeps a status they had.
  const snap = snapshotView(cx.snapshot, m);
  if (snap === null) return refuse('body_mismatch');
  const organizers = newSet<string>();
  const attendees = newSet<string>();
  for (const x of r.lines) {
    m.steps++;
    setAdd(x.role === 'organizer' ? organizers : attendees, keyOf(x.value));
  }
  if (!sameSet(organizers, snap.organizers, m) || !sameSet(attendees, snap.attendees, m)) return refuse('participant_mismatch');
  for (const x of r.lines) {
    m.steps++;
    const k = keyOf(x.value);
    if (setHas(self, k)) continue;
    const had = mapGet(snap.statuses, x.role === 'organizer' ? `${ORGANIZER_PREFIX}${k}` : k);
    if (had === undefined || !setHas(had, statusOf(x.partstat))) return refuse('participant_mismatch');
  }
  return APPROVED;
}

/**
 * id `ics-participants`, format `ics`, needsOutbound true.
 *  - parse(body): the ParticipantSet of a snapshot body (participantSetOf above), read with the old code's parser alone;
 *    null when it is not exactly one VCALENDAR ical.js can parse, and, without calling ical.js, when one of its lines
 *    carries more than MAX_LINE_PARAMETERS parameters (bodyOverParameterCap). Never throws.
 *  - check(req, cx): in this order, refuses
 *      body_mismatch         without a well-formed recorded decision of kind `attendee` (mode `write` or `respond`,
 *                            `allowed` a list of strings), and in mode `respond` without a well-formed snapshot set;
 *      unparseable           a missing body, invalid UTF-8, a body with a line over MAX_LINE_PARAMETERS parameters
 *                            (refused before ical.js is called), a body the two readers do not read identically, or
 *                            one with a hidden BEGIN or a hidden participant line that carries an address (hiddenLine);
 *      participant_mismatch  an ORGANIZER or ATTENDEE outside a direct VEVENT (today's stray rule);
 *      forbidden_field       a VALARM whose ACTION is EMAIL;
 *      participant_mismatch  mode `write`: a participant outside `allowed` ∪ the owner's addresses; mode `respond`: an
 *                            organizer set or attendee set other than the snapshot's, or a participant other than the
 *                            owner carrying a status (on a line of the same role) it carried nowhere in the snapshot.
 *    A new override made for one occurrence copies the master's participants and statuses, so it passes; a co-invitee
 *    whose status changed is refused. A refusal names only the reason: never an address or any body text. Never throws.
 *  - parse's second argument and check's third are the tests' work meter (COST in the header); the framework passes none.
 */
export const icsParticipantsInspector: InspectorSpec = freeze({
  id: 'ics-participants',
  format: 'ics' as const,
  needsOutbound: true,
  parse(body: Uint8Array, meter?: unknown): Json | null {
    try {
      const m = meterOf(meter);
      // Decoded as the egress decodes every response the old code read (src/core/egress.ts: a default TextDecoder,
      // invalid sequences replaced, a leading byte-order mark dropped), so this is the text the old parser saw.
      const text = utf8Decode(body, { fatal: false, ignoreBOM: false });
      // The parameter cap, before ical.js is called (COST in the header): such a body is not parsed here; the category's
      // own parse of it is the old code's.
      if (bodyOverParameterCap(text, m)) return null;
      const j = jcalOf(text);
      return j === null ? null : participantSetOf(readJcal(j, m), m);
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
