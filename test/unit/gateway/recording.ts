// The HTTP requests of the D3 equivalence recording (test/fixtures/equivalence/d3-golden.json), parsed for the tests
// that replay them against the connector declarations (registry.test.ts: plain-RegExp stand-in; route-corpus.test.ts:
// the real compiled checker and the observe-mode decorator). A plain helper, not a test file, so no test file imports
// another. It only reads the golden; it never writes it. How the lines are recorded: equivalence-harness.ts.
//
// Each request keeps two views:
//  - the registry view (unchanged from the parser registry.test.ts carried inline): `decl`, `method`, `host`, `path`
//    (pathname + search of `new URL`, i.e. normalized), lowercase header names, the response cap, the body size;
//  - the raw view the checker needs: the exact `url` (DAV) or path (linked) string that was passed to egress, its
//    lossless host / target split, the caller's headers with their case, the body (exact when the recording shows it,
//    else `bodyBytes` ASCII characters standing in for the summarized body), and every URL the HTTP layer fetched for
//    it (`wire fetch`, one per redirect hop; the last is the final URL).

const GOLDEN_RAW = Object.values(import.meta.glob('/test/fixtures/equivalence/d3-golden.json', { query: '?raw', import: 'default', eager: true }))[0] as string;

export interface Recorded {
  decl: string; method: string; path: string; host: string; headers: string[]; max: number; body: number | null;
  /** The scenario's name in the golden, and the request's index among that scenario's recorded requests. */
  scenario: string; index: number;
  kind: 'dav' | 'linked';
  /** davFetch `service` or linkedFetch `target`. */
  service: string;
  /** DAV: the exact url passed to davFetch; linked: null. */
  url: string | null;
  /** The host as written (DAV: the url's authority; linked: the target's fixed host). */
  rawHost: string;
  /** The path plus query exactly as sent (DAV: the url after its authority; linked: the path passed to linkedFetch). */
  target: string;
  /** The caller's headers as passed (names in their original case). */
  rawHeaders: Record<string, string>;
  /** The body as recorded when it is shown in full; otherwise `body` ASCII 'x' characters (same byte length). */
  bodyText: string | null;
  bodyExact: boolean;
  /** Every URL the HTTP layer fetched for this request, in order (redirect hops, then the final URL). */
  fetched: string[];
}

/** A token-endpoint call (core OAuth traffic, excluded from route checking). */
export interface RecordedToken { scenario: string; target: string; path: string; form: Record<string, string>; max: number }

const LINKED_HOSTS: Readonly<Record<string, string>> = { graph: 'graph.microsoft.com', gmail: 'gmail.googleapis.com' };

interface Parsed { requests: Recorded[]; tokens: RecordedToken[]; scenarios: string[] }
let cache: Parsed | null = null;

function parse(): Parsed {
  if (cache !== null) return cache;
  const golden = JSON.parse(GOLDEN_RAW) as { scenarios: Record<string, { events: string[] }> };
  const requests: Recorded[] = [];
  const tokens: RecordedToken[] = [];
  for (const [scenario, s] of Object.entries(golden.scenarios)) {
    let last: Recorded | null = null;
    let fetchOwner: Recorded | null = null;
    let index = 0;
    for (const e of s.events) {
      const wire = /^wire fetch (\w+) (https:\/\/[^ ]+) auth=/.exec(e);
      if (wire !== null && fetchOwner !== null) fetchOwner.fetched.push(wire[2]!);
      if (e.startsWith('egress ')) fetchOwner = null;
      const dav = /^egress davFetch (caldav|carddav) (\w+) (https:\/\/[^ ]+) (\{.*\}) max=(\d+)$/.exec(e);
      if (dav !== null) {
        const u = new URL(dav[3]!);
        const raw = dav[3]!.slice('https://'.length);
        const slash = raw.indexOf('/');
        const rawHeaders = JSON.parse(dav[4]!) as Record<string, string>;
        last = {
          decl: dav[1] === 'caldav' ? 'icloud-calendar' : 'icloud-contacts', method: dav[2]!, host: u.hostname, path: u.pathname + u.search,
          headers: Object.keys(rawHeaders).map((h) => h.toLowerCase()), max: Number(dav[5]), body: null,
          scenario, index: index++, kind: 'dav', service: dav[1]!, url: dav[3]!,
          rawHost: slash < 0 ? raw : raw.slice(0, slash), target: slash < 0 ? '' : raw.slice(slash),
          rawHeaders, bodyText: null, bodyExact: false, fetched: [],
        };
        requests.push(last);
        fetchOwner = last;
        continue;
      }
      const body = /^egress davFetch body (?:<(\d+) bytes|("(?:[^"\\]|\\.)*")$)/.exec(e);
      if (body !== null && last !== null) {
        if (body[1] !== undefined) {
          last.body = Number(body[1]);
          last.bodyText = 'x'.repeat(last.body);
        } else {
          const text = JSON.parse(body[2]!) as string;
          last.body = new TextEncoder().encode(text).byteLength;
          last.bodyText = text;
          last.bodyExact = true;
        }
        fetchOwner = last;
        last = null;
        continue;
      }
      last = null;
      const linked = /^egress linkedFetch (graph|gmail) (\/[^ ]+) bearer=<[^>]*> max=(\d+)$/.exec(e);
      if (linked !== null) {
        const r: Recorded = {
          decl: linked[1] === 'graph' ? 'graph-mail' : 'gmail-mail', method: 'GET', host: LINKED_HOSTS[linked[1]!]!,
          path: linked[2]!, headers: [], max: Number(linked[3]), body: null,
          scenario, index: index++, kind: 'linked', service: linked[1]!, url: null, rawHost: LINKED_HOSTS[linked[1]!]!, target: linked[2]!,
          rawHeaders: {}, bodyText: null, bodyExact: false, fetched: [],
        };
        requests.push(r);
        fetchOwner = r;
        continue;
      }
      const token = /^egress linkedFetch (m365-token|google-token) (\/[^ ]+) form=(\{.*\}) max=(\d+)$/.exec(e);
      if (token !== null) tokens.push({ scenario, target: token[1]!, path: token[2]!, form: JSON.parse(token[3]!) as Record<string, string>, max: Number(token[4]) });
    }
  }
  cache = { requests, tokens, scenarios: Object.keys(golden.scenarios) };
  return cache;
}

/** Every davFetch / linkedFetch API request of the recording, with the size of the body recorded right after it. */
export function recordedRequests(): Recorded[] {
  return parse().requests.map((r) => ({ ...r, headers: [...r.headers], rawHeaders: { ...r.rawHeaders }, fetched: [...r.fetched] }));
}

/** Every token-endpoint call of the recording (m365-token / google-token). */
export function recordedTokenCalls(): RecordedToken[] {
  return parse().tokens.map((t) => ({ ...t, form: { ...t.form } }));
}

/** The golden's scenario names, in order. */
export function recordedScenarios(): string[] {
  return [...parse().scenarios];
}
