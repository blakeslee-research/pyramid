// On the connector-safe base list (BASE_CORE, test/security/scan-lib.ts). Keep it import-free: the security scan (test/security/connector-rules.test.ts) permits a base-list module to import only other base-list modules and base packages.
// Entity tags (RFC 9110 §8.8.3) for the bridge's lost-update checks (D4c-0a, the etag fix).
//
// iCloud can answer a GET with a weak tag (`W/"x"`) while listings, creates and PUT responses report the strong form
// (`"x"`) of the same version. The bridge therefore:
//  - shows and stores every tag read from a server in its strong form (`strongEtag`), so a client sees one form;
//  - decides "same version" with `sameEtagVersion`, which is RFC 9110 weak comparison (§8.8.3.2: opaque-tags equal,
//    `W/` ignored) when both values are well-formed, and exact string equality otherwise (as before the fix);
//  - sends the strong form in every If-Match, because If-Match uses strong comparison (§13.1.1) and a weak tag can
//    never satisfy it. A server holding only a weak validator then answers 412, and the write fails closed.
//
// Grammar (§8.8.3): entity-tag = [ weak ] opaque-tag ; weak = %s"W/" ; opaque-tag = DQUOTE *etagc DQUOTE ;
// etagc = %x21 / %x23-7E / obs-text. obs-text (%x80-FF) is deliberately NOT accepted: such a value is "not
// well-formed" here and keeps the verbatim behaviour it had before the fix. Lists, `*`, unquoted values, edge
// whitespace, a lowercase `w/` and anything with a control character are not well-formed either.

/** A parsed entity-tag. `opaque` includes the quotes: `'"x"'`. */
export interface EntityTag { readonly weak: boolean; readonly opaque: string }

const ENTITY_TAG_RE = /^(W\/)?("[\x21\x23-\x7e]*")$/;
const MAX_TAG = 4096;

/** The parsed tag, or null for anything that is not exactly one well-formed entity-tag. Never throws. */
export function parseEntityTag(v: unknown): EntityTag | null {
  if (typeof v !== 'string' || v.length > MAX_TAG) return null;
  const m = ENTITY_TAG_RE.exec(v);
  if (m === null) return null;
  return { weak: m[1] !== undefined, opaque: m[2]! };
}

/** The strong form (`'"x"'`) of a well-formed tag; anything else is returned unchanged. Idempotent. */
export function strongEtag(v: string): string {
  const t = parseEntityTag(v);
  return t === null ? v : t.opaque;
}

/** `strongEtag` over a nullable value (headers, props). */
export function strongEtagOrNull(v: string | null): string | null {
  return v === null ? null : strongEtag(v);
}

/**
 * True exactly when `a` and `b` name the same version: RFC 9110 weak comparison when both are well-formed, exact
 * string equality otherwise. Equivalently `strongEtag(a) === strongEtag(b)`. Never weaker than that: two different
 * opaque-tags are never the same version, whatever their `W/` prefixes.
 */
export function sameEtagVersion(a: string, b: string): boolean {
  return strongEtag(a) === strongEtag(b);
}
