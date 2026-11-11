// Email address normalization (DESIGN §6.9). There is no display-name formatter: every address the bridge writes is bare.

const ADDRESS_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

/**
 * Trim; strip one leading `mailto:` (case-insensitive); ASCII only, ≤ 254 chars, matching the
 * address pattern. Returns the lowercase address or `null`.
 */
export function normalizeAddress(s: string): string | null {
  if (typeof s !== 'string') return null;
  let v = s.trim();
  if (/^mailto:/i.test(v)) v = v.slice(7);
  // ASCII only (the regex is ASCII-only too; this rejects anything else explicitly).
  if (!/^[\x00-\x7f]*$/.test(v)) return null;
  if (v.length === 0 || v.length > 254) return null;
  if (!ADDRESS_RE.test(v)) return null;
  return v.toLowerCase();
}
