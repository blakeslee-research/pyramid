// 207 Multi-Status parsing (DESIGN §6.11, SEC-29). No Workers-runtime module imports.
// Hrefs are kept exactly as received (only surrounding whitespace is trimmed; never percent-decoded);
// a response whose href fails isValidHref is skipped and logged, never fatal.
import { BridgeError } from '../../core/errors';
import { strongEtag } from '../../core/etag';
import type { Logger } from '../../core/log';
import { isValidHref } from './href';
import { childNamed, childrenNamed, NS, parseXml, type XmlNode } from './xml';

export interface DavPropstat { status: number; props: Map<string, XmlNode> }
export interface DavResponse { href: string; status: number | null; propstats: DavPropstat[] }

const D = (local: string): string => `{${NS.DAV}}${local}`;

/** 'HTTP/1.1 200 OK' → 200; anything unparseable → null. */
export function parseStatusLine(s: string): number | null {
  const m = /^\s*HTTP\/\d(?:\.\d)?\s+(\d{3})(?:\s|$)/.exec(s);
  return m === null ? null : Number(m[1]);
}

/**
 * Parses a multistatus body. The root must be {DAV:}multistatus (else upstream_unavailable{reason:'xml_unexpected'}).
 * Each {DAV:}response yields its first {DAV:}href (trimmed), its own status (null when absent) and its propstats
 * (a propstat without a parseable status gets status 0, which is never treated as success).
 */
export function parseMultistatus(body: string, log: Logger): DavResponse[] {
  return parseMultistatusDetailed(body, log).responses;
}

const MAX_SYNC_TOKEN_CHARS = 4096;

/**
 * parseMultistatus plus the multistatus-level {DAV:}sync-token of a sync-collection REPORT (RFC 6578 §6.4):
 * the trimmed text, or null when absent, empty, longer than 4096 chars or containing a control character.
 * (Additive; parseMultistatus is unchanged.)
 */
export function parseMultistatusDetailed(body: string, log: Logger): { responses: DavResponse[]; syncToken: string | null } {
  const root = parseXml(body);
  const responses = responsesOf(root, log);
  const tokenNode = childNamed(root, D('sync-token'));
  const token = tokenNode === null ? '' : tokenNode.text.trim();
  const syncToken = token.length === 0 || token.length > MAX_SYNC_TOKEN_CHARS || /[\u0000-\u001f\u007f-\u009f]/.test(token) ? null : token;
  return { responses, syncToken };
}

function responsesOf(root: XmlNode, log: Logger): DavResponse[] {
  if (root.name !== D('multistatus')) throw new BridgeError('upstream_unavailable', { reason: 'xml_unexpected' });
  const out: DavResponse[] = [];
  let skipped = 0;
  for (const r of childrenNamed(root, D('response'))) {
    const hrefNode = childNamed(r, D('href'));
    const href = hrefNode === null ? '' : hrefNode.text.trim();
    if (!isValidHref(href)) {
      skipped++;
      continue;
    }
    const statusNode = childNamed(r, D('status'));
    const status = statusNode === null ? null : parseStatusLine(statusNode.text);
    const propstats: DavPropstat[] = [];
    for (const ps of childrenNamed(r, D('propstat'))) {
      const st = childNamed(ps, D('status'));
      const props = new Map<string, XmlNode>();
      const prop = childNamed(ps, D('prop'));
      if (prop !== null) for (const p of prop.children) if (!props.has(p.name)) props.set(p.name, p);
      propstats.push({ status: (st === null ? null : parseStatusLine(st.text)) ?? 0, props });
    }
    out.push({ href, status, propstats });
  }
  if (skipped > 0) log.warn('upstream', { reason: 'href_skipped', count: skipped });
  return out;
}

/** The prop from a 2xx propstat, or null (absent, or returned with 404/403/...). */
export function propOk(r: DavResponse, clarkName: string): XmlNode | null {
  for (const ps of r.propstats) {
    if (ps.status < 200 || ps.status > 299) continue;
    const p = ps.props.get(clarkName);
    if (p !== undefined) return p;
  }
  return null;
}

/**
 * A response's {DAV:}getetag (from a 2xx propstat): the trimmed text in strong form (D4c-0a; src/core/etag.ts), or null
 * when absent, not 2xx, or empty. The one place a getetag value is read from XML.
 */
export function getetagOf(r: DavResponse): string | null {
  const p = propOk(r, D('getetag'));
  if (p === null) return null;
  const t = p.text.trim();
  return t.length > 0 ? strongEtag(t) : null;
}

/** The trimmed text of the first {DAV:}href child of a prop (e.g. current-user-principal), or null. */
export function propHref(prop: XmlNode | null): string | null {
  if (prop === null) return null;
  const h = childNamed(prop, D('href'));
  if (h === null) return null;
  const t = h.text.trim();
  return t.length > 0 ? t : null;
}

/** True when a resourcetype prop contains an element with the given Clark name. */
export function hasResourceType(r: DavResponse, clarkName: string): boolean {
  const rt = propOk(r, D('resourcetype'));
  return rt !== null && rt.children.some((c) => c.name === clarkName);
}
