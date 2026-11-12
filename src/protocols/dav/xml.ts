// Safe XML building and parsing for WebDAV (DESIGN §6.11, SEC-27). No Workers-runtime module imports.
// Building: every name is validated and every text/attribute value escaped; callers never concatenate XML.
// Parsing: a DOCTYPE/ENTITY declaration outside comments, CDATA sections and processing instructions is rejected
// before parsing; the parser never expands entities;
// this module decodes only the five predefined entities and numeric character references itself.
import { XMLParser } from 'fast-xml-parser';
import { BridgeError } from '../../core/errors';

/** A parsed element. `name` is a Clark name ('{DAV:}href'), or the bare local name when it has no namespace. */
export type XmlNode = { name: string; attrs: Record<string, string>; children: XmlNode[]; text: string };

export const NS: {
  readonly DAV: 'DAV:'; readonly CALDAV: 'urn:ietf:params:xml:ns:caldav'; readonly CARDDAV: 'urn:ietf:params:xml:ns:carddav';
  readonly CS: 'http://calendarserver.org/ns/'; readonly ICAL: 'http://apple.com/ns/ical/';
} = Object.freeze({
  DAV: 'DAV:', CALDAV: 'urn:ietf:params:xml:ns:caldav', CARDDAV: 'urn:ietf:params:xml:ns:carddav',
  CS: 'http://calendarserver.org/ns/', ICAL: 'http://apple.com/ns/ical/',
} as const);

/** An element to render. Attribute names are unprefixed local names. */
export type XmlChild = { el: [ns: string, local: string]; attrs?: Record<string, string>; children?: (XmlChild | string)[] };

/** Clark name helper: clark(NS.DAV, 'href') → '{DAV:}href'. */
export function clark(ns: string, local: string): string {
  return ns === '' ? local : `{${ns}}${local}`;
}

// ---------------------------------------------------------------------------------------------
// Building

const NAME_RE = /^[A-Za-z_][A-Za-z0-9._-]*$/;
const PREFIX_RE = /^[A-Za-z_][A-Za-z0-9._-]*$/;
// Characters not allowed in XML 1.0 documents (except TAB, LF, CR, which are escaped/kept below).
const INVALID_XML_CHAR_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\uFFFE\uFFFF]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * Escapes text or an attribute value: & < > " ' plus CR (as &#13;, so it survives end-of-line normalization).
 * A character that XML 1.0 cannot carry → BridgeError('internal').
 */
export function escapeXml(s: string): string {
  if (typeof s !== 'string' || INVALID_XML_CHAR_RE.test(s)) throw new BridgeError('internal');
  return s.replace(/[&<>"'\r]/g, (c) => {
    switch (c) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      case "'": return '&apos;';
      default: return '&#13;';
    }
  });
}

/** Builds an element; `null` children are dropped (convenient for optional parts). */
export function el(ns: string, local: string, children?: (XmlChild | string | null)[], attrs?: Record<string, string>): XmlChild {
  const out: XmlChild = { el: [ns, local] };
  if (attrs !== undefined) out.attrs = { ...attrs };
  if (children !== undefined) out.children = children.filter((c): c is XmlChild | string => c !== null);
  return out;
}

/**
 * Serializes `root`. `prefixes` maps prefix → namespace ('' = default namespace); all are declared on the root,
 * in the given order. Every element namespace must have a prefix. No XML declaration is emitted (§9.4 bodies).
 */
export function renderXml(root: XmlChild, prefixes: Record<string, string>): string {
  const nsToPrefix = new Map<string, string>();
  let decls = '';
  for (const [prefix, ns] of Object.entries(prefixes)) {
    if (typeof ns !== 'string' || ns.length === 0) throw new BridgeError('internal');
    if (prefix !== '' && (!PREFIX_RE.test(prefix) || /^xml/i.test(prefix))) throw new BridgeError('internal');
    if (!nsToPrefix.has(ns)) nsToPrefix.set(ns, prefix);
    decls += prefix === '' ? ` xmlns="${escapeXml(ns)}"` : ` xmlns:${prefix}="${escapeXml(ns)}"`;
  }
  const qname = (ns: string, local: string): string => {
    if (!NAME_RE.test(local)) throw new BridgeError('internal');
    const prefix = nsToPrefix.get(ns);
    if (prefix === undefined) throw new BridgeError('internal');
    return prefix === '' ? local : `${prefix}:${local}`;
  };
  const render = (node: XmlChild, isRoot: boolean, depth: number): string => {
    if (depth > 32 || node === null || typeof node !== 'object' || !Array.isArray(node.el)) throw new BridgeError('internal');
    const name = qname(node.el[0], node.el[1]);
    let attrs = isRoot ? decls : '';
    for (const [k, v] of Object.entries(node.attrs ?? {})) {
      if (!NAME_RE.test(k) || /^xmlns/i.test(k)) throw new BridgeError('internal');
      attrs += ` ${k}="${escapeXml(v)}"`;
    }
    const kids = node.children ?? [];
    if (kids.length === 0) return `<${name}${attrs}/>`;
    let inner = '';
    for (const c of kids) inner += typeof c === 'string' ? escapeXml(c) : render(c, false, depth + 1);
    return `<${name}${attrs}>${inner}</${name}>`;
  };
  return render(root, true, 0);
}

// ---------------------------------------------------------------------------------------------
// Parsing

const rejected = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'xml_rejected' });
const invalid = (): BridgeError => new BridgeError('upstream_unavailable', { reason: 'xml_invalid' });

const parser = new XMLParser({
  preserveOrder: true,
  ignoreAttributes: false,
  processEntities: false,
  maxNestedTags: 64,
  attributeNamePrefix: '',
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: false,
  cdataPropName: '#cdata',
  commentPropName: false,
  ignoreDeclaration: true,
  ignorePiTags: true,
  allowBooleanAttributes: false,
});

const PREDEFINED: Readonly<Record<string, string>> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

function validCodePoint(cp: number): boolean {
  return cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd)
    || (cp >= 0x10000 && cp <= 0x10ffff);
}

/** Decodes &amp; &lt; &gt; &quot; &apos; &#N; &#xH;. Any other '&' sequence → xml_invalid. */
export function decodeXmlEntities(s: string): string {
  if (!s.includes('&')) return s;
  return s.replace(/&([^;&]{0,12});?/g, (m, body: string) => {
    if (!m.endsWith(';')) throw invalid();
    const named = PREDEFINED[body];
    if (named !== undefined && Object.prototype.hasOwnProperty.call(PREDEFINED, body)) return named;
    let cp: number;
    if (/^#[0-9]{1,7}$/.test(body)) cp = Number.parseInt(body.slice(1), 10);
    else if (/^#x[0-9A-Fa-f]{1,6}$/.test(body)) cp = Number.parseInt(body.slice(2), 16);
    else throw invalid();
    if (!validCodePoint(cp)) throw invalid();
    return String.fromCodePoint(cp);
  });
}

type RawEntry = Record<string, unknown>;

function resolveName(qname: string, scope: ReadonlyMap<string, string>, isAttr: boolean): string {
  const colon = qname.indexOf(':');
  if (colon < 0) {
    if (isAttr) return qname;   // unprefixed attributes have no namespace
    const def = scope.get('') ?? '';
    return def === '' ? qname : `{${def}}${qname}`;
  }
  const prefix = qname.slice(0, colon);
  const local = qname.slice(colon + 1);
  if (local.length === 0 || local.includes(':')) throw invalid();
  if (prefix === 'xml') return `{http://www.w3.org/XML/1998/namespace}${local}`;
  const ns = scope.get(prefix);
  if (ns === undefined || ns === '') throw invalid();
  return `{${ns}}${local}`;
}

function convertElement(entry: RawEntry, parentScope: ReadonlyMap<string, string>, depth: number): XmlNode {
  if (depth > 64) throw rejected();
  const keys = Object.keys(entry).filter((k) => k !== ':@');
  if (keys.length !== 1) throw invalid();
  const qname = keys[0]!;
  const rawAttrs = (entry[':@'] ?? {}) as Record<string, unknown>;
  // Namespace declarations first.
  let scope: Map<string, string> | null = null;
  for (const [k, v] of Object.entries(rawAttrs)) {
    if (typeof v !== 'string') throw invalid();
    if (k === 'xmlns' || k.startsWith('xmlns:')) {
      scope ??= new Map(parentScope);
      const prefix = k === 'xmlns' ? '' : k.slice(6);
      const value = decodeXmlEntities(v);
      if (prefix !== '' && value === '') throw invalid();
      scope.set(prefix, value);
    }
  }
  const ns = scope ?? parentScope;
  const attrs: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawAttrs)) {
    if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
    attrs[resolveName(k, ns, true)] = decodeXmlEntities(v as string);
  }
  const children: XmlNode[] = [];
  let text = '';
  const content = entry[qname];
  if (!Array.isArray(content)) throw invalid();
  for (const item of content as RawEntry[]) {
    if (item === null || typeof item !== 'object') throw invalid();
    if ('#text' in item) {
      const t = item['#text'];
      text += decodeXmlEntities(typeof t === 'string' ? t : String(t));
    } else if ('#cdata' in item) {
      const parts = item['#cdata'];
      if (!Array.isArray(parts)) throw invalid();
      for (const p of parts as RawEntry[]) {
        const t = p?.['#text'];
        if (t !== undefined) text += typeof t === 'string' ? t : String(t);
      }
    } else {
      children.push(convertElement(item, ns, depth + 1));
    }
  }
  return { name: resolveName(qname, ns, false), attrs, children, text };
}

/** A DOCTYPE or ENTITY declaration opener, in any letter case. */
const DECLARATION_RE = /<!(?:DOCTYPE|ENTITY)/i;

/**
 * Walks `xml` in document order exactly as fast-xml-parser's scanner does and rejects a DOCTYPE/ENTITY token that
 * is not inside a comment, a CDATA section or a processing instruction (where it is inert text). The walk
 * mirrors the library's construct boundaries so that no differential can hide a declaration the library would honour:
 *  - `<!--` ends at the first '-->' searched from 4 characters after '<' ('<!-->' is not closed);
 *  - `<![` is CDATA and ends at the first ']]>' (anything other than the literal '<![CDATA[' is rejected as malformed);
 *  - `<?` ends at the first '?>' that is not inside a quoted string (quotes are tracked from the '?');
 *  - an opening tag ends at the first '>' outside quotes, and a closing tag at the first '>' (quotes are not tracked);
 *    a declaration opener anywhere inside a tag (e.g. an attribute value) is rejected, as before;
 *  - a comment, CDATA or PI opener inside a tag or inside another construct is just text and is not treated as one.
 * An unterminated comment, CDATA section or PI is rejected (xml_rejected); an unterminated tag falls back to a plain
 * scan of the remainder and otherwise leaves it to the parser (xml_invalid).
 */
function rejectDeclarations(xml: string): void {
  const len = xml.length;
  let i = xml.indexOf('<');
  while (i !== -1) {
    const c1 = xml.charCodeAt(i + 1);
    if (c1 === 63) { // '<?': a processing instruction (including '<?xml ...?>')
      let quote = 0;
      let end = -1;
      for (let j = i + 1; j < len; j++) {
        const c = xml.charCodeAt(j);
        if (quote !== 0) {
          if (c === quote) quote = 0;
        } else if (c === 34 || c === 39) {
          quote = c;
        } else if (c === 63 && xml.charCodeAt(j + 1) === 62) {
          end = j + 2;
          break;
        }
      }
      if (end === -1) throw rejected();
      i = xml.indexOf('<', end);
    } else if (c1 === 33 && xml.charCodeAt(i + 2) === 45 && xml.charCodeAt(i + 3) === 45) { // '<!--'
      const end = xml.indexOf('-->', i + 4);
      if (end === -1) throw rejected();
      i = xml.indexOf('<', end + 3);
    } else if (c1 === 33 && (xml.charCodeAt(i + 2) === 68 || /^<!(?:DOCTYPE|ENTITY)/i.test(xml.slice(i, i + 9)))) {
      throw rejected(); // '<!D...' is what the library hands to its DOCTYPE reader; '<!doctype' / '<!ENTITY' in any case
    } else if (c1 === 33 && xml.charCodeAt(i + 2) === 91) { // '<![': the library treats this as CDATA
      if (!xml.startsWith('<![CDATA[', i)) throw invalid();
      const end = xml.indexOf(']]>', i + 9);
      if (end === -1) throw rejected();
      i = xml.indexOf('<', end + 3);
    } else {
      let end = -1;
      if (c1 === 47) { // '</': a closing tag ends at the first '>'
        end = xml.indexOf('>', i);
      } else { // an opening tag ends at the first '>' outside quotes
        let quote = 0;
        for (let j = i + 1; j < len; j++) {
          const c = xml.charCodeAt(j);
          if (quote !== 0) {
            if (c === quote) quote = 0;
          } else if (c === 34 || c === 39) {
            quote = c;
          } else if (c === 62) {
            end = j;
            break;
          }
        }
      }
      if (end === -1) { // unterminated: the parser fails it; never let a declaration hide behind that
        if (DECLARATION_RE.test(xml.slice(i))) throw rejected();
        return;
      }
      if (DECLARATION_RE.test(xml.slice(i, end))) throw rejected();
      i = xml.indexOf('<', end + 1);
    }
  }
}

/**
 * Parses one XML document into an XmlNode tree with Clark names.
 * '<!DOCTYPE' or '<!ENTITY' (any case) outside a comment, CDATA section or processing instruction → upstream_unavailable{reason:'xml_rejected'}
 * (nothing is parsed; inside those constructs the text is inert and is kept verbatim, a comment's text is dropped);
 * an unterminated comment, CDATA section or processing instruction → 'xml_rejected';
 * malformed XML, an unbound prefix, an undeclared entity, more than one root, or no root → reason 'xml_invalid';
 * more than 64 nested elements → 'xml_rejected'.
 * Text is the concatenation of an element's direct text and CDATA, decoded, untrimmed.
 */
export function parseXml(xml: string): XmlNode {
  if (typeof xml !== 'string') throw invalid();
  rejectDeclarations(xml);
  let raw: unknown;
  try {
    raw = parser.parse(xml, true);
  } catch (e) {
    if (e instanceof Error && /nested tags/i.test(e.message)) throw rejected();
    throw invalid();
  }
  if (!Array.isArray(raw)) throw invalid();
  const roots: RawEntry[] = [];
  for (const item of raw as RawEntry[]) {
    if (item === null || typeof item !== 'object') throw invalid();
    if ('#text' in item) {
      if (String(item['#text']).trim() !== '') throw invalid();
      continue;
    }
    if ('#cdata' in item) throw invalid();
    roots.push(item);
  }
  if (roots.length !== 1) throw invalid();
  const base = new Map<string, string>([['', '']]);
  return convertElement(roots[0]!, base, 1);
}

/** First direct child with the given Clark name, or null. */
export function childNamed(node: XmlNode, name: string): XmlNode | null {
  for (const c of node.children) if (c.name === name) return c;
  return null;
}

/** All direct children with the given Clark name. */
export function childrenNamed(node: XmlNode, name: string): XmlNode[] {
  return node.children.filter((c) => c.name === name);
}
