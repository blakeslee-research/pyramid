// XML build/parse (DESIGN §6.11, C-8, C-10, SEC-27): DOCTYPE/ENTITY rejection in every position, no entity
// expansion, depth bombs, namespaces, single decoding, and an escaping builder.
import { describe, expect, it } from 'vitest';
import { BridgeError } from '../../../src/core/errors';
import { childNamed, childrenNamed, clark, decodeXmlEntities, el, escapeXml, NS, parseXml, renderXml } from '../../../src/protocols/dav/xml';

function reason(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof BridgeError) return `${e.code}:${e.detail.reason ?? ''}`;
    return `non-bridge:${String(e)}`;
  }
  return 'ok';
}

const REJECTED = 'upstream_unavailable:xml_rejected';
const INVALID = 'upstream_unavailable:xml_invalid';

describe('parseXml: DOCTYPE and ENTITY are rejected before parsing', () => {
  it.each([
    ['billion laughs', '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><a>&lol2;</a>'],
    ['XXE file', '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'],
    ['XXE http', '<!DOCTYPE a [<!ENTITY x SYSTEM "https://evil.tld/x">]><a>&x;</a>'],
    ['parameter entity', '<!DOCTYPE a [<!ENTITY % p SYSTEM "https://evil.tld/p.dtd"> %p;]><a/>'],
    ['external DTD', '<!DOCTYPE a SYSTEM "https://evil.tld/a.dtd"><a/>'],
    ['public DTD', '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd"><a/>'],
    ['lowercase doctype', '<!doctype a><a/>'],
    ['mixed-case doctype', '<!DocType a><a/>'],
    ['bare ENTITY', '<!ENTITY x "y"><a/>'],
    ['lowercase entity decl', '<!entity x "y"><a/>'],
    ['doctype after leading whitespace and BOM', '\uFEFF  \n<!DOCTYPE a><a/>'],
    ['doctype after a comment', '<!-- x --><!DOCTYPE a><a/>'],
    ['doctype after the root', '<a/><!DOCTYPE a>'],
    ['doctype inside the root', '<a><!DOCTYPE a></a>'],
    ['doctype in an attribute', '<a b="<!DOCTYPE a>"/>'],
    ['entity in a multistatus', '<d:multistatus xmlns:d="DAV:"><!ENTITY x "y"><d:response/></d:multistatus>'],
  ])('%s → xml_rejected', (_l, xml) => {
    expect(reason(() => parseXml(xml))).toBe(REJECTED);
  });

  it.each([
    ['doctype after a CDATA section', '<a><![CDATA[x]]><!DOCTYPE a></a>'],
    ['mixed-case doctype after a CDATA section', '<a><![CDATA[x]]><!DoCtYpE a></a>'],
    ['mixed-case entity after a comment', '<a><!-- x --><!EnTiTy x "y"></a>'],
    ['doctype after a processing instruction', '<a><?pi x?><!DOCTYPE a></a>'],
    ['doctype after the XML declaration and a comment', '<?xml version="1.0"?><!-- c --><!DOCTYPE a [<!ENTITY x "y">]><a/>'],
    ['entity inside a doctype after CDATA', '<a><![CDATA[<!DOCTYPE]]></a><!DOCTYPE a [<!ENTITY x "y">]>'],
    ['doctype in a closing tag', '<a></a <!DOCTYPE a>>'],
    ['entity in a single-quoted attribute', "<a b='<!ENTITY x>'/>"],
  ])('%s → xml_rejected', (_l, xml) => {
    expect(reason(() => parseXml(xml))).toBe(REJECTED);
  });

  it('does not expand entities even without a DOCTYPE (undeclared entities are invalid)', () => {
    for (const xml of ['<a>&lol;</a>', '<a>&nbsp;</a>', '<a>&copy;</a>', '<a b="&x;"/>', '<a>&amp</a>', '<a>&#65</a>', '<a>&;</a>', '<a>&#;</a>', '<a>&#x;</a>', '<a>&AMP;</a>']) {
      expect(reason(() => parseXml(xml)), xml).toBe(INVALID);
    }
  });
});

// The rejection scan walks the document in order exactly as fast-xml-parser does, skipping comments, CDATA sections and
// processing instructions (inert text) and rejecting a declaration anywhere else. Decision: DOCTYPE text inside a comment
// is accepted (the library drops comment text and never reads a declaration from it), as is text inside a PI.
describe('parseXml: structure-aware DOCTYPE/ENTITY rejection', () => {
  it('accepts DOCTYPE/ENTITY text inside CDATA and returns it verbatim', () => {
    expect(parseXml('<a><![CDATA[<!DOCTYPE a [<!ENTITY x "y">]>]]></a>').text).toBe('<!DOCTYPE a [<!ENTITY x "y">]>');
    expect(parseXml('<a><![CDATA[<!doctype x><!EnTiTy y>&amp;&bogus;]]></a>').text).toBe('<!doctype x><!EnTiTy y>&amp;&bogus;');
    expect(parseXml('<a>pre<![CDATA[<!DOCTYPE]]>post&amp;</a>').text).toBe('pre<!DOCTYPE' + 'post&');
  });

  it('keeps hostile calendar-data in CDATA intact (an invitation description cannot deny service)', () => {
    const ics = 'BEGIN:VEVENT\r\nUID:1\r\nDESCRIPTION:<!DOCTYPE html><!ENTITY x "y">\r\nEND:VEVENT';
    const doc = '<?xml version="1.0" encoding="UTF-8"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
      + `<d:response><d:href>/e.ics</d:href><d:propstat><d:prop><c:calendar-data><![CDATA[${ics}]]></c:calendar-data></d:prop>`
      + '<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>';
    const data = childNamed(childNamed(childNamed(childNamed(parseXml(doc), '{DAV:}response')!, '{DAV:}propstat')!, '{DAV:}prop')!,
      `{${NS.CALDAV}}calendar-data`);
    expect(data?.text).toBe(ics.replace(/\r\n/g, '\n'));   // the library normalizes CRLF
  });

  it('accepts DOCTYPE text inside a comment (dropped) and inside a processing instruction', () => {
    const n = parseXml('<a>x<!-- <!DOCTYPE a [<!ENTITY x "y">]> -->y</a>');
    expect(n.text).toBe('xy');
    expect(reason(() => parseXml('<?pi <!DOCTYPE a> ?><a/>'))).toBe('ok');
    expect(reason(() => parseXml('<?xml version="1.0"?><a><?pi <!ENTITY x "y"> ?></a>'))).toBe('ok');
  });

  it('handles interleaved comment, CDATA and PI openers in document order', () => {
    // A comment opener inside CDATA does not start a comment: the CDATA ends first.
    expect(parseXml('<a><![CDATA[<!-- ]]><b/></a>').children).toHaveLength(1);
    expect(reason(() => parseXml('<a><![CDATA[<!-- ]]></a><!DOCTYPE x>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><![CDATA[<!-- ]]><!DOCTYPE x> --></a>'))).toBe(REJECTED);
    // A CDATA opener inside a comment does not start CDATA: the comment ends first.
    expect(parseXml('<a><!-- <![CDATA[ -->t<![CDATA[ x ]]></a>').text).toBe('t x ');
    expect(reason(() => parseXml('<a><!-- <![CDATA[ --><!DOCTYPE x></a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><!-- <![CDATA[ --><!DOCTYPE x> ]]></a>'))).toBe(REJECTED);
    // A PI opener inside CDATA or a comment is inert text.
    expect(reason(() => parseXml('<a><![CDATA[<?]]></a><!DOCTYPE x>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><!-- <? --><!DOCTYPE x> ?></a>'))).toBe(REJECTED);
    // A comment/CDATA opener inside a PI is inert text, and the PI's quoted '?>' does not end it (as in the library).
    expect(reason(() => parseXml('<?a " ?> <!-- " ?><a/><!DOCTYPE x> -->'))).toBe(REJECTED);
    expect(reason(() => parseXml('<?a " ?> <![CDATA[ " ?><a/><!DOCTYPE x> ]]>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<?a <!-- ?><a/><!DOCTYPE x> -->'))).toBe(REJECTED);
    expect(reason(() => parseXml('<?a " ?> <!-- " ?><a/>'))).not.toBe(REJECTED);   // the walk accepts it; the parser decides
    // A comment/CDATA/PI opener inside an attribute value is not a construct either (the tag scan is quote-aware).
    expect(reason(() => parseXml('<a b="<!--"><!DOCTYPE x></a>-->'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a b="<![CDATA["><!DOCTYPE x></a>]]>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a b=\'<?\'><!DOCTYPE x></a>?>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a b=">"><!DOCTYPE x></a>'))).toBe(REJECTED);
    // '<!-->' and '<!--->' are not closed by their own dashes.
    expect(reason(() => parseXml('<a><!--><b/></a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><!---><!DOCTYPE x></a>'))).toBe(REJECTED);
    // The first '-->' / ']]>' ends the construct; a later declaration is outside it.
    expect(reason(() => parseXml('<a><!-- x --><!DOCTYPE y> --></a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><![CDATA[ x ]]><!DOCTYPE y>]]></a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><!-- 1 --><![CDATA[ 2 ]]><?p 3?><b/></a>'))).toBe('ok');
  });

  it('rejects an unterminated comment, CDATA section or processing instruction', () => {
    for (const xml of [
      '<a><!-- x</a>', '<a><!-- <!DOCTYPE x></a>', '<a><!-- x --', '<a><![CDATA[x</a>', '<a><![CDATA[<!DOCTYPE x>',
      '<a><![CDATA[x]]', '<a><?pi x</a>', '<a><?pi <!DOCTYPE x></a>', '<a><?pi "?></a>', "<a><?pi '?></a>", '<?xml version="1.0"<a/>',
    ]) {
      expect(reason(() => parseXml(xml)), xml).toBe(REJECTED);
    }
  });

  it('treats an unterminated tag as malformed unless a declaration follows it', () => {
    expect(reason(() => parseXml('<a'))).toBe(INVALID);
    expect(reason(() => parseXml('<a><b '))).toBe(INVALID);
    expect(reason(() => parseXml('<a></a'))).toBe(INVALID);
    expect(reason(() => parseXml('<a b="x'))).toBe(INVALID);
    expect(reason(() => parseXml('<a b="x <!DOCTYPE y>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a></a <!DOCTYPE y'))).toBe(REJECTED);
  });

  it('rejects a `<![` section that is not a CDATA section as malformed', () => {
    expect(reason(() => parseXml('<a><![x]]></a>'))).toBe(INVALID);
    expect(reason(() => parseXml('<a><![cdata[x]]></a>'))).toBe(INVALID);
    expect(reason(() => parseXml('<a><![ <!DOCTYPE x> ]]></a>'))).toBe(INVALID);
  });

  it('rejects a DOCTYPE after the root element and in any letter case outside the inert constructs', () => {
    expect(reason(() => parseXml('<a/><!DOCTYPE a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a/><!-- c --><!DOCTYPE a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><![CDATA[x]]></a><!doctype a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a/><!DoCtYpE a>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a/><!eNtItY x "y">'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a/><!Dfoo>'))).toBe(REJECTED);
    expect(reason(() => parseXml('<a><b/><!ENTITY x "y"></a>'))).toBe(REJECTED);
  });

  it('stays linear on a long document made of many constructs', () => {
    const body = '<![CDATA[<!DOCTYPE]]><!-- <!ENTITY --><?p <!DOCTYPE ?><b a="1">t</b>'.repeat(5000);
    const t0 = Date.now();
    expect(parseXml(`<a>${body}</a>`).children).toHaveLength(5000);
    expect(Date.now() - t0).toBeLessThan(5000);
  });
});

describe('parseXml: entity decoding (predefined and numeric only, exactly once)', () => {
  it('decodes the five predefined entities and numeric references in text and attributes', () => {
    const n = parseXml('<a q="&quot;&apos;&lt;&gt;&amp;&#65;&#x42;">&lt;&gt;&amp;&quot;&apos;&#10;&#x1F642;</a>');
    expect(n.attrs.q).toBe('"\'<>&AB');
    expect(n.text).toBe('<>&"\'\n🙂');
  });

  it('never double-decodes', () => {
    expect(parseXml('<a>&amp;lt;</a>').text).toBe('&lt;');
    expect(parseXml('<a>&#38;lt;</a>').text).toBe('&lt;');
    expect(parseXml('<a>&amp;amp;</a>').text).toBe('&amp;');
    expect(parseXml('<a b="&amp;quot;"/>').attrs.b).toBe('&quot;');
  });

  it.each(['&#0;', '&#x0;', '&#1;', '&#xD800;', '&#xDFFF;', '&#xFFFE;', '&#xFFFF;', '&#x110000;', '&#99999999;', '&#x-1;', '&#12a;'])(
    'rejects the invalid character reference %s', (ref) => {
      expect(reason(() => parseXml(`<a>${ref}</a>`))).toBe(INVALID);
    },
  );

  it('decodeXmlEntities is the same strict decoder', () => {
    expect(decodeXmlEntities('plain')).toBe('plain');
    expect(decodeXmlEntities('a&amp;b&#x41;')).toBe('a&bA');
    expect(reason(() => decodeXmlEntities('&bogus;'))).toBe(INVALID);
    expect(reason(() => decodeXmlEntities('&toString;'))).toBe(INVALID);
    expect(reason(() => decodeXmlEntities('&__proto__;'))).toBe(INVALID);
    expect(reason(() => decodeXmlEntities('& amp;'))).toBe(INVALID);
  });

  it('keeps CDATA verbatim (no entity decoding inside)', () => {
    expect(parseXml('<a><![CDATA[&lt; <b> & ]]></a>').text).toBe('&lt; <b> & ');
    expect(parseXml('<a>x<![CDATA[&amp;]]>y</a>').text).toBe('x&amp;y');
  });
});

describe('parseXml: structure limits', () => {
  const nest = (n: number): string => `${'<a>'.repeat(n)}x${'</a>'.repeat(n)}`;

  it('accepts 64 nested elements and rejects 65 (xml_rejected)', () => {
    expect(reason(() => parseXml(nest(64)))).toBe('ok');
    expect(reason(() => parseXml(nest(65)))).toBe(REJECTED);
  });

  it('rejects a deep nesting bomb quickly', () => {
    const t0 = Date.now();
    expect(reason(() => parseXml(nest(100_000)))).toBe(REJECTED);
    expect(reason(() => parseXml('<a>'.repeat(100_000)))).not.toBe('ok');
    expect(Date.now() - t0).toBeLessThan(5_000);
  });

  it('handles a wide document and a large text node', () => {
    const wide = `<r>${'<i>v</i>'.repeat(20_000)}</r>`;
    expect(parseXml(wide).children).toHaveLength(20_000);
    const big = `<r>${'x'.repeat(2_000_000)}</r>`;
    expect(parseXml(big).text.length).toBe(2_000_000);
  });

  it.each([
    ['empty', ''], ['whitespace', '   '], ['text only', 'hello'], ['two roots', '<a/><b/>'], ['text before root', 'junk<a/>'],
    ['unclosed', '<a><b></a>'], ['mismatched', '<a></b>'], ['unterminated', '<a'], ['bad attribute', '<a b=c/>'], ['duplicate attr', '<a b="1" b="2"/>'],
    ['CDATA at top level', '<![CDATA[x]]><a/>'], ['non-string', 42 as unknown as string], ['a second root after junk', '<a/>junk<b/>'],
  ])('rejects malformed input (%s) as xml_invalid', (_l, xml) => {
    expect(reason(() => parseXml(xml))).toBe(INVALID);
  });

  it('tolerates (documented) a few well-formedness slips of the underlying parser that carry no structure', () => {
    // fast-xml-parser 5.12.0's validator accepts these; none can add elements, entities or namespaces.
    expect(parseXml('<a/>junk')).toEqual({ name: 'a', attrs: {}, children: [], text: '' });
    expect(parseXml('<a b="<"/>').attrs.b).toBe('<');
    expect(parseXml('<a>\u0001</a>').text).toBe('\u0001'); // raw C0 passes through; callers sanitize text (§6.8)
  });

  it('ignores the XML declaration, processing instructions and comments', () => {
    const n = parseXml('<?xml version="1.0" encoding="UTF-8"?>\n<?pi x?><!-- c --><a><!-- inner -->t<?pi y?></a>\n');
    expect(n).toEqual({ name: 'a', attrs: {}, children: [], text: 't' });
  });

  it('is not confused by an encoding declaration (the input is already a JS string)', () => {
    expect(parseXml('<?xml version="1.0" encoding="UTF-16"?><a>é</a>').text).toBe('é');
  });

  it('keeps text untrimmed and digit-only text as strings', () => {
    const n = parseXml('<a><b>  007 \r\n</b><c>1</c><d>true</d></a>');
    expect(childNamed(n, 'b')!.text).toBe('  007 \n');
    expect(childNamed(n, 'c')!.text).toBe('1');
    expect(childNamed(n, 'd')!.text).toBe('true');
  });
});

describe('parseXml: namespaces', () => {
  it('resolves prefixes and default namespaces into Clark names', () => {
    const n = parseXml('<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><c:calendar-data>x</c:calendar-data>'
      + '<cs:getctag xmlns:cs="http://calendarserver.org/ns/">1</cs:getctag><x xmlns="http://apple.com/ns/ical/"><y/></x></d:response></d:multistatus>');
    expect(n.name).toBe('{DAV:}multistatus');
    const r = n.children[0]!;
    expect(r.name).toBe('{DAV:}response');
    expect(r.children.map((c) => c.name)).toEqual(['{urn:ietf:params:xml:ns:caldav}calendar-data', '{http://calendarserver.org/ns/}getctag', '{http://apple.com/ns/ical/}x']);
    expect(r.children[2]!.children[0]!.name).toBe('{http://apple.com/ns/ical/}y');
  });

  it('a default namespace on the root (iCloud style) applies to unprefixed descendants', () => {
    const n = parseXml('<multistatus xmlns="DAV:"><response><href>/a/</href></response></multistatus>');
    expect(n.name).toBe('{DAV:}multistatus');
    expect(n.children[0]!.children[0]!.name).toBe('{DAV:}href');
  });

  it('a prefix rebinding in a child shadows the parent binding only in that subtree', () => {
    const n = parseXml('<p:a xmlns:p="DAV:"><p:b xmlns:p="urn:other"><p:c/></p:b><p:d/></p:a>');
    expect(n.children[0]!.name).toBe('{urn:other}b');
    expect(n.children[0]!.children[0]!.name).toBe('{urn:other}c');
    expect(n.children[1]!.name).toBe('{DAV:}d');
  });

  it('xmlns="" undeclares the default namespace', () => {
    const n = parseXml('<a xmlns="DAV:"><b xmlns=""><c/></b></a>');
    expect(n.children[0]!.name).toBe('b');
    expect(n.children[0]!.children[0]!.name).toBe('c');
  });

  it('unprefixed names without a default namespace stay bare; a look-alike namespace is a different name', () => {
    expect(parseXml('<href>/x/</href>').name).toBe('href');
    expect(parseXml('<d:href xmlns:d="DAV: ">/x/</d:href>').name).toBe('{DAV: }href');
    expect(parseXml('<d:href xmlns:d="dav:">/x/</d:href>').name).toBe('{dav:}href');
  });

  it('resolves prefixed attributes; unprefixed attributes have no namespace; xml: is predefined', () => {
    const n = parseXml('<a xmlns:x="urn:x" x:k="1" k="2" xml:lang="en"/>');
    expect(n.attrs).toEqual({ '{urn:x}k': '1', k: '2', '{http://www.w3.org/XML/1998/namespace}lang': 'en' });
  });

  it.each([
    ['an unbound element prefix', '<d:a/>'], ['an unbound attribute prefix', '<a q:b="1"/>'], ['an empty prefix binding', '<p:a xmlns:p=""/>'],
    ['a double colon', '<a:b:c xmlns:a="urn:a"/>'], ['an empty local name', '<a: xmlns:a="urn:a"/>'],
    ['a prefix bound only in a sibling', '<r><a xmlns:p="urn:p"/><p:b/></r>'],
  ])('rejects %s', (_l, xml) => {
    expect(reason(() => parseXml(xml))).toBe(INVALID);
  });
});

describe('childNamed / childrenNamed / clark', () => {
  it('select direct children by Clark name', () => {
    const n = parseXml('<d:r xmlns:d="DAV:"><d:x>1</d:x><d:y/><d:x>2</d:x><z><d:x>deep</d:x></z></d:r>');
    expect(childNamed(n, '{DAV:}x')!.text).toBe('1');
    expect(childrenNamed(n, '{DAV:}x').map((c) => c.text)).toEqual(['1', '2']);
    expect(childNamed(n, '{DAV:}missing')).toBeNull();
    expect(clark(NS.DAV, 'href')).toBe('{DAV:}href');
    expect(clark('', 'href')).toBe('href');
  });
});

describe('renderXml and escapeXml', () => {
  it('renders the §9.4 discovery body exactly', () => {
    expect(renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'current-user-principal')])]), { d: NS.DAV }))
      .toBe('<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>');
  });

  it('declares every prefix on the root, supports a default namespace and attributes, drops null children', () => {
    const xml = renderXml(el(NS.CALDAV, 'calendar-query', [
      el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), null]),
      el(NS.CALDAV, 'filter', [el(NS.CALDAV, 'comp-filter', [el(NS.CALDAV, 'time-range', [], { start: '20261101T000000Z', end: '20261201T000000Z' })], { name: 'VCALENDAR' })]),
    ]), { d: NS.DAV, '': NS.CALDAV });
    expect(xml).toBe('<calendar-query xmlns:d="DAV:" xmlns="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/></d:prop><filter>'
      + '<comp-filter name="VCALENDAR"><time-range start="20261101T000000Z" end="20261201T000000Z"/></comp-filter></filter></calendar-query>');
    expect(parseXml(xml).name).toBe('{urn:ietf:params:xml:ns:caldav}calendar-query');
  });

  it('escapes & < > " \' and CR in text and attributes, and round-trips through parseXml', () => {
    const nasty = 'a&b<c>d"e\'f\r\ng]]><!DOCTYPE x><![CDATA[';
    const xml = renderXml(el(NS.DAV, 'href', [nasty], { t: nasty }), { d: NS.DAV });
    expect(xml).not.toContain('<!DOCTYPE');
    expect(xml).not.toContain(']]>');
    const n = parseXml(xml);
    expect(n.text).toBe(nasty);
    expect(n.attrs.t).toBe(nasty);
    expect(escapeXml('&<>"\'\r')).toBe('&amp;&lt;&gt;&quot;&apos;&#13;');
  });

  it('a text value cannot inject elements (href injection into a multiget)', () => {
    const xml = renderXml(el(NS.DAV, 'href', ['/a.vcf</d:href><d:href>/etc/passwd']), { d: NS.DAV });
    const n = parseXml(xml);
    expect(n.children).toEqual([]);
    expect(n.text).toBe('/a.vcf</d:href><d:href>/etc/passwd');
  });

  it.each(['\u0000', '\u0001', '\u000b', '\u000c', '\u001f', '\uFFFE', '\uFFFF', '\ud800', 'a\udc00', '\ud800x'])(
    'refuses a character XML cannot carry (%j) with internal', (ch) => {
      expect(reason(() => escapeXml(`x${ch}`))).toBe('internal:');
      expect(reason(() => renderXml(el(NS.DAV, 'a', [`x${ch}`]), { d: NS.DAV }))).toBe('internal:');
    },
  );

  it('accepts tabs, newlines and astral characters', () => {
    expect(escapeXml('\t\n🙂')).toBe('\t\n🙂');
  });

  it.each([
    ['an invalid local name', el(NS.DAV, 'a b'), { d: NS.DAV }],
    ['a local name with a colon', el(NS.DAV, 'x:y'), { d: NS.DAV }],
    ['an injected element name', el(NS.DAV, 'a><evil/'), { d: NS.DAV }],
    ['an undeclared namespace', el('urn:nope', 'a'), { d: NS.DAV }],
    ['an xmlns attribute', el(NS.DAV, 'a', [], { xmlns: 'urn:evil' }), { d: NS.DAV }],
    ['an xmlns:p attribute', el(NS.DAV, 'a', [], { 'xmlns:p': 'urn:evil' }), { d: NS.DAV }],
    ['an attribute name injection', el(NS.DAV, 'a', [], { 'b="1" c': 'x' }), { d: NS.DAV }],
    ['a reserved xml prefix', el(NS.DAV, 'a'), { xmlfoo: NS.DAV }],
    ['an invalid prefix', el(NS.DAV, 'a'), { 'd d': NS.DAV }],
    ['an empty namespace', el(NS.DAV, 'a'), { d: '' }],
    ['a namespace with a bad character', el(NS.DAV, 'a'), { d: 'DAV:\u0000' }],
  ])('refuses %s', (_l, node, prefixes) => {
    expect(reason(() => renderXml(node, prefixes))).toBe('internal:');
  });

  it('refuses excessive nesting', () => {
    let node = el(NS.DAV, 'leaf');
    for (let i = 0; i < 40; i++) node = el(NS.DAV, 'n', [node]);
    expect(reason(() => renderXml(node, { d: NS.DAV }))).toBe('internal:');
  });

  it('escapes namespace URIs in declarations', () => {
    expect(renderXml(el('urn:a"b', 'x'), { p: 'urn:a"b' })).toBe('<p:x xmlns:p="urn:a&quot;b"/>');
  });

  it('el copies attrs and filters children', () => {
    const attrs = { a: '1' };
    const n = el(NS.DAV, 'x', [null, 't', null], attrs);
    attrs.a = '2';
    expect(n).toEqual({ el: [NS.DAV, 'x'], attrs: { a: '1' }, children: ['t'] });
  });
});
