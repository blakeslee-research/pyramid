// The link-rendering rule for the HTML-to-text conversion (src/core/link-render.ts): byte-identity with today's output
// for the links today's rule keeps, the new rules from both sides, marker unforgeability (sentinels, the count check and
// the plain-mode fallback), the risky html-to-text structures, the budget, and module hygiene. The tests drive the REAL
// html-to-text, configured as src/core/content.ts configures it (its options are not exported, so they are restated
// below and tied to the real htmlToSafeText), with safeAnchor in place of the built-in anchor formatter, run exactly the
// way the wiring runs it: beginLinkRun(false) → convert → finishLinkRun; when the result asks for a second pass (more
// unsubscribe links than the allowance) once more with beginLinkRun(false, { prior }); on null a plain-mode rerun with
// the same prior. Then: tel: addresses, the text before a link, the folded word list and the joined
// link text, the 2,048 limit, the last three, the plain part's addresses, and every bound of the work.
// Unusual characters are built from code points.
import { compile, type DomNode, type FormatCallback, type HtmlToTextOptions } from 'html-to-text';
import { describe, expect, it } from 'vitest';
import { htmlToSafeText, sanitizeText, styleIsHidden } from '../../../src/core/content';
import * as linkRender from '../../../src/core/link-render';
import {
  beginLinkRun, classifyHref, finishLinkRun, LINK_LIMITS, LINK_MARKERS, LINK_SENTINELS, neutralizeMarkers, safeAnchor,
  UNSUBSCRIBE_LINK_WORDS,
} from '../../../src/core/link-render';
import { SRC_FILES, moduleRefsOf, resolveSpec, stripSource } from '../../security/scan-lib';
import * as NL from '../../fixtures/mail/mime/newsletters';

const ch = (cp: number): string => String.fromCodePoint(cp);
const OPEN = ch(0xe000);
const CLOSE = ch(0xe001);
const L = ch(0x27ea);
const R = ch(0x27eb);
const GL = ch(0x00ab);
const GR = ch(0x00bb);
const NBSP = ch(0x00a0);
const OMITTED = `${L}link address omitted${R}`;
const ALL_MARKERS = Object.values(LINK_MARKERS);

// ------------------------------------------------------------------------------------------------
// Today's options, restated from src/core/content.ts (HTML_OPTIONS, SKIP_TAGS, MAX_LINK_CHARS, hiddenAware).

const SKIP_TAGS = [
  'head', 'style', 'script', 'noscript', 'template', 'svg', 'img', 'iframe', 'object', 'picture', 'video', 'audio',
  'form', 'button', 'input', 'select', 'map',
] as const;

function isHiddenElement(elem: DomNode): boolean {
  const a = elem.attribs ?? {};
  if (Object.prototype.hasOwnProperty.call(a, 'hidden')) return true;
  const aria = a['aria-hidden'];
  if (typeof aria === 'string' && aria.trim().toLowerCase() === 'true') return true;
  const style = a.style;
  return typeof style === 'string' && styleIsHidden(style);
}

const hiddenAware: FormatCallback = (elem, walk, builder) => {
  if (isHiddenElement(elem)) return;
  const attribs = { ...(elem.attribs ?? {}) };
  delete attribs.hidden;
  delete attribs['aria-hidden'];
  delete attribs.style;
  const probe = Object.assign(Object.create(Object.getPrototypeOf(elem) as object | null) as DomNode, elem, { attribs });
  const def = builder.picker.pick1(probe);
  const format = def.format !== undefined && def.format !== 'hiddenAware' ? builder.options.formatters[def.format] : undefined;
  if (format) format(elem, walk, builder, def.options ?? {});
  else walk(elem.children, builder);
};

const tail = [
  { selector: '[style]', format: 'hiddenAware' },
  { selector: '[aria-hidden]', format: 'hiddenAware' },
  { selector: '[hidden]', format: 'hiddenAware' },
];

const TODAY_OPTIONS: HtmlToTextOptions = {
  wordwrap: false,
  limits: { maxDepth: 256 },
  formatters: { hiddenAware },
  selectors: [
    ...SKIP_TAGS.map((t) => ({ selector: t, format: 'skip' })),
    {
      selector: 'a',
      format: 'anchor',
      options: { linkBrackets: ['[', ']'], pathRewrite: (p: string): string => (typeof p === 'string' && p.length <= 200 ? p : '') },
    },
    ...tail,
  ],
};

// The wiring: `a` → safeAnchor, formatters gain it; the whole document is converted (no base element), `title` is
// skipped instead of `head`, and `head` gets headAware (a well-placed head is skipped, any other walked).
const NEW_SKIP_TAGS = ['title', ...SKIP_TAGS.filter((t) => t !== 'head')];
function isWellPlacedHead(elem: DomNode): boolean {
  const parent = elem.parent;
  const atTop = parent === null || parent === undefined || parent.type === 'root'
    || (parent.type === 'tag' && parent.name === 'html' && (parent.parent === null || parent.parent === undefined || parent.parent.type === 'root'));
  if (!atTop) return false;
  let sibling = elem.prev as DomNode | null | undefined;
  for (let seen = 0; sibling !== null && sibling !== undefined; seen += 1) {
    if (seen >= 64) return true;
    if (sibling.type === 'tag' || sibling.type === 'script' || sibling.type === 'style') return false;
    sibling = sibling.prev as DomNode | null | undefined;
  }
  return true;
}
const headAware: FormatCallback = (elem, walk, builder) => {
  if (isWellPlacedHead(elem)) return;
  walk(elem.children, builder);
};
const NEW_OPTIONS: HtmlToTextOptions = {
  baseElements: { selectors: [], returnDomByDefault: true },
  wordwrap: false,
  limits: { maxDepth: 256 },
  formatters: { hiddenAware, safeAnchor, headAware },
  selectors: [
    ...NEW_SKIP_TAGS.map((t) => ({ selector: t, format: 'skip' })), { selector: 'a', format: 'safeAnchor' },
    { selector: 'head', format: 'headAware' }, ...tail,
  ],
};

const todayConvert = compile(TODAY_OPTIONS);
const newConvert = compile(NEW_OPTIONS);

/**
 * Today's conversion: the frozen restatement of the options before the link rule (before the wiring, the tie block
 * proved it equal to the real htmlToSafeText over its corpus; the recorded results came from that function).
 */
const today = (html: string): string => sanitizeText(todayConvert(html));

interface Rendered { text: string; fallback: boolean; annotationVisibleChars: number; raw: string; conversions: number }

/** The conversion as the wiring runs it (src/core/content.ts convertLinks), then sanitizeText (as htmlToSafeText does). */
function render(html: string, o: { plainPart?: string } = {}): Rendered {
  let conversions = 0;
  const convert = (run: ReturnType<typeof beginLinkRun>): string => {
    conversions += 1;
    return newConvert(html, run);
  };
  const first = beginLinkRun(false, o.plainPart !== undefined ? { plainPart: o.plainPart } : {});
  let raw = convert(first);
  let done = finishLinkRun(first, raw);
  if (done !== null && done.secondPass) {
    const second = beginLinkRun(false, { prior: first });
    raw = convert(second);
    done = finishLinkRun(second, raw);
  }
  if (done !== null) return { text: sanitizeText(done.text), fallback: false, annotationVisibleChars: done.annotationVisibleChars, raw, conversions };
  const plain = beginLinkRun(true, { prior: first });
  const praw = convert(plain);
  const p = finishLinkRun(plain, praw);
  if (p === null) throw new Error('plain mode returned null');
  return { text: sanitizeText(p.text), fallback: true, annotationVisibleChars: p.annotationVisibleChars, raw: praw, conversions };
}
const out = (html: string): string => render(html).text;

/** Every ⟪…⟫ span in a text; each must be a server marker. */
function markersIn(s: string): string[] {
  return [...s.matchAll(new RegExp(`${L}[^${L}${R}]*${R}`, 'g'))].map((m) => m[0]);
}
function count(s: string, needle: string): number {
  return s.split(needle).length - 1;
}
function assertClean(s: string): void {
  expect(s.includes(OPEN) || s.includes(CLOSE)).toBe(false);
  const ms = markersIn(s);
  for (const m of ms) expect(ALL_MARKERS).toContain(m);
  expect(count(s, L)).toBe(ms.length);
  expect(count(s, R)).toBe(ms.length);
}

const url = (n: number, prefix = 'https://example.org/'): string => `${prefix}${'a'.repeat(n - prefix.length)}`;
const track = (n: number): string => url(n, 'https://t.example.com/c?u=');

function rng(seed: number): (n: number) => number {
  let s = seed >>> 0;
  return (n: number): number => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s % n;
  };
}

// ------------------------------------------------------------------------------------------------

describe('the restated new options are the wired htmlToSafeText (tie to the real function)', () => {
  const corpus = [
    '<a href="https://example.org/x">link</a>', `<a href="${url(201)}">click</a>`, '<a style="color:red" href="https://example.org/y">styled</a>',
    '<a href="/rel">r</a>', '<a href="mailto:a@b.test">m</a>', '<a href="https://a.test/"><img src="https://t.test/p.gif"></a>',
    '<h1><a href="https://a.test/">big</a></h1>', '<pre>x<a href="https://a.test/">t</a>y</pre>', '<a href="javascript:alert(1)">j</a>',
    '<div style="display:none"><a href="https://a.test/">SECRET</a></div>ok', `${'<div>'.repeat(300)}<a href="https://a.test/">deep</a>`,
    '<table><tr><td><a href="https://a.test/">c</a></td></tr></table>', '<a href="https://a.test/"><p>p</p></a>after',
    // nested and misplaced document tags, a title, tel:, four unsubscribe links (two passes), a sentinel
    '<p>V</p><div style="display:none"><body>H</body></div>', '<html><head><title>T</title></head><body><p>A</p><head><p>B</p></head></body></html>',
    '<html><title>T</title><body>b</body></html>', '<a href="tel:+44 20 7946 0958">Call</a>',
    [1, 2, 3, 4].map((i) => `<p><a href="${url(300)}${i}">Unsubscribe ${i}</a></p>`).join(''),
    `<p>${OPEN}x</p>${[1, 2, 3, 4].map((i) => `<p>To unsubscribe <a href="${url(300)}${i}">click ${i}</a></p>`).join('')}`,
  ];
  it.each(corpus)('%s', (html) => {
    expect(render(html).text).toBe(htmlToSafeText(html, 10_000_000).text);
  });
});

describe('(a) links today\'s rule keeps render byte-identically', () => {
  const cases: [string, string][] = [
    ['short https', '<p>See <a href="https://example.org/x">the page</a> now.</p>'],
    ['short http', '<a href="http://example.org/x?y=1&amp;z=2">old site</a>'],
    ['same as text', '<a href="https://example.org/x">https://example.org/x</a>'],
    ['exactly 200', `<a href="${url(200)}">click</a>`],
    ['fragment only', '<a href="#top">back to top</a>'],
    ['empty href', '<a href="">nothing</a>'],
    ['no href (name only)', '<a name="anchor">named</a> and <a id="x">id</a>'],
    ['heading', '<h1><a href="https://example.org/">big text</a></h1><h3>x <a href="https://example.org/h">y</a></h3>'],
    ['list', '<ul><li><a href="https://example.org/1">one</a></li><li><a href="https://example.org/2">two</a></li></ul>'],
    ['ordered list', '<ol><li><a href="https://example.org/1">one</a></li></ol>'],
    ['blockquote', '<blockquote><p>q <a href="https://example.org/q">quoted</a></p></blockquote>'],
    ['table', '<table><tr><td><a href="https://example.org/a">a</a></td><td>u</td></tr><tr><th><a href="https://example.org/h">head</a></th></tr></table>'],
    ['nested table', '<table><tr><td><table><tr><td><a href="https://example.org/n">inner</a></td></tr></table></td></tr></table>'],
    ['link wrapping blocks', '<a href="https://example.org/b"><div>block</div><p>para</p></a>after'],
    ['adjacent links', '<a href="https://a.example/">a</a><a href="https://b.example/">b</a> <a href="https://c.example/">c</a>'],
    ['styled link', '<a style="color:red" href="https://example.org/y">styled</a>'],
    ['aria-hidden=false link', '<a aria-hidden="false" href="https://example.org/y">shown</a>'],
    ['hidden link', 'before <a href="https://example.org/SECRET" style="display:none">SECRET</a> after'],
    ['link in hidden block', 'before <div hidden><a href="https://example.org/">SECRET</a></div> after'],
    ['pre with text', '<pre>a<a href="https://example.org/">t</a>b</pre>'],
    ['unicode text', `<a href="https://example.org/">caf${ch(0xe9)} ${ch(0x4e2d)}${ch(0x6587)}</a>`],
    ['link text with markup', '<a href="https://example.org/"><b>bold</b> and <i>italic</i></a>'],
    ['https:// in text, no href', '<p>visit https://example.org/plain</p>'],
    ['deep but under the cut-off', `${'<div>'.repeat(100)}<a href="https://example.org/d">deep</a>${'</div>'.repeat(100)}`],
    ['beyond the cut-off', `${'<div>'.repeat(300)}<a href="https://example.org/d">deep</a>${'</div>'.repeat(300)}`],
    ['uppercase scheme kept', '<a href="HTTPS://EXAMPLE.ORG/X">caps</a>'],
  ];
  it.each(cases)('%s', (_name, html) => {
    const r = render(html);
    expect(r.fallback).toBe(false);
    expect(r.text).toBe(today(html));
  });

  it('a whole ordinary newsletter is byte-identical', () => {
    const html = `<html><head><style>p{}</style></head><body><h2>News</h2>${
      Array.from({ length: 40 }, (_, i) => `<p>Item ${i}: <a href="https://news.example.com/${i}">read more</a></p>`).join('')
    }<table><tr><td><a href="https://news.example.com/x">X</a></td></tr></table></body></html>`;
    expect(out(html)).toBe(today(html));
  });
});

describe('(b) the 200 boundary', () => {
  it('a 200-character address is shown, a 201-character one gets the marker (today: dropped silently)', () => {
    expect(out(`<a href="${url(200)}">click</a>`)).toBe(`click [${url(200)}]`);
    expect(today(`<a href="${url(201)}">click</a>`)).toBe('click');
    expect(out(`<a href="${url(201)}">click</a>`)).toBe(`click ${OMITTED}`);
    expect(out(`<p>Read <a href="${url(5000)}">Click here</a>.</p>`)).toBe(`Read Click here ${OMITTED}.`);
  });

  it('the length is the shown address: scheme included, after trimming', () => {
    expect(out(`<a href="  ${url(200)}\n">x</a>`)).toBe(`x [${url(200)}]`);
    const m = `mailto:${'a'.repeat(190)}@b.test`; // 205 with the scheme
    expect(out(`<a href="${m}">mail</a>`)).toBe(`mail ${OMITTED}`);
  });
});

describe('(b) the unsubscribe allowance', () => {
  const t445 = track(445);
  it('a 445-character tracking address on an "Unsubscribe" link is kept (N3); "Click here" gets the marker (N3b)', () => {
    expect(t445.length).toBe(445);
    expect(out(`<p><a href="${t445}">Unsubscribe</a></p>`)).toBe(`Unsubscribe [${t445}]`);
    expect(out(`<p><a href="${t445}">Click here</a></p>`)).toBe(`Click here ${OMITTED}`);
  });

  it('only three long addresses are kept per conversion: the LAST three; the first gets the marker (a second conversion)', () => {
    const html = [1, 2, 3, 4].map((i) => `<p><a href="${track(445)}${i}">Unsubscribe ${i}</a></p>`).join('');
    const r = render(html);
    for (const i of [2, 3, 4]) expect(r.text).toContain(`Unsubscribe ${i} [${track(445)}${i}]`);
    expect(r.text).toContain(`Unsubscribe 1 ${OMITTED}`);
    expect(count(r.text, OMITTED)).toBe(1);
    expect(r.conversions).toBe(2);
  });

  it('short unsubscribe links and hidden ones do not use the allowance', () => {
    const shortOnes = [1, 2, 3, 4, 5].map((i) => `<a href="https://u.example/${i}">unsubscribe</a> `).join('');
    const hidden = [1, 2, 3].map((i) => `<a style="display:none" href="${track(500)}${i}">unsubscribe</a>`).join('');
    const longs = [1, 2, 3].map((i) => `<p><a href="${track(500)}${i}">Unsubscribe</a></p>`).join('');
    const t = out(shortOnes + hidden + longs);
    expect(count(t, OMITTED)).toBe(0);
    for (const i of [1, 2, 3]) expect(t).toContain(`[${track(500)}${i}]`);
  });

  it('the cap is 2,048 characters (it was 1,024)', () => {
    expect(out(`<a href="${track(1025)}">Unsubscribe</a>`)).toBe(`Unsubscribe [${track(1025)}]`);
    expect(out(`<a href="${track(2048)}">Unsubscribe</a>`)).toBe(`Unsubscribe [${track(2048)}]`);
    expect(out(`<a href="${track(2049)}">Unsubscribe</a>`)).toBe(`Unsubscribe ${OMITTED}`);
  });

  it('an over-cap unsubscribe link does not spend the allowance', () => {
    const html = `<a href="${track(2049)}">Unsubscribe</a>${[1, 2, 3].map((i) => `<p><a href="${track(300)}${i}">unsubscribe</a></p>`).join('')}`;
    const r = render(html);
    expect(count(r.text, OMITTED)).toBe(1);
    expect(r.text.startsWith(`Unsubscribe ${OMITTED}`)).toBe(true);
    for (const i of [1, 2, 3]) expect(r.text).toContain(`[${track(300)}${i}]`);
    expect(r.conversions).toBe(1);
  });

  const e = (cp: number): string => ch(cp);
  const matching: string[] = [
    ...UNSUBSCRIBE_LINK_WORDS,
    'UNSUBSCRIBE', 'Click here to unsubscribe.', 'unsubscribed? resubscribe', 'Opt Out', `opt${NBSP}out`, 'opt\n  out',
    'Hier abmelden', 'Newsletter abbestellen', `Se d${e(0xe9)}sabonner`, `Se de${e(0x301)}sabonner` /* NFD */, `D${e(0xc9)}SABONNER`,
    `d${e(0xe9)}sinscription`, 'Darse de baja', `Cancelar suscripci${e(0xf3)}n`, 'Disiscriviti qui', 'Afmelden', 'Uitschrijven',
    `Cancelar inscri${e(0xe7)}${e(0xe3)}o`, 'Descadastrar', 'Avregistrera', 'Avsluta prenumeration', 'Email preferences',
    'Manage preferences', 'Manage subscription', 'Subscription preferences',
  ];
  it.each(matching)('kept: %s', (label) => {
    const t = out(`<a href="${track(445)}">${label}</a>`);
    expect(t).toContain(`[${track(445)}]`);
    expect(t).not.toContain(L);
  });

  it('matches across inline markup inside the link', () => {
    expect(out(`<a href="${track(445)}"><b>Opt</b> <i>out</i></a>`)).toContain(`[${track(445)}]`);
  });

  const nearMisses = [
    'subscribe', 'Subscribe now', 'un-subscribe', 'unsub', 'opt in', 'optin', 'manage', 'abonnieren', 'Click here', 'Read more',
    'preference', 'baja', `Gracias por tu suscripci${e(0xf3)}n`, 'Subscription', 'stop', 'receiving', 'Shop', 'abonnement',
  ];
  it.each(nearMisses)('not kept: %s', (label) => {
    expect(out(`<a href="${track(445)}">${label}</a>`)).toContain(OMITTED);
  });

  // Formerly near misses, kept now: the joined link text (`un subscribe`, spaced letters, and a zero-width
  // space, which html-to-text treats as a word break) and the added `preferences` and `abmeld` entries.
  const nowKept = ['un subscribe', 'u n s u b s c r i b e', `unsub${e(0x200b)}scribe`, 'preferences', 'Abmeldung'];
  it.each(nowKept)('kept (the joined link text, the added entries): %s', (label) => {
    const t = out(`<a href="${track(445)}">${label}</a>`);
    expect(t).toContain(`[${track(445)}]`);
    expect(t).not.toContain(L);
  });

  it('the text of a hidden child does not count (only rendered words are matched)', () => {
    expect(out(`<a href="${track(445)}"><span style="display:none">unsubscribe</span>Read</a>`)).toBe(`Read ${OMITTED}`);
  });
});

describe('(b) mailto, image-only anchors, other schemes', () => {
  it('mailto: is shown with its scheme, as written, with and without a query', () => {
    expect(today('<a href="mailto:unsub@list.example.org">Unsubscribe</a>')).toBe('Unsubscribe [unsub@list.example.org]');
    expect(out('<a href="mailto:unsub@list.example.org">Unsubscribe</a>')).toBe('Unsubscribe [mailto:unsub@list.example.org]');
    expect(out('<a href="mailto:unsub@list.example.org?subject=unsubscribe&amp;body=x">by mail</a>'))
      .toBe('by mail [mailto:unsub@list.example.org?subject=unsubscribe&body=x]');
    expect(out('<a href="MAILTO:A@B.TEST">m</a>')).toBe('m [MAILTO:A@B.TEST]');
  });

  it('an image-only anchor gets a label, with or without alt text (today: the bare address)', () => {
    expect(today('x <a href="https://a.example/"><img src="https://t.example/p.gif"></a> y')).toBe('x https://a.example/ y');
    expect(out('x <a href="https://a.example/"><img src="https://t.example/p.gif"></a> y')).toBe(`x ${L}image link${R} [https://a.example/] y`);
    expect(out('<a href="https://a.example/"><img alt="Our logo" src="https://t.example/p.gif"></a>')).toBe(`${L}image link${R} [https://a.example/]`);
    expect(out('<a href="https://a.example/"><picture><source srcset="x"><img src="y"></picture></a>')).toBe(`${L}image link${R} [https://a.example/]`);
    expect(out('<a href="https://a.example/"></a>')).toBe(`${L}link${R} [https://a.example/]`);
    expect(out('<a href="https://a.example/"> \n\t </a>')).toBe(`${L}link${R} [https://a.example/]`);
    expect(out(`<a href="${url(300)}"><img src="y"></a>`)).toBe(`${L}image link, address omitted${R}`);
    expect(out(`<a href="${url(300)}"></a>`)).toBe(`${L}link, address omitted${R}`);
    expect(out(`<a href="${url(300)}"><img src="y"> Shop now</a>`)).toBe(`Shop now ${OMITTED}`);
  });

  it('an image deeper than the 64-node walk is labelled as a plain link', () => {
    const deep = `<a href="https://a.example/">${'<span>'.repeat(80)}<img src="y">${'</span>'.repeat(80)}</a>`;
    expect(out(deep)).toBe(`${L}link${R} [https://a.example/]`);
  });

  it('at the 64-node bound: an image that is the 64th node of the subtree is found, the 65th is not', () => {
    const at = (spans: number): string => `<a href="https://a.example/">${'<span>'.repeat(spans)}<img src="y">${'</span>'.repeat(spans)}</a>`;
    expect(out(at(63))).toBe(`${L}image link${R} [https://a.example/]`);
    expect(out(at(64))).toBe(`${L}link${R} [https://a.example/]`);
  });

  const textOnly: [string, string][] = [
    ['javascript', 'javascript:alert(1)'], ['JavaScript case', 'JaVaScRiPt:alert(1)'], ['leading space', '  javascript:alert(1)'],
    ['leading control', `${ch(1)}javascript:alert(1)`], ['leading NUL entity', '&#0;javascript:alert(1)'],
    ['tab inside', 'java\tscript:alert(1)'], ['tab entity inside', 'java&#x09;script:alert(1)'], ['newline entity', 'jav&#x0A;ascript:alert(1)'],
    ['CR entity', 'javascript&#13;:alert(1)'], ['entity-spelled j', '&#x6A;avascript:alert(1)'], ['data', 'data:text/html;base64,PHNjcmlwdD4='],
    ['data image', 'data:image/png;base64,iVBORw0KGgo='], ['file', 'file:///etc/passwd'], ['tel with a letter', 'tel:+1555555010O'], ['cid', 'cid:part1@x'],
    ['custom', 'x-app://open?id=1'], ['vbscript', 'vbscript:msgbox(1)'], ['ftp', 'ftp://example.org/f'], ['relative', '/account/settings'],
    ['protocol-relative', '//evil.example/x'], ['dot relative', './x'], ['bare host', 'example.org/x'], ['javascript then https', 'javascript:https://ok.example/'],
    ['nbsp before scheme', `${NBSP}https://example.org/`], ['private-use in https', `https://example.org/${OPEN}O${CLOSE}`],
    ['long javascript', `javascript:${'a'.repeat(400)}`],
  ];
  it.each(textOnly)('text only, no address and no marker: %s', (_n, href) => {
    const t = out(`<p>before <a href="${href.replace(/"/g, '&quot;')}">label</a> after</p>`);
    expect(t).toBe('before label after');
  });

  it('a text-less anchor with a refused scheme renders nothing', () => {
    expect(out('a<a href="javascript:x()"><img src="y"></a>b')).toBe('ab');
  });

  it('control characters inside an https address are removed as a browser does (TAB, LF, CR)', () => {
    expect(out('<a href="https://exa&#9;mple.org/&#10;x">t</a>')).toBe('t [https://example.org/x]');
    expect(out('<a href=" https://a.test/ ">t</a>')).toBe('t [https://a.test/]');
    expect(today('<a href=" https://a.test/ ">t</a>')).toBe('t [ https://a.test/ ]');
  });

  it('classifyHref directly', () => {
    expect(classifyHref('https://a.test/')).toBe('https://a.test/');
    expect(classifyHref('HtTp://a.test/')).toBe('HtTp://a.test/');
    expect(classifyHref('mailto:a@b.test')).toBe('mailto:a@b.test');
    expect(classifyHref(`${ch(0x1f)} https://a.test/${ch(0x7)} `)).toBe('https://a.test/');
    for (const bad of [undefined, null, 1, '', '   ', '#x', ' #x', 'javascript:x', 'data:x', '/x', 'x', `https://a/${ch(0xf8ff)}`, 'h ttps://a/']) {
      expect(classifyHref(bad)).toBe(null);
    }
  });
});

describe('(c) mail content cannot produce a server marker', () => {
  const sentinelForms: [string, string][] = [
    ['raw', `${OPEN}O${CLOSE}`], ['raw, other code', `${OPEN}I${CLOSE}`], ['decimal references', '&#57344;O&#57345;'],
    ['hex references', '&#xE000;K&#xe001;'], ['open only', OPEN], ['close only', CLOSE], ['malformed', `${OPEN}Z${CLOSE}`],
    ['split across elements', `<b>${OPEN}</b>O<i>${CLOSE}</i>`], ['lowercase code (uppercased by a heading)', `<h2>${OPEN}o${CLOSE}</h2>`],
  ];
  const places: [string, (s: string) => string][] = [
    ['text', (s) => `<p>${s}</p>`], ['pre', (s) => `<pre>${s}</pre>`], ['heading', (s) => `<h1>${s}</h1>`],
    ['table cell', (s) => `<table><tr><td>${s}</td></tr></table>`], ['list item', (s) => `<ul><li>${s}</li></ul>`],
    ['link text', (s) => `<a href="https://a.example/">${s}</a>`], ['blockquote', (s) => `<blockquote>${s}</blockquote>`],
    ['60 deep', (s) => `${'<div><span>'.repeat(30)}${s}${'</span></div>'.repeat(30)}`],
  ];
  const longLink = `<p><a href="${url(300)}">Read</a></p>`;

  for (const [form, s] of sentinelForms) {
    for (const [place, wrap] of places) {
      it(`a sentinel character (${form}) in ${place}: fallback, no marker, no sentinel`, () => {
        const r = render(`${wrap(s)}${longLink}`);
        expect(r.fallback).toBe(true);
        assertClean(r.text);
        expect(markersIn(r.text)).toEqual([]);
        expect(r.text).toContain('Read');
        expect(r.text).not.toContain('aaaa'); // the long address still disappears, as today
      });
    }
  }

  it('a sentinel only where nothing is rendered (attributes, hidden elements, skipped tags, href escapes) changes nothing', () => {
    const html = `<p title="${OPEN}O${CLOSE}">t</p><img alt="${OPEN}O${CLOSE}"><span style="display:none">${OPEN}O${CLOSE}</span>`
      + `<div hidden>&#xE000;O&#xE001;</div><script>${OPEN}O${CLOSE}</script><a href="https://a.example/%EE%80%80O%EE%80%81">pct</a>`
      + `<a href="https://a.example/${OPEN}O${CLOSE}">raw-in-href</a>${longLink}`;
    const r = render(html);
    expect(r.fallback).toBe(false);
    assertClean(r.text);
    expect(markersIn(r.text)).toEqual([OMITTED]);
    expect(r.text).toContain('pct [https://a.example/%EE%80%80O%EE%80%81]');
    expect(r.text).toContain('raw-in-href');
    expect(r.text).not.toContain('raw-in-href [');
  });

  it('marker text, reserved brackets and their references in content become guillemets', () => {
    const html = `<p>${OMITTED} &#x27EA;image link&#x27EB; &#10218;link&#10219; ${L}middle of the email omitted${R}</p>`
      + `<pre>${L}pre${R}</pre><h3>${L}h${R}</h3><a href="https://a.example/">${L}x${R}</a><a href="https://a.example/${L}${R}">y</a>`;
    const r = render(html);
    expect(r.fallback).toBe(false);
    expect(r.text).not.toContain(L);
    expect(r.text).not.toContain(R);
    expect(r.text).toContain(`${GL}link address omitted${GR} ${GL}image link${GR} ${GL}link${GR} ${GL}middle of the email omitted${GR}`);
    expect(r.text).toContain(`${GL}pre${GR}`);
    expect(r.text).toContain(`y [https://a.example/${GL}${GR}]`);
  });

  it('a long link next to forged marker text yields exactly the server\'s one marker', () => {
    const t = out(`<p>Read ${OMITTED}</p><p><a href="${url(250)}">Read</a></p>`);
    expect(markersIn(t)).toEqual([OMITTED]);
    expect(t).toBe(`Read ${GL}link address omitted${GR}\n\nRead ${OMITTED}`);
  });

  it('neutralizeMarkers maps only the reserved pair', () => {
    expect(neutralizeMarkers(`a${L}b${R}c${ch(0x300a)}${ch(0x226a)}`)).toBe(`a${GL}b${GR}c${ch(0x300a)}${ch(0x226a)}`);
    expect(neutralizeMarkers(42 as unknown as string)).toBe('');
  });

  describe('the count check fails closed', () => {
    const html = `<p>x <a href="${url(300)}">Read</a></p>`;
    it('one sentinel more, one fewer, a malformed one, a stray close: null', () => {
      const run = beginLinkRun(false);
      const raw = newConvert(html, run);
      expect(count(raw, OPEN)).toBe(1);
      expect(finishLinkRun(run, raw)?.text).toBe(`x Read ${OMITTED}`);
      expect(finishLinkRun(run, `${raw}${OPEN}O${CLOSE}`)).toBe(null);
      expect(finishLinkRun(run, raw.split(OPEN).join('').split(CLOSE).join(''))).toBe(null);
      expect(finishLinkRun(run, raw.replace(`${OPEN}O${CLOSE}`, `${OPEN}X${CLOSE}`))).toBe(null);
      expect(finishLinkRun(run, raw.replace(`${OPEN}O`, `${OPEN}O${CLOSE}${CLOSE}`))).toBe(null);
      expect(finishLinkRun(run, `${raw}${CLOSE}`)).toBe(null);
      expect(finishLinkRun(run, raw.replace(`${OPEN}O${CLOSE}`, `${OPEN}O`))).toBe(null);
    });

    it('a run used for another document, or a run not from beginLinkRun: null', () => {
      const run = beginLinkRun(false);
      newConvert('<p>no links</p>', run);
      expect(finishLinkRun(run, newConvert(html, beginLinkRun(false)))).toBe(null);
      expect(finishLinkRun({ plain: false }, 'text')).toBe(null);
      expect(finishLinkRun({ plain: true }, 'text')).toBe(null);
    });

    it('the plain-mode rerun has no marker and no sentinel, and the omitted address disappears as today', () => {
      const html2 = `<p>${OPEN}O${CLOSE} x <a href="${url(300)}">Read</a> <a href="https://a.example/"><img src="y"></a> <a href="mailto:m@x.test">m</a></p>`;
      const plain = beginLinkRun(true);
      const raw = newConvert(html2, plain);
      expect(raw.includes(OPEN)).toBe(true); // only the content's own
      expect(count(raw, OPEN)).toBe(1);
      const p = finishLinkRun(plain, raw);
      expect(p?.text).toBe('O x Read [https://a.example/] m [mailto:m@x.test]');
      expect(render(html2).text).toBe('O x Read [https://a.example/] m [mailto:m@x.test]');
    });

    it('without a LinkRun as metadata the formatter renders plain (never a sentinel)', () => {
      const raw = newConvert(`<a href="${url(300)}">Read</a><a href="https://a.example/"></a>`);
      expect(raw).toBe('Read[https://a.example/]');
      expect(newConvert(`<a href="${url(300)}">Read</a>`, { plain: false })).toBe('Read');
    });
  });

  it('property: over generated hostile HTML, markers equal the server\'s links exactly, or none after a fallback', () => {
    for (const seed of [1, 2, 3, 0xbeef, 0xc0ffee]) {
      const rnd = rng(seed);
      for (let n = 0; n < 120; n += 1) {
        let expected = 0;
        let visibleSentinel = false;
        const pick = <T>(xs: readonly T[]): T => xs[rnd(xs.length)] as T;
        const frag = (depth: number, hidden: boolean): string => {
          // Bounded nesting (the 60-deep block only at the top), so nothing reaches the maxDepth cut-off (tested apart).
          const k = depth > 12 ? rnd(8) : depth > 6 ? rnd(12) : depth === 0 ? rnd(18) : rnd(16);
          switch (k) {
            case 0: return pick(['hello', 'world', 'Read more', 'a&amp;b', ' ', '\n']);
            case 1: return pick([OMITTED, `${L}image link${R}`, '&#x27EA;link&#x27EB;', L, R, '&#10218;']);
            case 2: {
              if (!hidden) visibleSentinel = true;
              return pick([`${OPEN}O${CLOSE}`, '&#xE000;I&#xE001;', OPEN, CLOSE, '&#57344;', `${OPEN}<b>K</b>${CLOSE}`]);
            }
            case 3: return `<a href="https://s.example/${rnd(1000)}">${pick(['short', 'x y'])}</a>`;
            case 4: if (!hidden) expected += 1; return `<a href="${url(201 + rnd(600))}">${pick(['Read', 'Click here', 'more'])}</a>`;
            case 5: if (!hidden) expected += 1; return `<a href="https://i.example/${rnd(99)}"><img src="p.gif"></a>`;
            case 6: if (!hidden) expected += 1; return `<a href="${url(300)}"><img src="p.gif"></a>`;
            case 7: return `<a href="${pick(['javascript:x()', 'data:x', '/rel', '#f', '', `https://x/${OPEN}`])}">${pick(['t', ''])}</a>`;
            case 8: return `<p title="${OPEN}O${CLOSE}">${frag(depth + 1, hidden)}</p>`;
            case 9: return `<span style="display:none">${frag(depth + 1, true)}</span>`;
            case 10: return `<div hidden>${frag(depth + 1, true)}</div>`;
            case 11: return `<script>${OPEN}O${CLOSE}</script>${frag(depth + 1, hidden)}`;
            case 12: return `<pre>${frag(depth + 1, hidden)}${frag(depth + 1, hidden)}</pre>`;
            case 13: return `<h${1 + rnd(6)}>${frag(depth + 1, hidden)}</h1>`;
            case 14: return `<table><tr><td>${frag(depth + 1, hidden)}</td><th>${frag(depth + 1, hidden)}</th></tr></table>`;
            case 15: return `<ul><li>${frag(depth + 1, hidden)}</li></ul><blockquote>${frag(depth + 1, hidden)}</blockquote>`;
            case 16: {
              const d = 1 + rnd(60);
              return `${'<div>'.repeat(d)}${frag(depth + 1, hidden)}${'</div>'.repeat(d)}`;
            }
            default: return `<p>${frag(depth + 1, hidden)} ${frag(depth + 1, hidden)}</p>`;
          }
        };
        const html = Array.from({ length: 1 + rnd(8) }, () => frag(0, false)).join('');
        const r = render(html);
        assertClean(r.text);
        expect(r.fallback, html).toBe(visibleSentinel);
        expect(markersIn(r.text).length, html).toBe(visibleSentinel ? 0 : expected);
      }
    }
  });
});

describe('(d) the structures the plan flags as risky', () => {
  const long = url(300);
  it('headings: the text is uppercased, the marker and the address are not', () => {
    expect(out(`<h1><a href="${long}">Read</a></h1>`)).toBe(`READ ${OMITTED}`);
    expect(out('<h2><a href="https://a.example/x"><img src="y"></a></h2>')).toBe(`${L}image link${R} [https://a.example/x]`);
    expect(out(`<h3><a href="${track(445)}">Unsubscribe</a></h3>`)).toBe(`UNSUBSCRIBE [${track(445)}]`);
  });

  it('preformatted text: the marker survives; a kept address after text stays bare, as today', () => {
    expect(out(`<pre>a<a href="${long}">t</a>b</pre>`)).toBe(`at ${OMITTED}b`);
    expect(out('<pre>a<a href="https://a.example/"><img src="y"></a>b</pre>')).toBe(`a${L}image link${R} [https://a.example/]b`);
    expect(out('<pre>a<a href="https://a.example/"></a>b</pre>')).toBe(`a${L}link${R} [https://a.example/]b`);
    expect(out(`<pre><a href="${track(445)}">Unsubscribe</a></pre>`)).toBe(`Unsubscribe${track(445)}`);
    expect(out(`<pre><a href="${track(445)}">Read</a></pre>`)).toBe(`Read ${OMITTED}`);
    expect(out(`<pre><a href="${long}"><img src="y"></a></pre>`)).toBe(`${L}image link, address omitted${R}`);
  });

  it('tables (nested), lists, blockquotes', () => {
    expect(out(`<table><tr><td><table><tr><td><a href="${long}">in</a></td></tr></table></td><th><a href="${long}">h</a></th></tr></table>`))
      .toBe(`in ${OMITTED}\n\nh ${OMITTED}`);
    expect(out(`<ul><li><a href="${long}">one</a></li><li><a href="https://a.example/">two</a></li></ul>`))
      .toBe(` * one ${OMITTED}\n * two [https://a.example/]`);
    expect(out(`<ol><li><a href="${long}"></a></li></ol>`)).toBe(` 1. ${L}link, address omitted${R}`);
    expect(out(`<blockquote><p>q <a href="${long}">quoted</a></p></blockquote>`)).toBe(`> q quoted ${OMITTED}`);
  });

  it('links wrapping block elements, adjacent links', () => {
    expect(out(`<a href="${long}"><div>block</div><p>para</p></a>after`)).toBe(`block\n\npara\n\n${OMITTED}after`);
    expect(out(`<a href="${long}">a</a><a href="${long}">b</a><a href="https://c.example/">c</a>`))
      .toBe(`a ${OMITTED}b ${OMITTED}c [https://c.example/]`);
  });

  it('a link with its own style or aria attribute reaches safeAnchor through hiddenAware; a hidden one is still removed', () => {
    expect(out(`<a style="color:red" href="${long}">styled</a>`)).toBe(`styled ${OMITTED}`);
    expect(out('<a style="color:red" href="mailto:a@b.test">m</a>')).toBe('m [mailto:a@b.test]');
    expect(out('<a aria-hidden="false" href="javascript:x()">j</a>')).toBe('j');
    expect(out('<a style="font-weight:bold" href="https://a.example/"><img src="y"></a>')).toBe(`${L}image link${R} [https://a.example/]`);
    for (const attr of ['style="display:none"', 'hidden', 'aria-hidden="true"', 'style="font-size:0"', 'style="mso-hide:all"']) {
      const t = out(`before <a ${attr} href="${long}">SECRET</a><a ${attr} href="${track(445)}">unsubscribe</a> after`);
      expect(t).toBe('before after');
    }
  });

  it('links at the deep-nesting cut-off: rendered with one marker, or replaced by the ellipsis, never a stray sentinel', () => {
    const seen = new Set<string>();
    for (let d = 248; d <= 262; d += 1) {
      const wrap = (inner: string): string => `<p>top</p>${'<div>'.repeat(d)}${inner}${'</div>'.repeat(d)}<p>end</p>`;
      const shortHtml = wrap('<a href="https://a.example/">t</a>');
      expect(out(shortHtml)).toBe(today(shortHtml));
      const r = render(wrap(`<a href="${long}">t</a>`));
      expect(r.fallback).toBe(false);
      assertClean(r.text);
      const n = markersIn(r.text).length;
      expect(n === 1 || (n === 0 && r.text.includes('...'))).toBe(true);
      seen.add(n === 1 ? 'rendered' : 'cut');
      expect(r.text).toContain('end');
    }
    expect([...seen].sort()).toEqual(['cut', 'rendered']);
  });

  it('5,000 links in one document: bounded time, and the allowance stays at three', () => {
    const html = Array.from({ length: 5_000 }, (_, i) => `<p><a href="${track(300)}${i}">Unsubscribe</a> <a href="https://s.example/${i}">s</a></p>`).join('');
    const t0 = Date.now();
    const r = render(html);
    expect(Date.now() - t0).toBeLessThan(15_000);
    expect(r.fallback).toBe(false);
    expect(count(r.text, OMITTED)).toBe(4_997);
    expect(count(r.text, `Unsubscribe [${track(300)}`)).toBe(3);
    expect(count(r.text, ' [https://s.example/')).toBe(5_000);
    assertClean(r.text);
  }, 30_000);
});

describe('(e) budget', () => {
  it('60 tracking links of 400 characters cost only the markers: 1,248 → 2,628 characters (all addresses: 25,428)', () => {
    const html = Array.from({ length: 60 }, (_, i) => `<p>Story ${i}: <a href="${track(400)}">Read more</a></p>`).join('');
    const before = today(html);
    const r = render(html);
    expect(before.length).toBe(1_248);
    expect(r.text.length).toBe(before.length + 60 * (1 + OMITTED.length));
    expect(OMITTED.length).toBe(22);
    expect(r.text.length).toBe(2_628);
    expect(r.text.replace(new RegExp(` ${OMITTED}`, 'g'), '')).toBe(before);
    expect(before.length + 60 * (2 + 400 + 1)).toBe(25_428); // what showing every address would have cost
    expect(r.annotationVisibleChars).toBe(60 * 20);
  });

  it('annotationVisibleChars counts the inserted non-whitespace characters only', () => {
    expect(render('<a href="https://a.example/">t</a>').annotationVisibleChars).toBe('[https://a.example/]'.length);
    expect(render('<a href="https://a.example/"><img src="y"></a>').annotationVisibleChars)
      .toBe(`${L}image${R}`.length + 'link'.length + '[https://a.example/]'.length);
    expect(render('<a href="javascript:x">t</a>plain text').annotationVisibleChars).toBe(0);
  });
});

describe('(f) hygiene', () => {
  it('exports exactly the planned names (plus LINK_SENTINELS for tests)', () => {
    expect(Object.keys(linkRender).sort()).toEqual([
      'LINK_LIMITS', 'LINK_MARKERS', 'LINK_SENTINELS', 'UNSUBSCRIBE_LINK_WORDS', 'beginLinkRun', 'classifyHref', 'finishLinkRun',
      'neutralizeMarkers', 'safeAnchor',
    ]);
    for (const c of [LINK_LIMITS, LINK_MARKERS, LINK_SENTINELS, UNSUBSCRIBE_LINK_WORDS]) expect(Object.isFrozen(c)).toBe(true);
    // Every bound of the rule, pinned (each is also exercised at its bound below).
    expect(LINK_LIMITS).toEqual({
      shownMaxChars: 200, longShownMaxChars: 2_048, longShownMax: 3, subtreeWalkNodes: 64, labelMatchChars: 256, precedingChars: 80,
      precedingSteps: 80, preAncestorHops: 1_024, plainLookups: 64, plainSearchChars: 262_144, matchBudget: 1_000_000,
    });
    expect(LINK_SENTINELS).toEqual({ open: 0xe000, close: 0xe001, codes: 'OILJK' });
    expect(Object.values(LINK_MARKERS)).toEqual([OMITTED, `${L}image link${R}`, `${L}link${R}`, `${L}image link, address omitted${R}`,
      `${L}link, address omitted${R}`]);
    expect([...UNSUBSCRIBE_LINK_WORDS]).toEqual([
      'unsubscri', 'opt out', 'opt-out', 'optout', 'stop receiving', 'preferences', 'preference center', 'preference centre',
      'manage subscription', 'manage your subscription', 'subscription settings', 'abmeld', 'abbestell', 'desabonn', 'desinscri',
      'de baja', 'desuscri', 'cancelar suscripcion', 'cancelar la suscripcion', 'cancelar mi suscripcion', 'cancelar tu suscripcion',
      'cancelar su suscripcion', 'disiscri', 'cancella iscrizione', 'afmeld', 'uitschrijv', 'cancelar inscricao', 'cancelar a inscricao',
      'descadastr', 'deixar de receber', 'avregistrer', 'avsluta prenumeration', 'avprenumerer',
    ]);
    // Each entry is already folded: lowercase ASCII letters, single spaces and hyphens only (no accent to fold away).
    for (const w of UNSUBSCRIBE_LINK_WORDS) expect(/^[a-z]+(?:[ -][a-z]+)*$/.test(w), w).toBe(true);
  });

  const four = [1, 2, 3, 4].map((i) => `<p><a href="${track(445)}${i}">Unsubscribe</a></p>`).join('');
  it('two conversions in a row share nothing (each gets its own allowance)', () => {
    const a = out(four);
    const b = out(four);
    expect(a).toBe(b);
    expect(count(a, OMITTED)).toBe(1);
  });

  it('interleaved conversions share nothing', () => {
    // One deciding run on its own (the first pass keeps the first three and asks for a second pass).
    const r0 = beginLinkRun(false);
    const alone = finishLinkRun(r0, newConvert(four, r0));
    expect(alone?.secondPass).toBe(true);
    const r1 = beginLinkRun(false);
    const r2 = beginLinkRun(false);
    const raw1 = newConvert(four, r1);
    const raw2a = newConvert(`<a href="${url(300)}">x</a>`, r2);
    expect(finishLinkRun(r2, raw2a)?.text).toBe(`x ${OMITTED}`);
    expect(finishLinkRun(r1, raw1)?.text).toBe(alone?.text);
    // And the second passes of two documents, interleaved, take their own prior's decisions only.
    const p1 = beginLinkRun(false, { prior: r1 });
    const p2 = beginLinkRun(false, { prior: r2 });
    const s1 = newConvert(four, p1);
    const s2 = newConvert(`<a href="${url(300)}">x</a>`, p2);
    expect(finishLinkRun(p2, s2)?.text).toBe(`x ${OMITTED}`);
    expect(finishLinkRun(p1, s1)?.text).toBe(out(four));
  });

  it('exactly src/core/content.ts imports the module, and its source has no module-scope let/var and no raw invisible or private-use characters', () => {
    // An import or re-export whose specifier resolves to the module; a comment or string that merely names it does not count.
    const importsLinkRender = (file: string, text: string): boolean =>
      moduleRefsOf(stripSource(text)).some((r) => r.spec !== null && resolveSpec(file, r.spec) === 'src/core/link-render');
    expect(importsLinkRender('src/core/x.ts', "import { a } from './link-render';")).toBe(true);
    expect(importsLinkRender('src/x.ts', "export * from './core/link-render.ts';")).toBe(true);
    expect(importsLinkRender('src/x.ts', "import './core/link-render';")).toBe(true);
    expect(importsLinkRender('src/x.ts', "const m = await import('./core/link-render');")).toBe(true);
    expect(importsLinkRender('src/core/x.ts', "// see link-render\n/* import './link-render' */\nconst s = \"from './link-render'\";")).toBe(false);
    const importers = [...SRC_FILES].filter(([file, text]) => file !== 'src/core/link-render.ts' && importsLinkRender(file, text)).map(([file]) => file);
    expect(importers.sort()).toEqual(['src/core/content.ts']);
    const src = SRC_FILES.get('src/core/link-render.ts') ?? '';
    expect(src.length).toBeGreaterThan(1_000);
    expect(/^(?:export\s+)?(?:let|var)\s/m.test(src)).toBe(false);
    for (const c of src) {
      const cp = c.codePointAt(0) ?? 0;
      const invisible = (cp < 0x20 && c !== '\n') || (cp >= 0x7f && cp <= 0x9f) || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e)
        || (cp >= 0x2060 && cp <= 0x206f) || cp === 0xfeff || cp === 0xad || (cp >= 0xe000 && cp <= 0xf8ff) || cp >= 0xe0000;
      expect(invisible, `U+${cp.toString(16)}`).toBe(false);
    }
  });
});

// ------------------------------------------------------------------------------------------------
// tel:, the text before a link, the folded words, the last three, the plain part, and every bound of the work.

describe('tel: addresses: a phone number is shown again, as before the link rule', () => {
  it('byte for byte as before for a number with digits, +, -, ., parentheses and spaces', () => {
    for (const html of ['<a href="tel:+441234">Call</a>', '<p>Ring <a href="tel:+44 (0)20 7946-0958">our desk</a> today.</p>', '<a href="TEL:+1.555.0100">x</a>']) {
      expect(out(html), html).toBe(today(html));
    }
    expect(out('<a href="tel:+441234">Call</a>')).toBe('Call [tel:+441234]');
    expect(out('<a href="tel:+441234"><img src="y"></a>')).toBe(`${L}image link${R} [tel:+441234]`);
  });

  it('anything else after tel: is text only, with no marker', () => {
    for (const href of ['tel:', 'tel:+', 'tel:()-.', 'tel:+44abc', 'tel:+44%201234', 'tel:+44;ext=1', 'tel:+44,1', 'tel:+44#1', 'tel:*100#', `tel:+44${NBSP}1234`]) {
      expect(out(`<p>a <a href="${href}">label</a> b</p>`), href).toBe('a label b');
    }
  });

  it('at the 200-character bound: 200 shown, 201 text only (no marker)', () => {
    const t200 = `tel:+${'1'.repeat(195)}`;
    expect(t200.length).toBe(200);
    expect(out(`<a href="${t200}">Call</a>`)).toBe(`Call [${t200}]`);
    expect(out(`<a href="${t200}1">Call</a>`)).toBe('Call');
    expect(classifyHref(t200)).toBe(t200);
    expect(classifyHref(`${t200}1`)).toBe(null);
    expect(classifyHref(' tel:+1 (555) 0100 ')).toBe('tel:+1 (555) 0100');
  });
});

describe('unsubscribe links: footers whose long address used to be left out', () => {
  // Hand-written: every footer keeps its address except the one over the 2,048 limit.
  const KEPT: Readonly<Record<string, boolean>> = {
    'to unsubscribe, click here': true, 'unsubscribe here': true, 'darte de baja aqui': true, 'stop receiving these emails': true,
    'manage preferences': true, 'update your email preferences': false, 'manage your preferences': true, 'desabonnement (accent)': true,
    'cancelar mi suscripcion (accent)': true, 'un<b>subscribe</b>': true,
  };
  it('the table covers every footer', () => {
    expect(NL.LOST_ADDRESS_FOOTERS.map(([n]) => n)).toEqual(Object.keys(KEPT));
  });
  it.each(NL.LOST_ADDRESS_FOOTERS.map(([name, address, footer]) => [name, address, footer] as const))('%s', (name, address, footer) => {
    const r = render(footer);
    expect(r.fallback).toBe(false);
    if (KEPT[name]) {
      expect(r.text).toContain(`[${address}]`);
      expect(markersIn(r.text)).toEqual([]);
    } else {
      expect(address.length).toBe(2_500);
      expect(markersIn(r.text)).toEqual([OMITTED]);
      expect(r.text).not.toContain(address);
    }
  });
});

describe('unsubscribe links: the text just before the link', () => {
  const A = track(300);
  it('at the 80-character bound: the word must lie within the last 80 characters before the link', () => {
    const at = (n: number): string => `<p>unsubscribe ${'x'.repeat(n)} <a href="${A}">here</a></p>`;
    expect(out(at(69))).toContain(`here [${A}]`); // 69 + `unsubscribe` (11) = 80
    expect(out(at(70))).toBe(`unsubscribe ${'x'.repeat(70)} here ${OMITTED}`);
  });

  it('at the 80-step bound: words and line ends are counted (a <br> ends a line, not the block)', () => {
    const brs = (n: number): string => `<p>unsubscribe${'<br>'.repeat(n)}<a href="${A}">here</a></p>`;
    expect(out(brs(79))).toContain(`here [${A}]`);
    expect(out(brs(80))).toContain(`here ${OMITTED}`);
  });

  it('only the link\'s own block: a previous paragraph or list item, or a block closed before, does not count', () => {
    for (const html of [
      `<p>To unsubscribe:</p><p><a href="${A}">click here</a></p>`,
      `<ul><li>Unsubscribe</li><li><a href="${A}">here</a></li></ul>`,
      `<div>Unsubscribe</div><a href="${A}">here</a>`,
      `<table><tr><td><p>Unsubscribe</p></td><td><a href="${A}">here</a></td></tr></table>`,
      `<pre>To unsubscribe <a href="${A}">here</a></pre>`,
    ]) {
      expect(out(html), html).toContain(OMITTED);
    }
    expect(out(`<ul><li>News</li><li>Opt out <a href="${A}">here</a></li></ul>`)).toContain(` * Opt out here [${A}]`);
    // A layout table is one block whose cells run together (html-to-text renders them inline, as before this step), so
    // an earlier cell of the same row is text before the link.
    expect(out(`<table><tr><td>Unsubscribe</td><td><a href="${A}">here</a></td></tr></table>`)).toBe(`Unsubscribehere [${A}]`);
  });

  it('hidden or never-rendered text before the link is never read', () => {
    for (const html of [
      `<p><span style="display:none">To unsubscribe</span> <a href="${A}">here</a></p>`, `<p><span hidden>unsubscribe</span><a href="${A}">here</a></p>`,
      `<p><img alt="unsubscribe"><a href="${A}">here</a></p>`, `<p><b aria-hidden="true">unsubscribe</b> <a href="${A}">here</a></p>`,
      `<p><span style="font-size:0">unsubscribe</span> <a href="${A}">here</a></p>`, `<p><title>unsubscribe</title><a href="${A}">here</a></p>`,
    ]) {
      expect(out(html), html).toBe(`here ${OMITTED}`);
    }
  });

  it('the text before a link ends at the previous link: its text, its address and its notes are not read', () => {
    expect(out(`<p><a href="https://example.org/unsubscribe">Info</a> <a href="${A}">here</a></p>`))
      .toBe(`Info [https://example.org/unsubscribe] here ${OMITTED}`);
    expect(out(`<p><a href="${url(250)}">Read</a> <a href="${A}">here</a></p>`)).toBe(`Read ${OMITTED} here ${OMITTED}`);
    // Moved by that rule: the earlier link's visible text no longer counts (this link kept its address before).
    expect(out(`<p><a href="https://example.org/u">Unsubscribe</a> or <a href="${A}">manage</a></p>`))
      .toBe(`Unsubscribe [https://example.org/u] or manage ${OMITTED}`);
  });

  it('a heading\'s uppercase and accents do not matter', () => {
    expect(out(`<h3>To unsubscribe <a href="${A}">click</a></h3>`)).toBe(`TO UNSUBSCRIBE CLICK [${A}]`);
    expect(out(`<p>Pour vous d${ch(0x65)}${ch(0x301)}sabonner, <a href="${A}">cliquez ici</a></p>`)).toContain(`cliquez ici [${A}]`);
  });
});

describe('unsubscribe links: the folded words and the link text joined without separators', () => {
  const A = track(400);
  it.each([
    ['split by markup', 'Un<b>subscribe</b>'], ['split in three', '<i>Un</i>sub<b>scribe</b>'], ['phrase across markup', '<b>Opt</b><i>out</i>'],
    ['stem: unsubscribing', 'Unsubscribing is easy'], ['stem: unsubscription', 'Unsubscription'], ['French noun, decomposed accent', `De${ch(0x301)}sabonnement`],
    ['French noun, no accent', 'desabonnement'], ['French verb', `se d${ch(0xe9)}sinscrire`], ['Spanish, accent', `Cancelar mi suscripci${ch(0xf3)}n`],
    ['Spanish, no accent', 'cancelar su suscripcion'], ['Spanish de baja', 'Darme de baja'], ['Spanish desuscribirse', 'Desuscribirse'],
    ['German noun', 'Abmeldung vom Newsletter'], ['German noun 2', 'Abbestellung'], ['Dutch noun', 'Afmelding'], ['Dutch verb form', 'Uitschrijving'],
    ['Italian infinitive', 'Disiscriversi'], ['Portuguese, no accent', 'cancelar a inscricao'], ['Portuguese phrase', 'Deixar de receber'],
    ['Swedish verb', 'Avprenumerera'], ['Swedish noun', 'Avregistrering'], ['preference centre', 'Preference Centre'],
    ['manage your subscription', 'Manage your subscription'], ['subscription settings', 'Subscription settings'], ['all caps', 'MANAGE YOUR PREFERENCES'],
  ])('kept: %s', (_n, label) => {
    const t = out(`<a href="${A}">${label}</a>`);
    expect(t).toContain(`[${A}]`);
    expect(t).not.toContain(L);
  });
});

describe('unsubscribe links: the last three win', () => {
  const links = (n: number, label = (i: number) => `Unsubscribe ${i}`): string =>
    Array.from({ length: n }, (_, i) => `<p><a href="${track(450)}${i + 1}">${label(i + 1)}</a></p>`).join('');

  it('six qualifying links: the last three keep their address, the first three the marker; exactly two conversions', () => {
    const r = render(links(6));
    for (const i of [1, 2, 3]) expect(r.text).toContain(`Unsubscribe ${i} ${OMITTED}`);
    for (const i of [4, 5, 6]) expect(r.text).toContain(`Unsubscribe ${i} [${track(450)}${i}]`);
    expect(r.conversions).toBe(2);
    expect(render(links(6)).text).toBe(r.text);
  });

  it('three or fewer: one conversion; the deciding run asks for a second pass only above three', () => {
    expect(render(links(3)).conversions).toBe(1);
    for (const [n, second] of [[3, false], [4, true]] as const) {
      const run = beginLinkRun(false);
      expect(finishLinkRun(run, newConvert(links(n), run))?.secondPass).toBe(second);
    }
  });

  it('the second pass takes the first pass\'s decisions: it asks for no further pass and spends nothing', () => {
    const first = beginLinkRun(false);
    finishLinkRun(first, newConvert(links(5), first));
    const second = beginLinkRun(false, { prior: first });
    const done = finishLinkRun(second, newConvert(links(5), second));
    expect(done?.secondPass).toBe(false);
    expect(done?.text).toContain(`Unsubscribe 1 ${OMITTED}`);
    expect(done?.text).toContain(`Unsubscribe 5 [${track(450)}5]`);
  });

  it('with a sentinel in the mail, the plain-mode rerun keeps the same last three (two conversions in all)', () => {
    const r = render(`<p>${OPEN}</p>${links(5)}`);
    expect(r.fallback).toBe(true);
    expect(r.conversions).toBe(2);
    expect(markersIn(r.text)).toEqual([]);
    for (const i of [1, 2]) expect(r.text).toContain(`Unsubscribe ${i}\n`);
    for (const i of [3, 4, 5]) expect(r.text).toContain(`Unsubscribe ${i} [${track(450)}${i}]`);
  });

  it('the digest: the final "all emails" link and the last two section links keep their address', () => {
    const html = (NL.SECTIONED_DIGEST.split('\r\n\r\n')[1] ?? '').trim();
    const r = render(html);
    expect(r.text).toContain(`Unsubscribe from all emails [${NL.DIGEST_ALL_URL}]`);
    expect(NL.DIGEST_SECTION_URLS.map((u) => r.text.includes(`[${u}]`))).toEqual([false, false, false, true, true]);
    expect(count(r.text, `Unsubscribe from this section ${OMITTED}`)).toBe(3);
  });

  it('a prior that is not a finished run is ignored: the run decides itself', () => {
    const run = beginLinkRun(false, { prior: { plain: false } });
    const done = finishLinkRun(run, newConvert(links(4), run));
    expect(done?.secondPass).toBe(true);
    expect(done?.text).toContain(`Unsubscribe 4 ${OMITTED}`);
  });
});

describe('the plain part\'s addresses (read mode only)', () => {
  const A = track(450);
  const read = (plainPart: string, label = 'Read'): string => render(`<p><a href="${A}">${label}</a></p>`, { plainPart }).text;

  it('shown when the plain part writes it out, whatever the link text, and without spending the allowance', () => {
    expect(read(`Read it online: ${A}\nThanks`)).toBe(`Read [${A}]`);
    const html = `<p><a href="${A}">Read</a></p>${[1, 2, 3, 4].map((i) => `<p><a href="${track(300)}${i}">Unsubscribe</a></p>`).join('')}`;
    const r = render(html, { plainPart: A });
    expect(r.text.startsWith(`Read [${A}]`)).toBe(true);
    expect(count(r.text, OMITTED)).toBe(1);
    expect(r.text).toContain(`Unsubscribe ${OMITTED}`);
    expect(r.conversions).toBe(2);
  });

  it('never a prefix, a suffix or a part of a longer token', () => {
    for (const plain of [`${A}x`, `${A}/more`, `x${A}`, `https://r.example/?u=${A}`, `${A}.5`, A.slice(0, -1), `${A}&x=1`, `${A}|`]) {
      expect(read(plain), plain).toBe(`Read ${OMITTED}`);
    }
  });

  it('delimited forms count: brackets, quotes, whitespace, trailing sentence punctuation (up to three)', () => {
    for (const plain of [`<${A}>`, `(${A})`, `[${A}]`, `{${A}}`, `"${A}"`, `'${A}'`, `${A}.`, `${A},`, `${A}?!`, `${A}.)`, `see:\t${A}\r\n`, `${A}...`]) {
      expect(read(plain), plain).toBe(`Read [${A}]`);
    }
    expect(read(`${A}....`)).toBe(`Read ${OMITTED}`);
  });

  it('never over 2,048, never in a snippet run, never without a plain part', () => {
    const big = track(2_049);
    expect(render(`<a href="${big}">Read</a>`, { plainPart: big }).text).toBe(`Read ${OMITTED}`);
    const snip = beginLinkRun(true, { snippet: true, plainPart: A });
    expect(finishLinkRun(snip, newConvert(`<a href="${A}">Read</a>`, snip))?.text).toBe('Read');
    expect(read('')).toBe(`Read ${OMITTED}`);
  });

  it('at the lookup bound: the first 64 long links are looked up, the 65th is not', () => {
    const urls = Array.from({ length: 65 }, (_, i) => `${track(300)}${String(i).padStart(2, '0')}`);
    const r = render(urls.map((u) => `<p><a href="${u}">Read</a></p>`).join(''), { plainPart: urls.join('\n') });
    for (const u of urls.slice(0, 64)) expect(r.text).toContain(`Read [${u}]`);
    expect(r.text.endsWith(`Read ${OMITTED}`)).toBe(true);
    expect(count(r.text, OMITTED)).toBe(1);
  });

  it('at the size bound: only the first 262,144 characters of the plain part are searched', () => {
    const fill = 'w'.repeat(262_144 - A.length - 1);
    const inside = `${fill} ${A}`;
    expect(inside.length).toBe(262_144);
    expect(read(inside)).toBe(`Read [${A}]`);
    expect(read(`${fill}x ${A}`)).toBe(`Read ${OMITTED}`);
  });
});

describe('every bound of the work', () => {
  it('the link text examined: its first 256 characters (also inside <pre>, read from the DOM)', () => {
    const label = (n: number): string => `${'x'.repeat(n)}unsubscribe`;
    expect(out(`<a href="${track(300)}">${label(247)}</a>`)).toBe(`${label(247)} [${track(300)}]`);
    expect(out(`<a href="${track(300)}">${label(248)}</a>`)).toBe(`${label(248)} ${OMITTED}`);
    expect(out(`<pre><a href="${track(300)}">${label(247)}</a></pre>`)).toBe(`${label(247)}${track(300)}`);
    expect(out(`<pre><a href="${track(300)}">${label(248)}</a></pre>`)).toBe(`${label(248)} ${OMITTED}`);
  });

  it('the budget: once it is spent, links get no test and keep no long address', () => {
    // Each filler takes 513 units (one line end, its text's first 256 characters in two forms); a test sets 672 aside.
    // After 1,948 fillers 676 are left (the last link is tested), after 1,949 only 163 (it is not).
    const filler = `<p><a href="${track(300)}">${'w'.repeat(300)}</a></p>`;
    const last = `<p><a href="${track(301)}">Unsubscribe</a></p>`;
    expect(out(filler.repeat(1_948) + last).endsWith(`Unsubscribe [${track(301)}]`)).toBe(true);
    expect(out(filler.repeat(1_949) + last).endsWith(`Unsubscribe ${OMITTED}`)).toBe(true);
  }, 120_000);

  it('the <pre> test remembers each node: thousands of links under one deep <pre> and outside it render as before', () => {
    const inner = Array.from({ length: 2_000 }, (_, i) => `<a href="https://s.example/${i}">t${i}</a>`).join(' ');
    const html = `<pre>${'<span>'.repeat(200)}${inner}${'</span>'.repeat(200)}</pre><p>${inner}</p>`;
    expect(out(html)).toBe(today(html));
  });

  it('property: over generated documents with unsubscribe links, the markers are exactly the omitted ones (last three kept)', () => {
    for (const seed of [7, 8, 9, 0xfeed]) {
      const rnd = rng(seed);
      for (let n = 0; n < 60; n += 1) {
        let others = 0;
        let qualifying = 0;
        const parts: string[] = [];
        for (let k = 1 + rnd(12); k > 0; k -= 1) {
          const hide = rnd(5) === 0;
          const wrap = (s: string): string => (hide ? `<div style="display:none">${s}</div>` : s);
          switch (rnd(4)) {
            case 0: if (!hide) qualifying += 1; parts.push(wrap(`<p><a href="${url(201 + rnd(1_800))}">${['Unsubscribe', 'Opt out', 'Manage preferences'][rnd(3)]}</a></p>`)); break;
            case 1: if (!hide) others += 1; parts.push(wrap(`<p><a href="${url(201 + rnd(600))}">Read more</a></p>`)); break;
            case 2: parts.push(wrap(`<p>Words ${rnd(100)} <a href="https://s.example/${rnd(99)}">short</a></p>`)); break;
            default: parts.push(wrap(`<h${1 + rnd(6)}>Title ${rnd(9)}</h1>`));
          }
        }
        const html = parts.join('');
        const r = render(html);
        assertClean(r.text);
        expect(markersIn(r.text).length, html).toBe(others + Math.max(0, qualifying - 3));
        expect(r.conversions, html).toBe(qualifying > 3 ? 2 : 1);
      }
    }
  });
});

// ------------------------------------------------------------------------------------------------
// The text before a link ends at the previous link; a link's own text ranks first; the work of that reading is bounded
// by the window and charged to the budget (measured by the run's own counter, never by the clock).

/**
 * Units the deciding run of `html` took from its budget. The run is opaque to callers: this reads the counter it keeps
 * of what is left of its budget (`budget`), so the measure is exact and does not depend on the clock.
 */
function unitsSpent(html: string): number {
  const run = beginLinkRun(false);
  newConvert(html, run);
  const left = (run as unknown as { budget?: unknown }).budget;
  expect(typeof left).toBe('number');
  return LINK_LIMITS.matchBudget - (left as number);
}

describe('the text before a link ends at the previous link (one-row footers)', () => {
  const U = NL.footerLinkUrl;
  const A = track(300);
  const DOT = ch(0xb7);
  // Written out by hand: each footer as it must render.
  const EXPECTED: Readonly<Record<string, string>> = {
    '1 retail row': 'You are receiving this email because you signed up at Example Store.\n'
      + `Unsubscribe [${U('unsubscribe')}] | Privacy Policy ${OMITTED} | Terms ${OMITTED} | Contact us ${OMITTED}`,
    '2 profile row': `Update Profile ${OMITTED} | Unsubscribe [${U('unsubscribe')}] | Privacy ${OMITTED} | View online ${OMITTED} | Contact ${OMITTED}`,
    '3 preferences sentence, then a social row': `You can update your preferences [${U('preferences')}] or unsubscribe [${U('unsubscribe')}] at any time.\n\n`
      + `Facebook ${OMITTED} Twitter ${OMITTED} Instagram ${OMITTED}`,
    '4 social row, then a dotted row': `Facebook ${OMITTED} LinkedIn ${OMITTED} YouTube ${OMITTED}\n\n`
      + `Unsubscribe [${U('unsubscribe')}] ${DOT} Manage preferences [${U('preferences')}] ${DOT} Privacy ${OMITTED} ${DOT} Cookie preferences [${U('cookies')}]`,
    '5 retail row, unsubscribe last': 'Example Store, 1 Example Street, Exampletown.\n'
      + `Privacy Policy ${OMITTED} | Terms ${OMITTED} | Contact us ${OMITTED} | Unsubscribe [${U('unsubscribe')}]`,
    '6a opt-out phrase as link text, then social links': `Don't want these emails? Opt out [${U('optout')}] or change preferences [${U('preferences')}] - `
      + `Twitter ${OMITTED} LinkedIn ${OMITTED} YouTube ${OMITTED} RSS ${OMITTED}`,
    '6b opt-out phrase as text before click here, then social links': `Don't want these emails? Opt out or change preferences: click here [${U('optout')}] - `
      + `Twitter ${OMITTED} LinkedIn ${OMITTED} YouTube ${OMITTED} RSS ${OMITTED}`,
  };

  it('the table covers every footer; no listed word is in `Update Profile`', () => {
    expect(NL.ONE_ROW_FOOTERS.map((f) => f.name)).toEqual(Object.keys(EXPECTED));
    expect(UNSUBSCRIBE_LINK_WORDS.some((w) => 'update profile'.includes(w))).toBe(false);
  });

  it.each(NL.ONE_ROW_FOOTERS.map((f) => [f.name, f.html] as const))('%s', (name, html) => {
    const r = render(html);
    expect(r.fallback).toBe(false);
    expect(r.conversions).toBe(1);
    expect(r.text).toBe(EXPECTED[name]);
  });

  it('the text between the previous link and this one counts; text joined to the previous link counts when its word fits', () => {
    expect(out(`<p><a href="${U('privacy')}">Privacy</a> To unsubscribe <a href="${A}">click here</a></p>`))
      .toBe(`Privacy ${OMITTED} To unsubscribe click here [${A}]`);
    // A layout table runs its cells together: `Unsubscribe:` is joined to the previous link's note (a 15-character word).
    expect(out(`<table><tr><td><a href="${U('privacy')}">Privacy</a></td><td>Unsubscribe: <a href="${A}">here</a></td></tr></table>`))
      .toBe(`Privacy ${OMITTED}Unsubscribe: here [${A}]`);
    // Joined to a shown address instead, the word is longer than the 80 characters: it is not read (the whole word is the bound).
    const shown = `https://example.org/${'p'.repeat(80)}`;
    expect(out(`<table><tr><td><a href="${shown}">Privacy</a></td><td>Unsubscribe: <a href="${A}">here</a></td></tr></table>`))
      .toBe(`Privacy [${shown}]Unsubscribe: here ${OMITTED}`);
  });

  it('the `Info, here` input: the comma joined to the earlier link\'s address is all that is read', () => {
    expect(out(`<p><a href="https://example.org/unsubscribe">Info</a>, <a href="${A}">here</a></p>`))
      .toBe(`Info [https://example.org/unsubscribe], here ${OMITTED}`);
  });

  it('the earlier wins hold: the phrase before `click here` or `here` keeps its address; a link after it does not qualify', () => {
    expect(out(`<p>To unsubscribe from these emails, <a href="${A}">click here</a></p>`)).toBe(`To unsubscribe from these emails, click here [${A}]`);
    expect(out(`<p>unsubscribe <a href="${A}">here</a></p>`)).toBe(`unsubscribe here [${A}]`);
    expect(out(`<p>To stop receiving these emails, <a href="${A}">click here</a>. <a href="${U('about')}">About us</a></p>`))
      .toBe(`To stop receiving these emails, click here [${A}]. About us ${OMITTED}`);
  });

  it('a link without an address ends the text as well; a named anchor (no href) does not', () => {
    expect(out(`<p>Unsubscribe <a href="javascript:void(0)">x</a> <a href="${A}">here</a></p>`)).toBe(`Unsubscribe x here ${OMITTED}`);
    expect(out(`<p>To unsubscribe <a name="u"></a><a href="${A}">click here</a></p>`)).toBe(`To unsubscribe click here [${A}]`);
  });

  it('a block closed inside the same container after the previous link: the text after that block still counts', () => {
    expect(out(`<div><a href="${U('privacy')}">Privacy</a><p>x</p>To unsubscribe <a href="${A}">click here</a></div>`))
      .toBe(`Privacy ${OMITTED}\n\nx\n\nTo unsubscribe click here [${A}]`);
  });

  it('the previous link inside inline markup or a heading ends the text as well', () => {
    expect(out(`<p><b><a href="${U('unsubscribe')}">Unsubscribe</a></b> | <a href="${A}">Privacy</a></p>`))
      .toBe(`Unsubscribe [${U('unsubscribe')}] | Privacy ${OMITTED}`);
    expect(out(`<h3><a href="${U('unsubscribe')}">Unsubscribe</a> | <a href="${A}">Privacy</a></h3>`))
      .toBe(`UNSUBSCRIBE [${U('unsubscribe')}] | PRIVACY ${OMITTED}`);
  });
});

describe('unsubscribe links: a link\'s own text ranks above the text before it, the last ones of each rank win', () => {
  const U = NL.footerLinkUrl;
  const named = (tag: string, text: string): string => `<p><a href="${U(tag)}">${text}</a></p>`;
  const after = (tag: string, lead: string): string => `<p>${lead} <a href="${U(tag)}">click here</a></p>`;
  const ranked = named('o1', 'Unsubscribe') + named('o2', 'Manage preferences') + after('b1', 'To unsubscribe') + after('b2', 'To opt out');

  it('two own-text and two text-before matches: both own ones and the last text-before one keep their address', () => {
    const r = render(ranked);
    expect(r.text).toBe(`Unsubscribe [${U('o1')}]\n\nManage preferences [${U('o2')}]\n\nTo unsubscribe click here ${OMITTED}\n\nTo opt out click here [${U('b2')}]`);
    expect(r.conversions).toBe(2);
    expect(render(ranked).text).toBe(r.text);
  });

  it('an own-text match keeps its address ahead of text-before matches that come after it', () => {
    const html = after('b1', 'To unsubscribe') + named('o1', 'Unsubscribe') + after('b2', 'To opt out') + after('b3', 'To stop receiving these') + after('b4', 'Preferences:');
    expect(out(html)).toBe(`To unsubscribe click here ${OMITTED}\n\nUnsubscribe [${U('o1')}]\n\nTo opt out click here ${OMITTED}\n\n`
      + `To stop receiving these click here [${U('b3')}]\n\nPreferences: click here [${U('b4')}]`);
  });

  it('more than three own-text matches: the last three of them, and no text-before match', () => {
    const html = named('o1', 'Unsubscribe') + after('b1', 'To unsubscribe') + named('o2', 'Opt out') + named('o3', 'Manage preferences') + named('o4', 'Unsubscribe');
    expect(out(html)).toBe(`Unsubscribe ${OMITTED}\n\nTo unsubscribe click here ${OMITTED}\n\nOpt out [${U('o2')}]\n\n`
      + `Manage preferences [${U('o3')}]\n\nUnsubscribe [${U('o4')}]`);
  });

  it('text-before matches only: the last three', () => {
    const html = [1, 2, 3, 4, 5].map((i) => after(`b${i}`, 'To unsubscribe')).join('');
    const t = out(html);
    expect(t.startsWith(`To unsubscribe click here ${OMITTED}\n\nTo unsubscribe click here ${OMITTED}\n\n`)).toBe(true);
    expect(count(t, OMITTED)).toBe(2);
    for (const i of [3, 4, 5]) expect(t, String(i)).toContain(`click here [${U(`b${i}`)}]`);
    expect(t.includes(U('b1')) || t.includes(U('b2'))).toBe(false);
  });

  it('with a sentinel character in the mail, the plain-mode rerun keeps the same ranked links (two conversions in all)', () => {
    const r = render(`<p>${OPEN}</p>${ranked}`);
    expect(r.fallback).toBe(true);
    expect(r.conversions).toBe(2);
    expect(markersIn(r.text)).toEqual([]);
    for (const tag of ['o1', 'o2', 'b2']) expect(r.text, tag).toContain(`[${U(tag)}]`);
    expect(r.text).not.toContain(U('b1'));
  });
});

describe('the text before a link: one word of any size costs nothing, and every character read is charged', () => {
  const K = `${L}link, address omitted${R}`;
  const J = `${L}image link, address omitted${R}`;
  const W = 'w'.repeat(20_000);

  it('the long-word input (scaled): the word and 200 joined notes, no fallback, one conversion, and 1 unit of work', () => {
    const html = NL.longWordHtml(20_000, 200);
    const r = render(html);
    expect(r.fallback).toBe(false);
    expect(r.conversions).toBe(1);
    expect(r.text).toBe(`${W}${K.repeat(200)}`);
    // The first link visits the word and reads only its length (one step, no character); each later link starts after
    // the previous one, which ended exactly where the word (with its notes) ends, so it reads nothing.
    expect(unitsSpent(html)).toBe(1);
  });

  it('its variants: image links, mailto: links, the word in a 1px white span (1 unit each)', () => {
    expect(out(NL.longWordHtml(20_000, 200, 'image'))).toBe(`${W}${J.repeat(200)}`);
    expect(out(NL.longWordHtml(20_000, 200, 'mailto'))).toBe(`${W}${K.repeat(200)}`);
    expect(out(NL.longWordHtml(20_000, 200, 'tinySpan'))).toBe(`${W}${K.repeat(200)}`);
    for (const kind of ['image', 'mailto', 'tinySpan'] as const) expect(unitsSpent(NL.longWordHtml(20_000, 200, kind)), kind).toBe(1);
  });

  it('a long word joined to the end of the previous link is not read either: the whole word must fit', () => {
    const link = `<a href="${NL.LONG_WORD_LINK_URL}"></a>`;
    const html = `<p>${link}${W}${link.repeat(200)}</p>`;
    expect(out(html)).toBe(`${K}${W}${K.repeat(200)}`);
    expect(unitsSpent(html)).toBe(1);
  });

  it('a word longer than what is left of the 80 characters ends the text unread, even when its end would match', () => {
    // 86 characters ending in `unsubscribe`: not read at all (before, its last 80 characters were).
    expect(out(`<p>${'x'.repeat(75)}unsubscribe <a href="${track(300)}">here</a></p>`)).toBe(`${'x'.repeat(75)}unsubscribe here ${OMITTED}`);
    expect(out(`<p>${'x'.repeat(69)}unsubscribe <a href="${track(300)}">here</a></p>`)).toBe(`${'x'.repeat(69)}unsubscribe here [${track(300)}]`);
  });

  it('every character read is charged: the words before the link (whole), the line end, the link text in two forms', () => {
    // To(2) unsubscribe(11) from(4) these(5) emails,(7): 29 characters in 5 words, 1 line end; `click here` 10 + 9.
    expect(unitsSpent(`<p>To unsubscribe from these emails, <a href="${track(300)}">click here</a></p>`)).toBe(29 + 6 + 19);
    // The word holding the previous link's end is read whole to take its tail `,` (34 characters, one step); `here` 4 + 4.
    expect(unitsSpent(`<p><a href="https://example.org/unsubscribe">Info</a>, <a href="${track(300)}">here</a></p>`)).toBe(34 + 1 + 8);
  });
});

