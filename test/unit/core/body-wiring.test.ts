// The wired message-body rendering end to end: the constructed newsletters (test/fixtures/mail/mime/newsletters.ts)
// through the real mail-reading path (the checked fetch result, the iCloud presenter's parseMessage, the result
// renderer), what the owner will see; every existing MIME fixture of the repository against what the code BEFORE this
// step produced (recorded below as hashes from the real functions of the previous tree, and recomputed here by a frozen
// copy of the old rules, which must reproduce them), where each output is either identical or differs for a stated rule;
// and exactly what changes for reply and forward quoting. The 'body' output hashes the parsed body WITHOUT its
// `wholeText` key: that flag (an uncut body of at least 1,000 characters whose end is known) is never rendered, the code
// before this step had no such key, and its presence is pinned on its own below; nothing else is left out. Then the
// long-address, whole-body, snippet and nested-body rules over the real path. Unusual characters are built from code
// points.
import { compile, type DomNode, type FormatCallback } from 'html-to-text';
import PostalMime from 'postal-mime';
import { describe, expect, it } from 'vitest';
import { presentMessage } from '../../../src/categories/mail/present/icloud';
import { MIDDLE_MARKER } from '../../../src/core/body-text';
import { htmlToSafeFullText, sanitizeText, styleIsHidden, truncateChars, untrusted, type UntrustedText } from '../../../src/core/content';
import { LIMITS } from '../../../src/core/limits';
import { LINK_MARKERS, neutralizeMarkers } from '../../../src/core/link-render';
import { renderSuccess } from '../../../src/mcp/render';
import { composeMessage, FORWARD_MAX_CHARS, originalFromParsed, QUOTE_MAX_CHARS } from '../../../src/protocols/mime/compose';
import { extractAttachment, PARSE_OPTIONS, parseMessage, type ParsedMessage, snippetFromPartial } from '../../../src/protocols/mime/parse';
import { rawMessage } from '../../fakes/fake-linked';
import { MESSAGE_LUNCH } from '../../fixtures/mail/imap/messages';
import * as M from '../../fixtures/mail/mime/messages';
import * as NL from '../../fixtures/mail/mime/newsletters';
import * as O from '../../fixtures/mail/service/originals';
import { checked, fetchedGet } from '../categories/mail/read-fakes';

const enc = new TextEncoder();
const dec = new TextDecoder();
const ch = (cp: number): string => String.fromCodePoint(cp);
const L = ch(0x27ea);
const R = ch(0x27eb);
const GL = ch(0x00ab);
const GR = ch(0x00bb);
const MIDDLE_WORDS = MIDDLE_MARKER.trim();
const SERVER_MARKERS: readonly string[] = [...Object.values(LINK_MARKERS), MIDDLE_WORDS];
const count = (s: string, sub: string): number => s.split(sub).length - 1;
const NONCE = 'Wire_n0nce';
const NOW = Date.UTC(2026, 10, 11, 10, 0, 0);
const UUID = '7A3C1E2B-1111-4222-8333-944455556666';

// ---------------------------------------------------------------------------------------------------------------------
// The real path: the checked fetch result of the IMAP connector, the iCloud presenter, the renderer.

async function present(raw: string | Uint8Array, maxChars: number = LIMITS.bodyCharsDefault, size?: number) {
  const f = checked('fetchMessage', fetchedGet({ uid: 5, raw, ...(size !== undefined ? { size } : {}) })) as Parameters<typeof presentMessage>[0];
  return presentMessage(f, maxChars);
}
/** The rendered mail_get result (the `result` member of the envelope) and the whole rendered text. */
async function shown(raw: string | Uint8Array, maxChars?: number): Promise<{ result: Record<string, unknown> & { body: { text: string; truncated: boolean; originalChars?: number } }; out: string }> {
  const out = (renderSuccess('mail_get', { account: 'icloud', ...(await present(raw, maxChars)) }, NONCE).content[0] as { text: string }).text;
  return { result: JSON.parse(out).result, out };
}
async function parsed(raw: string | Uint8Array, maxChars: number = LIMITS.bodyCharsDefault): Promise<ParsedMessage> {
  const b = typeof raw === 'string' ? enc.encode(raw) : raw;
  return parseMessage(b, { sizeBytes: b.byteLength, maxChars });
}
/** Every reserved bracket in `s` belongs to a server marker; returns the markers. */
function serverMarkersIn(s: string): string[] {
  const spans = [...s.matchAll(new RegExp(`${L}[^${L}${R}]*${R}`, 'g'))].map((m) => m[0]);
  for (const m of spans) expect(SERVER_MARKERS, m).toContain(m);
  expect(count(s, L)).toBe(spans.length);
  expect(count(s, R)).toBe(spans.length);
  return spans;
}

// ---------------------------------------------------------------------------------------------------------------------
// The corpus: every existing MIME fixture of the repository (and the constructed newsletters).

interface Fx { name: string; raw: Uint8Array; sizeBytes: number }
const fx = (name: string, raw: string | Uint8Array, sizeBytes?: number): Fx => {
  const b = typeof raw === 'string' ? enc.encode(raw) : raw;
  return { name, raw: b, sizeBytes: sizeBytes ?? b.byteLength };
};
const CORPUS: readonly Fx[] = [
  fx('HOSTILE_ORIGINAL', M.HOSTILE_ORIGINAL), fx('DECEPTIVE_FROM', M.DECEPTIVE_FROM), fx('THREAD_ORIGINAL', M.THREAD_ORIGINAL),
  fx('MULTIPART_ALTERNATIVE', M.MULTIPART_ALTERNATIVE), fx('NESTED_MIXED', M.NESTED_MIXED), fx('LATIN1', M.LATIN1),
  fx('HTML_ONLY_HIDDEN', M.HTML_ONLY_HIDDEN), fx('MIXED_TEXT_AND_HTML', M.MIXED_TEXT_AND_HTML), fx('TRUNCATED', M.TRUNCATED, 5 * 1024 * 1024),
  fx('oversizedMessage', M.oversizedMessage()), fx('deeplyNested30', M.deeplyNested(30)), fx('MESSAGE_LUNCH', MESSAGE_LUNCH),
  fx('FRIEND_ORIGINAL', O.FRIEND_ORIGINAL), fx('REPLY_TO_ATTACKER', O.REPLY_TO_ATTACKER), fx('SMUGGLING', O.SMUGGLING),
  fx('GROUP_REPLY_TO', O.GROUP_REPLY_TO), fx('MANY_REPLY_TO', O.MANY_REPLY_TO), fx('KELVIN_REPLY_TO', O.KELVIN_REPLY_TO),
  fx('VARIANT_REPLY_TO', O.VARIANT_REPLY_TO), fx('manyAttachments3', O.manyAttachments(3)), fx('manyAttachments102', O.manyAttachments(102)),
  fx('smallMessage7', O.smallMessage(7)), fx('rawMessage', rawMessage()), fx('LINKED_RAW', rawMessage({ subject: 'Board deck', body: 'Numbers attached.' })),
  fx('rawMessageHtml', rawMessage({ html: '<p>Hello <b>there</b>, see <a href="https://work.example/doc">the doc</a>.</p>' })),
  fx('rawMessageAttachment', rawMessage({ attachment: { name: 'n.txt', type: 'text/plain', text: 'attached text' } })),
  fx('N1_STUB_PLAIN', NL.N1_STUB_PLAIN), fx('N2_FULL_PLAIN', NL.N2_FULL_PLAIN), fx('N3_HTML_ONLY_TRACKING', NL.N3_HTML_ONLY_TRACKING),
  fx('N3B_CLICK_HERE', NL.N3B_CLICK_HERE), fx('N4_LONG_HTML', NL.N4_LONG_HTML), fx('N5_LIST_HEADERS', NL.N5_LIST_HEADERS),
  fx('FAITHFUL_SHORTER_PLAIN', NL.FAITHFUL_SHORTER_PLAIN), fx('HIDDEN_HEAVY_HTML', NL.HIDDEN_HEAVY_HTML), fx('LINK_HEAVY_HTML', NL.LINK_HEAVY_HTML),
  fx('WHITESPACE_ONLY_PLAIN', NL.WHITESPACE_ONLY_PLAIN), fx('HTML_ONLY_SHORT', NL.HTML_ONLY_SHORT), fx('PLAIN_ONLY_SHORT', NL.PLAIN_ONLY_SHORT),
  fx('IMPURE_MIXED', NL.IMPURE_MIXED), fx('EMPTY_BODY', NL.EMPTY_BODY), fx('MARKER_IMITATION_PLAIN', NL.MARKER_IMITATION_PLAIN),
  fx('MARKER_IMITATION_HTML', NL.MARKER_IMITATION_HTML),
  ...NL.THRESHOLD_CASES.flatMap((c) => (['none', 'whitespace', 'invisible'] as const).map((p) => fx(`thr ${c.plainVisible}/${c.htmlVisible}/${p}`, NL.thresholdMessage(c.plainVisible, c.htmlVisible, p)))),
];

async function h(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)));
  return [...d.slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------------------------------------------------
// The rules BEFORE this step, frozen: the conversion with the built-in anchor formatter (200-character rewrite), the
// old body choice (the plain text when it is non-empty and pure, or there is no HTML), the start-only cut, no
// neutralization. Checked against the recorded HEAD hashes for every fixture below.

const OLD_SKIP_TAGS = [
  'head', 'style', 'script', 'noscript', 'template', 'svg', 'img', 'iframe', 'object', 'picture', 'video', 'audio',
  'form', 'button', 'input', 'select', 'map',
];
function oldIsHidden(elem: DomNode): boolean {
  const a = elem.attribs ?? {};
  if (Object.prototype.hasOwnProperty.call(a, 'hidden')) return true;
  const aria = a['aria-hidden'];
  if (typeof aria === 'string' && aria.trim().toLowerCase() === 'true') return true;
  return typeof a.style === 'string' && styleIsHidden(a.style);
}
const oldHiddenAware: FormatCallback = (elem, walk, builder) => {
  if (oldIsHidden(elem)) return;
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
const oldConvert = compile({
  wordwrap: false,
  limits: { maxDepth: 256 },
  formatters: { hiddenAware: oldHiddenAware },
  selectors: [
    ...OLD_SKIP_TAGS.map((t) => ({ selector: t, format: 'skip' })),
    { selector: 'a', format: 'anchor', options: { linkBrackets: ['[', ']'], pathRewrite: (p: string): string => (typeof p === 'string' && p.length <= 200 ? p : '') } },
    { selector: '[style]', format: 'hiddenAware' },
    { selector: '[aria-hidden]', format: 'hiddenAware' },
    { selector: '[hidden]', format: 'hiddenAware' },
  ],
});
const oldFullHtml = (html: string): string => {
  try {
    return sanitizeText(oldConvert(html));
  } catch {
    return '';
  }
};
const oldHtmlBody = (html: string, max: number): UntrustedText => {
  const clean = oldFullHtml(html);
  const t = truncateChars(clean, max);
  return { kind: 'untrusted', text: t.text, truncated: t.truncated, originalChars: clean.length };
};

class PureProbe extends PostalMime {
  textIsPure(): boolean {
    const map = (this as unknown as { textMap?: unknown }).textMap;
    if (!(map instanceof Map)) return false;
    for (const entry of map.values()) {
      if (entry === null || typeof entry !== 'object') return false;
      if ('html' in entry && !('plain' in entry)) return false;
    }
    return true;
  }
}
interface Parts { text: string; html: string; pure: boolean; complete: boolean }
async function partsOf(f: Fx): Promise<Parts> {
  const complete = f.sizeBytes <= LIMITS.fullParseMaxBytes && f.raw.byteLength <= LIMITS.fullParseMaxBytes;
  const p = new PureProbe(PARSE_OPTIONS);
  const email = await p.parse(complete ? f.raw : f.raw.subarray(0, LIMITS.partialFetchBytes));
  return { text: typeof email.text === 'string' ? email.text : '', html: typeof email.html === 'string' ? email.html : '', pure: p.textIsPure(), complete };
}
const oldChoice = (p: Parts): ParsedMessage['bodySource'] => (p.text.length > 0 && (p.pure || p.html.length === 0) ? 'text' : p.html.length > 0 ? 'html' : 'none');
function oldBody(p: Parts, max: number): UntrustedText {
  const src = oldChoice(p);
  const body = src === 'text' ? untrusted(p.text, max) : src === 'html' ? oldHtmlBody(p.html, max) : untrusted('', max);
  if (!p.complete) body.truncated = true;
  return body;
}
async function oldSnippet(raw: Uint8Array): Promise<UntrustedText | null> {
  try {
    const p = new PureProbe(PARSE_OPTIONS);
    const email = await p.parse(raw.subarray(0, Math.min(raw.byteLength, LIMITS.snippetFetchBytes)));
    const parts: Parts = { text: typeof email.text === 'string' ? email.text : '', html: typeof email.html === 'string' ? email.html : '', pure: p.textIsPure(), complete: true };
    const src = oldChoice(parts);
    if (src === 'none') return null;
    const text = src === 'text' ? untrusted(parts.text, LIMITS.snippetFetchBytes).text : oldHtmlBody(parts.html, LIMITS.snippetFetchBytes).text;
    return untrusted(sanitizeText(text).replace(/\s+/g, ' ').trim(), LIMITS.snippetChars);
  } catch {
    return null;
  }
}
function composed(orig: ReturnType<typeof originalFromParsed>, kind: 'reply' | 'forward'): { bytes: Uint8Array; envelopeRecipients: string[] } {
  return composeMessage({ mode: 'draft', from: 'owner@icloud.com', to: ['friend@example.org'], subject: 'S', body: 'B', now: NOW, uuid: () => UUID, [kind]: orig });
}
const composeHash = async (c: { bytes: Uint8Array; envelopeRecipients: string[] }): Promise<string> => h(`${dec.decode(c.bytes)}|${c.envelopeRecipients.join(',')}`);

// ---------------------------------------------------------------------------------------------------------------------
// HEAD: recorded (before any change of this step) from the real functions of the previous tree: parseMessage at
// maxChars 1,000 / 20,000 / 100,000 as [bodySource, body]; extractAttachment of every readable attachment at 1,000 and
// 50,000; a reply and a forward composed from parseMessage at composeBodyMax; snippetFromPartial. Each value is five
// SHA-256 prefixes (body, attachments, reply, forward, snippet), or `throws:<code>` where the parse failed.
const HEAD: Readonly<Record<string, string>> = {
  'HOSTILE_ORIGINAL': '313bf531415abfcbca0835dc79e5e9e3 4f53cda18c2baa0c0354bb5f9a3ecbe5 d36200068ef17622eb23373e2bb1fc3f 9f2dbe5b1863f144295ee09354ede88e ce0ba043e754f0c0f0b0ac1e775ecd5d',
  'DECEPTIVE_FROM': '7a9240ecfd76b96815581ae4fc3cd21a 4f53cda18c2baa0c0354bb5f9a3ecbe5 d7f2a5c24f94e7d9d1d0b80c76fa9e0b d4234948fe4d70c749f914b08eef48c3 97b7740351daa79acd8415b129d24fda',
  'THREAD_ORIGINAL': '447645fdac60fdd858096288e543e836 4f53cda18c2baa0c0354bb5f9a3ecbe5 4e6e0844e86942342e9cdcada52de5fa 0a529ba954d8333aa2fdbf41635e019d 514f7aa009caedde366687e0195ff762',
  'MULTIPART_ALTERNATIVE': '9248a21d68272b3f1559d4ed91ff7caf 4f53cda18c2baa0c0354bb5f9a3ecbe5 245462b0a894f8c6c3ab03f848d5180e 95c2210a79efcae68b602ca2324f5689 1c53945714eaba3e772063852349721a',
  'NESTED_MIXED': '0aab1a18f5e9b2a3bac26da36fdb4fe3 cb5c4b3b70ad1a15b8202e5bba099343 300a6a8aeca34cee511b6b83276f579b 5995f16bfb1dcf0894ecb189b018ab87 64ae566681a19e54311ba8e781c0bbd7',
  'LATIN1': '724c87d5a6896cae0e5f037f9b3bfa24 2a723ebcc6ef74b056b3e73c72e5d1ba 2c3e4ba634cd3c260f197c66e61d570a 59583681bc4ec7a6ab0d99296d6b2ad0 a3dd49b0c29444efd2ecf3801bbb3462',
  'HTML_ONLY_HIDDEN': 'ffa7401ad9a26549e951d703d04219ca 4f53cda18c2baa0c0354bb5f9a3ecbe5 33dc8a538767ceb977ae8d952110b0e8 be7b14aefbac06c4d2acff550b07f7fb 163b2f182dd6fa89b255248c1c91a874',
  'MIXED_TEXT_AND_HTML': 'ed1930f43c92516e3200f31fdfaefdb6 4f53cda18c2baa0c0354bb5f9a3ecbe5 73431c0898759313e2f834b0d144e21d f710f59cf93a0a7619d1ac6886cca849 781e3a680543fe319e6772e67ade00a5',
  'TRUNCATED': '5b21053bcbd63dfd71c9c93469419a3a 4f53cda18c2baa0c0354bb5f9a3ecbe5 7d8a742ee7356fb8f3b33be338b754e8 e1e7b75ff43f87b7c5ed11ad627d755f 1870a4c7522e9ce723fff76c772e3926',
  'oversizedMessage': '1e5a66b780abd779fd3cd50b27df4644 4f53cda18c2baa0c0354bb5f9a3ecbe5 05555b79a1c8c71248b180246e2ff048 d23b8a894d1bebf6e4a5995a94a4d835 b394963628f8b50ca45c65ea73a868a2',
  'deeplyNested30': 'throws:too_large - - - 74234e98afe7498fb5daf1f36ac2d78a',
  'MESSAGE_LUNCH': '442ed223b390ae2f2602889c09b2f8ea 4f53cda18c2baa0c0354bb5f9a3ecbe5 78aa33fa72cd66731c8386dd5fd8837d 141f67cace951d9e894bd297a9c67e68 1cba4b8636e46aa6fec409e58ef83c75',
  'FRIEND_ORIGINAL': '0efd145793c7926fce6d520cb3d4ea96 4f53cda18c2baa0c0354bb5f9a3ecbe5 cf9307a981f1a3b3c65cb455b607e102 88ac1aab71a92bce183e4aeb74bcc53b ebc0d722b05a5d009fea346220b6efb1',
  'REPLY_TO_ATTACKER': '9909a2b52541c9a0a552692830bf534b 4f53cda18c2baa0c0354bb5f9a3ecbe5 88118f7267dd7fe6ed31cb1e73ad6350 9f2e7b9c7ec545de8b2b62a6251f574d fd939f1e0915f3a143b5cd972f3bc4cd',
  'SMUGGLING': 'fe2fc642ec31cf8764c2ef780b6762e2 4f53cda18c2baa0c0354bb5f9a3ecbe5 811fa9909b5d037e2df5c4999201162a e9d8b24937ff9ba9824e7c3bf2327519 840f3f1a2d690ccd919cbdd9aa8b1f6d',
  'GROUP_REPLY_TO': 'cfd8d989e497d63af62aea735509b5ba 4f53cda18c2baa0c0354bb5f9a3ecbe5 923caf0524adaaccc6df24f6bb508eae bab29a217458492211590b5bd58d40eb 68b406ee05597c8241b4e9c93b54f415',
  'MANY_REPLY_TO': 'a8b795045d311a28dc2f70a76e042e30 4f53cda18c2baa0c0354bb5f9a3ecbe5 19832427045835a5bc46d3eaf0a02705 9596a821008b94260d93043f2b634388 a5e24ac474c16e744260f0722106176e',
  'KELVIN_REPLY_TO': '09e997c96ea169d82938ddb45b00cd71 4f53cda18c2baa0c0354bb5f9a3ecbe5 ec229d478a03d75f16e787f338d78359 5ffe772541fb0e2a451a56ed4438f55b 8fecfe58fb56f8d8c94c6a6d84718e68',
  'VARIANT_REPLY_TO': '2348c6cd1fbab940d87d312fcaa9f5db 4f53cda18c2baa0c0354bb5f9a3ecbe5 4cc18c8936aa5c9f0d7db2d74c70785b 573a9df4719c16deee05595e1b6b121c a9d2a3083cf167db4d1242a2a4b969ce',
  'manyAttachments3': '53e4820ea01096841341f0798059d8cc 5b90960d1261d5034f33571ac008d8f5 58980720203c8c2d21312025818026de e692282faabc0c7f407fa3c121f770a7 74234e98afe7498fb5daf1f36ac2d78a',
  'manyAttachments102': '53e4820ea01096841341f0798059d8cc ea8eafee1afb965fc599de5faad1a714 58980720203c8c2d21312025818026de e692282faabc0c7f407fa3c121f770a7 74234e98afe7498fb5daf1f36ac2d78a',
  'smallMessage7': '2cc8baa6d16e24ab8186b3d950fa6c96 4f53cda18c2baa0c0354bb5f9a3ecbe5 23ad7f0eafed584447c94e143ddc3afb 4ed3b6583c54ed4b4f5a3c02a493ffb7 5c565adbd87386245f1dae476033e846',
  'rawMessage': '0d96e2e80d54caf0433432eb695596bc 4f53cda18c2baa0c0354bb5f9a3ecbe5 e7bf039b9f5b9b146ceb898725dac0b9 88e1ecb2d8f16cde1d20d8a801fa1c8d e89aaf264d1cab6083fb4a5804d343dd',
  'LINKED_RAW': '9ea4129c97172a515e2e791a8eab3e75 4f53cda18c2baa0c0354bb5f9a3ecbe5 41ac850fd047253bfc9b4844efc39c62 4ac4d230bff27532fe951c9846e64819 b9064fba11855b56dcdeb4ab40f54441',
  'rawMessageHtml': '787a05dcfa9c5f4e32c26fe3c51a0a23 4f53cda18c2baa0c0354bb5f9a3ecbe5 ee30003b3566e5ff6d24e83ca87a6e2f c812a55fe6d2b4041fc170aaae3bda63 01a259827d2b997a0014b306832d825b',
  'rawMessageAttachment': 'a279a07cc95094048535f10678e7861e d02be2e21114c2f65e5ee58223494d2a de5f9f6d18b70c62037fc8352879182a 6bfec3768ef27909e52c77f4293022e2 bf186da209fc384f3ee07f1419202d99',
  'N1_STUB_PLAIN': '10ef3d169dacfcdb6386f0022c8db3de 4f53cda18c2baa0c0354bb5f9a3ecbe5 f343b3eac53287c04c269b040f282b9b 31ab2e5c38a3d46be3063166d92dd950 335b2f94ab89a6eaf1a76edf7192bbeb',
  'N2_FULL_PLAIN': '3c92e66fd30acdca37ced056af6ba3a4 4f53cda18c2baa0c0354bb5f9a3ecbe5 f018f93e69d929257b5351bc8a29184e 745563b9159ff8019c971ccf84c5f678 c8dee83c021653e162e9b0802c481c36',
  'N3_HTML_ONLY_TRACKING': '310c81551c969fe6a15bf99d2104fcac 4f53cda18c2baa0c0354bb5f9a3ecbe5 e0ebaf8744b969bf6e6fda8d3b70166c 51c0d35464f6fa0f9301156d4e340450 b5aa147b6c7918100a0556bb485f6c85',
  'N3B_CLICK_HERE': '8f7c8e3a3c4a53ff4004f97652f24959 4f53cda18c2baa0c0354bb5f9a3ecbe5 1c1db74779e2ce7ff99fc0213359d9e9 15001fbf8668dd7a8c387c593c57c413 1872994442a110fbb01a54659ce0433b',
  'N4_LONG_HTML': 'f4d8c2d1ec51b32551756ff3f3d4170e 4f53cda18c2baa0c0354bb5f9a3ecbe5 92894716b06da4fe9603d4175b33629d cae04481c1eb85682c13d1e1b08ceb74 57013c859313f16f44f73fc544df8d8f',
  'N5_LIST_HEADERS': 'dec3a4844646c369661366c174d47898 4f53cda18c2baa0c0354bb5f9a3ecbe5 9f19023dd91f9aca91243a6df560a6d5 1bcc98544374a47ee584ba1df17a1ce3 f27ac31b01fc1f1b873173ae6daff551',
  'FAITHFUL_SHORTER_PLAIN': 'b41701a524f0b1f3a461b69552fc4a86 4f53cda18c2baa0c0354bb5f9a3ecbe5 310d3085c1642a2e6f0e523e5e543c35 680cf20ee165707c696e6909b1ecbacc 1b3489bf15dc245a96b3b8d6fbcddc17',
  'HIDDEN_HEAVY_HTML': 'dfd04e4ae43c858d6e47fb4b18cabffd 4f53cda18c2baa0c0354bb5f9a3ecbe5 a6f56de4ada9aa6a1fcdce8d95aec272 be4ce62e5cc0d3b64ff7b1e9597b31ee 236ea630918ca10f3e4cadfca40c4240',
  'LINK_HEAVY_HTML': '044d7e7af3bd45c13597f7cace9b2cf7 4f53cda18c2baa0c0354bb5f9a3ecbe5 c34d5369b62c770247d5604e033fcb55 0953295eb0e3a29367459bb864af6121 2e1d90aa9d5495b5f85a75e674150140',
  'WHITESPACE_ONLY_PLAIN': '0389da0a7bbaee402fc657c2f2f82c66 4f53cda18c2baa0c0354bb5f9a3ecbe5 25aabd5fb7d351f02fd55cb7ffac140e 135fe9a5a7efd4a43b3f0cbeab9faf37 defd24c622717ec1ed4ea4b59963f698',
  'HTML_ONLY_SHORT': '6c49889c28622dec3fc65b4022346bae 4f53cda18c2baa0c0354bb5f9a3ecbe5 e4dc92dc505cc2ad42470ceaa748f88f 6bbee7fbc3952cf15ff67070d33984a7 11b1ce21df13aef4bfd7b2d0909e5c42',
  'PLAIN_ONLY_SHORT': 'b96a7eeafc9b9c13ca292deb942b9594 4f53cda18c2baa0c0354bb5f9a3ecbe5 94d2f888fb2605b6275e4396ba586e6e 2bdab613e9f7f59b5768ac0d5d23067e 11b1ce21df13aef4bfd7b2d0909e5c42',
  'IMPURE_MIXED': '53d451c78b5f41a0ca01d12ce4e9c6fa 4f53cda18c2baa0c0354bb5f9a3ecbe5 4c60c7b6bcc0a95eb67f1c8d0a294635 4cfd326d95b16940cc6c0d8ba6dcfb06 1d7d20f46065c307236c0862fdf60d92',
  'EMPTY_BODY': '53e4820ea01096841341f0798059d8cc 4f53cda18c2baa0c0354bb5f9a3ecbe5 2dc5c7e3efcd2a0e4fafa4455ee616f2 89ae9a186c23827b995744b66175b3f7 74234e98afe7498fb5daf1f36ac2d78a',
  'MARKER_IMITATION_PLAIN': 'c2775fd597aab0070cef2a56a4d70fc0 4f53cda18c2baa0c0354bb5f9a3ecbe5 adda7bca77d07b8d0bbfe56620bf120f 09374569cf5ed358fdf3a3cb13858fc7 831006aaeb45a52c09d9110b7cd6ea0b',
  'MARKER_IMITATION_HTML': 'aab2676074e720aa69419b5159b13e74 4f53cda18c2baa0c0354bb5f9a3ecbe5 4e075ad867c4972db628ed1595b503aa 7e9a23764664e5753a92fc1e950c10f6 76a5e4b96fc2af78908bda29ebc2a67d',
  'thr 500/1000/none': '5d62b9dc42e5a185ddc076906ebb6692 4f53cda18c2baa0c0354bb5f9a3ecbe5 b9bbb45af1bc4f52b807fd1ec1e492d1 4e648094250df43b5db4b23498ff65aa da0006ecdd07b331dac53cc66b71dac3',
  'thr 500/1000/whitespace': 'fe1063811cc8ffeafddc4d82c8da890b 4f53cda18c2baa0c0354bb5f9a3ecbe5 9b1953397e76a575e9d6fcf201e531eb ced51c793d846b46c7f981055f62045e da0006ecdd07b331dac53cc66b71dac3',
  'thr 500/1000/invisible': '5d62b9dc42e5a185ddc076906ebb6692 4f53cda18c2baa0c0354bb5f9a3ecbe5 071c7564bb6349787f5f98a61a0c1e69 ec96c035676992a648842aa1b5019611 da0006ecdd07b331dac53cc66b71dac3',
  'thr 501/1000/none': 'e932282f36cceb28ede6ee6981d9447b 4f53cda18c2baa0c0354bb5f9a3ecbe5 f9e6ee34dfe3d709b8b50303b3b4e3ff 793339865356726c9015a57964d0677e 447e43e9e4cc59d7b02f7b3166f84ad2',
  'thr 501/1000/whitespace': '8a843b853596bdd00554043e14ead397 4f53cda18c2baa0c0354bb5f9a3ecbe5 965756cc40a3c3fc21e13ac2d2606cc6 6dc7eb2023108250a419c6545771040a 447e43e9e4cc59d7b02f7b3166f84ad2',
  'thr 501/1000/invisible': 'e932282f36cceb28ede6ee6981d9447b 4f53cda18c2baa0c0354bb5f9a3ecbe5 76092c6ff9cc4e5488fe3eeb87da699f 06ae147e69b052b46cbe96cad18e579c 447e43e9e4cc59d7b02f7b3166f84ad2',
  'thr 400/801/none': '178e00eaa7124b9f054452eb94940f4d 4f53cda18c2baa0c0354bb5f9a3ecbe5 f1f8febdc72a329490a8d3e728c1d3ca 206b1c946d3b941a5304f2b72f0bbd54 6718334e80ebb8b6969783f0b16672db',
  'thr 400/801/whitespace': 'f38eb5a88c18854cff4d8e935da18bc1 4f53cda18c2baa0c0354bb5f9a3ecbe5 3cdc60ddd503fc236deb7b401c42730a 82a1f40989da5055491f6f1852fa8b7e 6718334e80ebb8b6969783f0b16672db',
  'thr 400/801/invisible': '178e00eaa7124b9f054452eb94940f4d 4f53cda18c2baa0c0354bb5f9a3ecbe5 a3dd79d179e098f9023cc0da5351049b 829ec6e597117052f8f64c3ba94bdfbb 6718334e80ebb8b6969783f0b16672db',
  'thr 401/801/none': 'b29998cdb53927cd61c5abbfe2bae1d5 4f53cda18c2baa0c0354bb5f9a3ecbe5 e16886f7c902b17535bfc02c3899b01d e6e244d1a39246727429c3377cff66d6 afde707393df80ed51f16ce3a813935d',
  'thr 401/801/whitespace': '28837ac5704fda45cc45ba7e24c04c1d 4f53cda18c2baa0c0354bb5f9a3ecbe5 69e390662e5b0ba135ac73865d2b5f9b 032f85cd64795d2a5c999e02d633ae0f afde707393df80ed51f16ce3a813935d',
  'thr 401/801/invisible': 'b29998cdb53927cd61c5abbfe2bae1d5 4f53cda18c2baa0c0354bb5f9a3ecbe5 bdb507fd33364104b67052ab151f8005 0f4951f7b843ec5ee546f2f411db6f4f afde707393df80ed51f16ce3a813935d',
  'thr 100/299/none': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 df83f5838e1a69598d9e25c4cc3ec723 bdeacd3ef723b714d0347af76f735aad fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/299/whitespace': '5bab6dc9bdc5a5f7c33d22b02fb1777d 4f53cda18c2baa0c0354bb5f9a3ecbe5 80a4ad7c85de7742770a228c3d1e650f aacbd7957b7ecf64c1639b2dbe5d3d7b fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/299/invisible': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 34aa6888d152beb407f9de30448712d6 de34dae74aa4907fdc4e69c73cfd5eaa fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/300/none': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 9ba0b3b63539c553adb0614bdee77f82 7916795adb03ffd53053ab27a43d36fe fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/300/whitespace': '5bab6dc9bdc5a5f7c33d22b02fb1777d 4f53cda18c2baa0c0354bb5f9a3ecbe5 08af8be3df6bf3866b0751fb0e097053 14ee9f2fd418c566c260eedf9d2b32a9 fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/300/invisible': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 34a2a0e13ed11d2d1c9ede6e0b87603e 00af67ebba9b009613b79a7d0faf81a9 fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/301/none': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 647246765b3048935952b78b80ed7a31 1e51a640fe2d4f83d7ce23a52193f28b fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/301/whitespace': '5bab6dc9bdc5a5f7c33d22b02fb1777d 4f53cda18c2baa0c0354bb5f9a3ecbe5 9a60b7de7dfb7a4c5b0047e1aadb568b 87987ba029961e0a721f269b6c21427e fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 100/301/invisible': '7ed965d3477f7f5b319f0e7ac616aa90 4f53cda18c2baa0c0354bb5f9a3ecbe5 6c951eb23294a7af6c212af13dd0af0c 4a94a4fa90cf57a1edbf1061e6334476 fbd37dcafc8d6afab2b25898dcd9f781',
  'thr 199/398/none': 'c2560be895bc44b8b6358efaa655f198 4f53cda18c2baa0c0354bb5f9a3ecbe5 2efa8e992c70b5d13146f3637b8ac6dd d7d769e3420dd236764f1ff36d39b213 f708ec95381fb9619f805f4098c21b1a',
  'thr 199/398/whitespace': '089c75f69c06a9d3b40cc163341829fa 4f53cda18c2baa0c0354bb5f9a3ecbe5 693c0b13477e190363de47cab61178f1 dbf0d6395f7ba74a5578e505ff240275 f708ec95381fb9619f805f4098c21b1a',
  'thr 199/398/invisible': 'c2560be895bc44b8b6358efaa655f198 4f53cda18c2baa0c0354bb5f9a3ecbe5 4395e2e1a733888c2519c40e887c2831 5cdebd2e3be30da5a170a76083209e91 f708ec95381fb9619f805f4098c21b1a',
  'thr 200/400/none': 'b63b59e1b385d2344993176c0818b485 4f53cda18c2baa0c0354bb5f9a3ecbe5 55d00806b32e874fe853b8ac028fb7cc 9804e2086ad398c5b3b41de59aa864d6 51ec6a4282e2d95214f84c49dfb8647f',
  'thr 200/400/whitespace': 'e769fa7079233143877caa60072f1aa4 4f53cda18c2baa0c0354bb5f9a3ecbe5 f3b079e4fee693aef9abb276556599fa 6004a48fa3fea77f0527ab96fc33f571 51ec6a4282e2d95214f84c49dfb8647f',
  'thr 200/400/invisible': 'b63b59e1b385d2344993176c0818b485 4f53cda18c2baa0c0354bb5f9a3ecbe5 b8a3edf5de058caf120f4ad14ac06920 b0b129e1e5d4a4f8e7212b33cc890914 51ec6a4282e2d95214f84c49dfb8647f',
  'thr 201/402/none': '8f4160c8c142ef7b48180d0a6de749a5 4f53cda18c2baa0c0354bb5f9a3ecbe5 bbec31e74e6aa87c0e0e0234ada1a205 ad00863642c6dbf11a2ee5231da4f4b5 da301fcb631e00fe11e00ee3c3966d30',
  'thr 201/402/whitespace': '6a13f404ca3d0facb7e8659eede4d096 4f53cda18c2baa0c0354bb5f9a3ecbe5 e6e9a664e64a2de3446e5981f80aef86 726f223d04ebcae476b209fed6368228 da301fcb631e00fe11e00ee3c3966d30',
  'thr 201/402/invisible': '8f4160c8c142ef7b48180d0a6de749a5 4f53cda18c2baa0c0354bb5f9a3ecbe5 2022cde10eae45108042521e102f0450 94ad8d7ee6027903cfc9013e93a4f2fe da301fcb631e00fe11e00ee3c3966d30',
  'thr 0/1/none': '2d46b5eae79964dbe9931a0f745caba3 4f53cda18c2baa0c0354bb5f9a3ecbe5 de04bf89d1708fb9a5c63f486843e1e7 11b70d3f67a494f3e5f6d45b156c70ac defd24c622717ec1ed4ea4b59963f698',
  'thr 0/1/whitespace': '43f8fe4c925c369a36874dea4c2e8393 4f53cda18c2baa0c0354bb5f9a3ecbe5 4d3a129b498d1f742f0d21a8d8c3cf5d 103563108a15ef582c664780937118ee defd24c622717ec1ed4ea4b59963f698',
  'thr 0/1/invisible': '3c9896d042964940b886c1d44883e0c8 4f53cda18c2baa0c0354bb5f9a3ecbe5 ee75c9c069a069c84e2eed5ef0b3db71 a3e9a2a9148858e459bd8ddbdb8c3bf6 defd24c622717ec1ed4ea4b59963f698',
  'thr 3000/3000/none': 'f39e4cc17f1a7278b78a82710d145155 4f53cda18c2baa0c0354bb5f9a3ecbe5 ae114d5f501b7121e48018c17761a7aa ebfa8c9ff2f7cf69a22fbd472feb0d7e 95b59120ffe3e35b211cc10497c5d5ff',
  'thr 3000/3000/whitespace': 'e21dd4f85cce53689d0cbe13e569465f 4f53cda18c2baa0c0354bb5f9a3ecbe5 45c0e30ccfdab54e606e32108e0d5d93 68d9ca0961313ed21ace0aaaa1a301fc 95b59120ffe3e35b211cc10497c5d5ff',
  'thr 3000/3000/invisible': 'f39e4cc17f1a7278b78a82710d145155 4f53cda18c2baa0c0354bb5f9a3ecbe5 8ce75fee2e5b355b07a5b77c5ddce2b9 338353435ff89f853bba6fee170579b5 95b59120ffe3e35b211cc10497c5d5ff',
};

// ---------------------------------------------------------------------------------------------------------------------

type Part = 'body' | 'att' | 'reply' | 'fwd' | 'snip';
type Rule = 'choice' | 'links' | 'headTail' | 'neutralize';
const PARTS: readonly Part[] = ['body', 'att', 'reply', 'fwd', 'snip'];

/**
 * The outputs this step changes, and the rule behind each; every other output of every fixture is identical to HEAD.
 *  - choice: the body-choice rule shows the other version (bodySource changes);
 *  - links: the shown HTML renders a link differently (a marker, mailto:, an image-link label, a scheme as text only);
 *  - headTail: a body longer than maxChars keeps its end (the medium bodies at maxChars 1,000; a forward of a body
 *    longer than composeBodyMax);
 *  - neutralize: the mail's reserved brackets come out as guillemets.
 */
const CHANGED: Readonly<Record<string, Partial<Record<Part, readonly Rule[]>>>> = {
  N1_STUB_PLAIN: { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  N2_FULL_PLAIN: { body: ['headTail'] },
  // Their snippets are identical to HEAD again: a snippet is converted in plain mode (no note; a text-less link's address
  // bare; an address over 200 characters left out, as before).
  N3_HTML_ONLY_TRACKING: { body: ['links'], reply: ['links'], fwd: ['links'] },
  N3B_CLICK_HERE: { body: ['links'], reply: ['links'], fwd: ['links'] },
  N4_LONG_HTML: { body: ['headTail'], fwd: ['headTail'] },
  // The snippet's visible text is the same; its originalChars (the flattened length of the whole snippet body) grows by
  // the 7 characters of the `mailto:` now shown in the footer link.
  N5_LIST_HEADERS: { body: ['links'], reply: ['links'], fwd: ['links'], snip: ['links'] },
  FAITHFUL_SHORTER_PLAIN: { body: ['headTail'] },
  WHITESPACE_ONLY_PLAIN: { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  MARKER_IMITATION_PLAIN: { body: ['headTail', 'neutralize'], reply: ['neutralize'], fwd: ['neutralize'], snip: ['neutralize'] },
  MARKER_IMITATION_HTML: { body: ['headTail', 'neutralize'], reply: ['neutralize'], fwd: ['neutralize'], snip: ['neutralize'] },
  'thr 500/1000/none': { body: ['choice', 'headTail'], reply: ['choice'], fwd: ['choice'] },
  'thr 500/1000/whitespace': { body: ['choice', 'headTail'], reply: ['choice'], fwd: ['choice'] },
  'thr 500/1000/invisible': { body: ['choice', 'headTail'], reply: ['choice'], fwd: ['choice'] },
  'thr 501/1000/whitespace': { body: ['headTail'] },
  'thr 400/801/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 400/801/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 400/801/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 401/801/whitespace': { body: ['headTail'] },
  'thr 100/299/whitespace': { body: ['headTail'] },
  'thr 100/300/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 100/300/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 100/300/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 100/301/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 100/301/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 100/301/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 199/398/whitespace': { body: ['headTail'] },
  'thr 200/400/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 200/400/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 200/400/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 201/402/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 201/402/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 201/402/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 0/1/none': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 0/1/whitespace': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 0/1/invisible': { body: ['choice'], reply: ['choice'], fwd: ['choice'] },
  'thr 3000/3000/none': { body: ['headTail'] },
  'thr 3000/3000/whitespace': { body: ['headTail'] },
  'thr 3000/3000/invisible': { body: ['headTail'] },
};

interface Facts {
  oldSource: string; newSource: string; linksBody: boolean; linksSnippet: boolean; headTailBody: boolean; headTailCompose: boolean;
  neutralizeBody: boolean; neutralizeSnippet: boolean;
}
function applies(rule: Rule, part: Part, f: Facts): boolean {
  if (rule === 'choice') return part !== 'snip' && part !== 'att' && f.oldSource !== f.newSource;
  if (rule === 'links') return part === 'snip' ? f.linksSnippet : part !== 'att' && f.linksBody;
  if (rule === 'headTail') return part === 'body' ? f.headTailBody : part === 'fwd' && f.headTailCompose;
  return part === 'snip' ? f.neutralizeSnippet : part !== 'att' && f.neutralizeBody;
}
const hasReserved = (s: string): boolean => s.includes(L) || s.includes(R);
async function partsOfBytes(raw: Uint8Array): Promise<Parts> {
  return partsOf({ name: '', raw, sizeBytes: raw.byteLength });
}
/** The read conversion (or, for a snippet, the snippet conversion) renders this HTML differently from the old one. */
const linksDiffer = (html: string, snippet = false): boolean =>
  neutralizeMarkers(oldFullHtml(html)) !== htmlToSafeFullText(html, snippet ? { snippet: true } : {}).clean;
/** The parsed body as hashed for the 'body' output: without the never-rendered `wholeText` key (see the header). */
function withoutWholeFlag(b: UntrustedText): UntrustedText {
  const { wholeText: _w, ...rest } = b;
  return rest;
}

describe('every existing MIME fixture: identical to the code before this step unless a stated rule applies', () => {
  it('the frozen old rules reproduce the recorded HEAD outputs; each new output is identical or changed for its listed rules', async () => {
    for (const name of Object.keys(CHANGED)) expect(CORPUS.some((f) => f.name === name), name).toBe(true);
    const tally: Record<string, number> = { identical: 0, changed: 0, choice: 0, links: 0, headTail: 0, neutralize: 0 };
    for (const f of CORPUS) {
      const head = HEAD[f.name]!.split(' ');
      expect(head).toHaveLength(5);
      const opts = (maxChars: number) => ({ sizeBytes: f.sizeBytes, maxChars });
      const snipNow = await h(JSON.stringify(await snippetFromPartial(f.raw)));
      if (head[0]!.startsWith('throws:')) {
        await expect(parseMessage(f.raw, opts(20_000))).rejects.toMatchObject({ code: head[0]!.slice('throws:'.length) });
        expect(snipNow).toBe(head[4]);
        expect(await h(JSON.stringify(await oldSnippet(f.raw)))).toBe(head[4]);
        tally.identical! += 5;
        continue;
      }
      // Now.
      const newBodies: ParsedMessage[] = [];
      for (const max of [1_000, 20_000, 100_000]) newBodies.push(await parseMessage(f.raw, opts(max)));
      const att: unknown[] = [];
      for (const a of newBodies[1]!.attachments) {
        if (!a.readable) continue;
        for (const am of [1_000, 50_000]) {
          try {
            att.push([a.index, am, await extractAttachment(f.raw, a.index, opts(am))]);
          } catch (e) {
            att.push([a.index, am, (e as { code?: string }).code]);
          }
        }
      }
      const pc = await parseMessage(f.raw, opts(LIMITS.composeBodyMax));
      const now: Record<Part, string> = {
        body: await h(JSON.stringify(newBodies.map((p) => [p.bodySource, withoutWholeFlag(p.body)]))),
        att: await h(JSON.stringify(att)),
        reply: await composeHash(composed(originalFromParsed(pc), 'reply')),
        fwd: await composeHash(composed(originalFromParsed(pc), 'forward')),
        snip: snipNow,
      };
      // Before: the frozen old rules must give exactly the recorded outputs.
      const parts = await partsOf(f);
      const oldSource = oldChoice(parts);
      expect(await h(JSON.stringify([1_000, 20_000, 100_000].map((max) => [oldSource, oldBody(parts, max)]))), `${f.name} old body`).toBe(head[0]);
      const oldOrig = originalFromParsed({ ...pc, body: oldBody(parts, LIMITS.composeBodyMax) });
      expect(await composeHash(composed(oldOrig, 'reply')), `${f.name} old reply`).toBe(head[2]);
      expect(await composeHash(composed(oldOrig, 'forward')), `${f.name} old forward`).toBe(head[3]);
      expect(await h(JSON.stringify(await oldSnippet(f.raw))), `${f.name} old snippet`).toBe(head[4]);
      // Why an output changed.
      const newSource = newBodies[1]!.bodySource;
      const sp = await partsOfBytes(f.raw.subarray(0, Math.min(f.raw.byteLength, LIMITS.snippetFetchBytes)));
      const snipSource = oldChoice(sp);
      const shownOld = newSource === 'text' ? sanitizeText(parts.text) : newSource === 'html' ? oldFullHtml(parts.html) : '';
      const facts: Facts = {
        oldSource, newSource,
        linksBody: newSource === 'html' && linksDiffer(parts.html),
        linksSnippet: snipSource === 'html' && linksDiffer(sp.html, true),
        headTailBody: newBodies.some((p) => p.body.middleCut === true),
        headTailCompose: pc.body.middleCut === true,
        neutralizeBody: hasReserved(shownOld),
        neutralizeSnippet: hasReserved(snipSource === 'text' ? sanitizeText(sp.text) : snipSource === 'html' ? oldFullHtml(sp.html) : ''),
      };
      for (const [i, part] of PARTS.entries()) {
        const listed = CHANGED[f.name]?.[part];
        if (now[part] === head[i]) {
          expect(listed, `${f.name} ${part}: identical to HEAD but listed as changed`).toBeUndefined();
          tally.identical! += 1;
        } else {
          expect(listed, `${f.name} ${part}: differs from HEAD but no rule is listed`).toBeDefined();
          for (const rule of listed!) {
            expect(applies(rule, part, facts), `${f.name} ${part}: rule ${rule} does not apply`).toBe(true);
            tally[rule]! += 1;
          }
          tally.changed! += 1;
        }
      }
    }
    console.log(`corpus: ${CORPUS.length} fixtures, ${CORPUS.length * PARTS.length} outputs: ${JSON.stringify(tally)}`);
    expect(tally.identical! + tally.changed!).toBe(CORPUS.length * PARTS.length);
    expect(tally.changed).toBe(Object.values(CHANGED).reduce((n, p) => n + Object.keys(p).length, 0));
  }, 180_000);

  it('ordinary mail is untouched: every fixture of the repository outside the constructed newsletters is identical in every output', () => {
    const ordinary = CORPUS.filter((f) => !(f.name in NL) && !f.name.startsWith('thr '));
    expect(ordinary.length).toBe(26);
    for (const f of ordinary) expect(CHANGED[f.name], f.name).toBeUndefined();
  });

  it('the never-rendered wholeText flag (left out of the hashes above): exactly on an uncut body of at least 1,000 characters of a message read whole', async () => {
    const flagged: string[] = [];
    for (const f of CORPUS) {
      if (HEAD[f.name]!.startsWith('throws:')) continue;
      const complete = f.sizeBytes <= LIMITS.fullParseMaxBytes && f.raw.byteLength <= LIMITS.fullParseMaxBytes;
      for (const max of [1_000, 20_000, 100_000]) {
        const b = (await parseMessage(f.raw, { sizeBytes: f.sizeBytes, maxChars: max })).body;
        const expected = complete && !b.truncated && b.originalChars >= 1_000;
        expect('wholeText' in b, `${f.name} ${max}`).toBe(expected);
        if (expected) {
          expect(b.wholeText).toBe(true);
          expect('middleCut' in b).toBe(false);
          if (max === 20_000) flagged.push(f.name);
        }
      }
    }
    // No ordinary fixture has a body that long: only constructed newsletters and threshold messages carry it.
    expect(flagged.filter((n) => !(n in NL) && !n.startsWith('thr '))).toEqual([]);
    expect(flagged.length).toBeGreaterThan(5);
  }, 120_000);
});

describe('the constructed newsletters through the real mail-reading path (what the owner sees)', () => {
  it('the stub newsletter (N1) returns its HTML version, footer link included', async () => {
    const { result } = await shown(NL.N1_STUB_PLAIN);
    expect(result.bodySource).toBe('html');
    expect(result.body.text).toContain(`Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    expect(result.body.text).not.toContain('View this email in your browser');
    expect(result.body.truncated).toBe(false);
  });

  it('the full-plain newsletter (N2) stays plain', async () => {
    const { result } = await shown(NL.N2_FULL_PLAIN);
    expect(result.bodySource).toBe('text');
    expect(result.body.text).toContain(`Unsubscribe: ${NL.N1_UNSUBSCRIBE_URL} | ${NL.N1_FOOTER_TEXT}`);
  });

  it('the HTML-only newsletter (N3) keeps its 445-character unsubscribe address and labels its image link; N3b shows the omission marker', async () => {
    expect(NL.N3_TRACKING_URL.length).toBe(445);
    const n3 = (await shown(NL.N3_HTML_ONLY_TRACKING)).result.body.text;
    expect(n3).toContain(`Unsubscribe [${NL.N3_TRACKING_URL}]`);
    expect(n3.startsWith(`${LINK_MARKERS.imageLink} [${NL.N3_IMAGE_LINK_URL}]`)).toBe(true);
    const n3b = (await shown(NL.N3B_CLICK_HERE)).result.body.text;
    expect(n3b).toContain(`Click here ${LINK_MARKERS.addressOmitted}`);
    expect(n3b).not.toContain(NL.N3_TRACKING_URL);
  });

  it('the 150 KB newsletter (N4) ends with its footer, with exactly one middle marker, at the default maxChars and at 100,000', async () => {
    const full = (await parsed(NL.N4_LONG_HTML, 10_000_000)).body.text;
    for (const max of [LIMITS.bodyCharsDefault, LIMITS.bodyCharsMax]) {
      const { result, out } = await shown(NL.N4_LONG_HTML, max);
      const t = result.body.text;
      expect(t.length).toBeLessThanOrEqual(max);
      expect(count(t, MIDDLE_MARKER)).toBe(1);
      expect(t.endsWith(`Unsubscribe [${NL.N4_UNSUBSCRIBE_URL}] ${NL.N4_FOOTER_TEXT}`)).toBe(true);
      expect(t.startsWith('Paragraph 0001:')).toBe(true);
      expect(result.body).toMatchObject({ truncated: true, originalChars: full.length });
      expect(Object.keys(result.body)).toEqual(['text', 'truncated', 'originalChars']);
      expect(JSON.parse(out).resultTruncated).toBeUndefined();
    }
  });

  it('the List-Unsubscribe newsletter (N5): the parsed field, and mailto: shown in its body link', async () => {
    expect((await parsed(NL.N5_LIST_HEADERS)).unsubscribe).toEqual(NL.N5_EXPECTED_UNSUBSCRIBE);
    expect((await shown(NL.N5_LIST_HEADERS)).result.body.text).toContain(`unsubscribe by email [${NL.N5_MAILTO_LINK}]`);
  });

  it('the faithful-shorter-plain, hidden-heavy, link-heavy and threshold messages choose as specified', async () => {
    expect((await shown(NL.FAITHFUL_SHORTER_PLAIN)).result.bodySource).toBe('text');
    expect((await shown(NL.HIDDEN_HEAVY_HTML)).result.bodySource).toBe('text');
    expect((await shown(NL.LINK_HEAVY_HTML)).result.bodySource).toBe('text');
    expect((await shown(NL.WHITESPACE_ONLY_PLAIN)).result.bodySource).toBe('html');
    for (const c of NL.THRESHOLD_CASES) expect((await shown(NL.thresholdMessage(c.plainVisible, c.htmlVisible))).result.bodySource, c.name).toBe(c.expected);
  });

  it('the marker-imitation messages can produce no forged marker: the only reserved brackets are the server\'s', async () => {
    for (const raw of [NL.MARKER_IMITATION_PLAIN, NL.MARKER_IMITATION_HTML]) {
      for (const max of [LIMITS.bodyCharsDefault, LIMITS.bodyCharsMax]) {
        const { result, out } = await shown(raw, max);
        const markers = serverMarkersIn(result.body.text);
        // About 38,400 characters: cut (one middle marker) at the default 20,000, whole at 100,000.
        expect(markers).toEqual(max === LIMITS.bodyCharsDefault ? [MIDDLE_WORDS] : []);
        expect(count(out, L)).toBe(markers.length);
        expect(result.body.text).toContain(`${GL}middle of the email omitted${GR}`);
        expect(result.body.text).toContain(`${GL}link address omitted${GR}`);
      }
    }
  });

  it('a message over the full-parse limit still returns its start only', async () => {
    const body = Array.from({ length: 600 }, (_, i) => `Line ${i}: ${'lorem ipsum dolor sit amet '.repeat(2)}`).join('\r\n');
    const head = [
      'From: friend@example.org', 'To: owner@icloud.com', 'Subject: huge', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="H"', '',
      '--H', 'Content-Type: text/plain; charset=utf-8', '', body, '--H', 'Content-Type: application/octet-stream; name="b.bin"',
      'Content-Disposition: attachment; filename="b.bin"', 'Content-Transfer-Encoding: base64', '', '',
    ].join('\r\n');
    const line = `${M.b64('y'.repeat(57))}\r\n`;
    const raw = enc.encode(`${head}${line.repeat(Math.ceil((4.5 * 1024 * 1024) / line.length))}--H--\r\n`);
    expect(raw.byteLength).toBeGreaterThan(LIMITS.fullParseMaxBytes);
    const whole = (await parsed(raw, 10_000_000)).body.text;
    expect(whole.length).toBeGreaterThan(30_000);
    expect(whole.startsWith(sanitizeText(body).slice(0, 1_000))).toBe(true);
    const { result } = await shown(raw, LIMITS.bodyCharsDefault);
    expect(result.body).toEqual({ text: truncateChars(whole, LIMITS.bodyCharsDefault).text, truncated: true, originalChars: whole.length });
    expect(result.body.text.includes(L)).toBe(false);
    expect(result.attachmentsComplete).toBe(false);
  });
});

describe('reply and forward quoting follow the new rules; recipients and headers do not change', () => {
  async function compose(raw: string | Uint8Array, kind: 'reply' | 'forward') {
    const c = composed(originalFromParsed(await parsed(raw, LIMITS.composeBodyMax)), kind);
    return { c, text: (await PostalMime.parse(c.bytes)).text ?? '' };
  }

  it('a reply to the stub newsletter (N1) quotes its HTML version', async () => {
    const { text } = await compose(NL.N1_STUB_PLAIN, 'reply');
    expect(text).toContain(`> You receive this email because you subscribed at example.org. Unsubscribe [${NL.N1_UNSUBSCRIBE_URL}] | ${NL.N1_FOOTER_TEXT}`);
    expect(text).not.toContain('View this email in your browser');
  });

  it('quoted and forwarded links follow the link rule (N3: image-link label and the kept 445-character address; N3b: the omission marker)', async () => {
    const n3 = (await compose(NL.N3_HTML_ONLY_TRACKING, 'reply')).text;
    expect(n3).toContain(`> ${LINK_MARKERS.imageLink} [${NL.N3_IMAGE_LINK_URL}]`);
    expect(n3).toContain(`Unsubscribe [${NL.N3_TRACKING_URL}]`);
    expect((await compose(NL.N3B_CLICK_HERE, 'forward')).text).toContain(`Click here ${LINK_MARKERS.addressOmitted}`);
  });

  it('a forward of the 150 KB newsletter (N4) carries its start, the middle marker and its end within the forward limit; the reply quote is unchanged', async () => {
    const fwd = (await compose(NL.N4_LONG_HTML, 'forward')).text;
    expect(count(fwd, MIDDLE_WORDS)).toBe(1);
    expect(fwd.trimEnd().endsWith(NL.N4_FOOTER_TEXT)).toBe(true);
    const forwarded = fwd.slice(fwd.indexOf('Paragraph 0001:'));
    expect(forwarded.trimEnd().length).toBeLessThanOrEqual(FORWARD_MAX_CHARS);
    // The reply quote takes the first QUOTE_MAX_CHARS characters, far before the marker: byte for byte as before.
    const parts = await partsOf(fx('N4', NL.N4_LONG_HTML));
    const pc = await parsed(NL.N4_LONG_HTML, LIMITS.composeBodyMax);
    expect(pc.body.text.indexOf(MIDDLE_MARKER)).toBeGreaterThan(QUOTE_MAX_CHARS);
    const before = composed(originalFromParsed({ ...pc, body: oldBody(parts, LIMITS.composeBodyMax) }), 'reply');
    expect(dec.decode(composed(originalFromParsed(pc), 'reply').bytes)).toBe(dec.decode(before.bytes));
  });

  it('for every fixture: the same envelope recipients and the same headers (the transfer encoding follows the text)', async () => {
    const header = (b: Uint8Array): string[] => dec.decode(b).split('\r\n\r\n')[0]!.split('\r\n');
    const cteFlips: string[] = [];
    for (const f of CORPUS) {
      if (HEAD[f.name]!.startsWith('throws:')) continue;
      const pc = await parseMessage(f.raw, { sizeBytes: f.sizeBytes, maxChars: LIMITS.composeBodyMax });
      const old = originalFromParsed({ ...pc, body: oldBody(await partsOf(f), LIMITS.composeBodyMax) });
      for (const kind of ['reply', 'forward'] as const) {
        const a = composed(originalFromParsed(pc), kind);
        const b = composed(old, kind);
        expect(a.envelopeRecipients, `${f.name} ${kind}`).toEqual(b.envelopeRecipients);
        const ha = header(a.bytes);
        const hb = header(b.bytes);
        const cte = (hs: string[]): string => hs.find((l) => l.startsWith('Content-Transfer-Encoding:')) ?? '';
        expect(ha.filter((l) => !l.startsWith('Content-Transfer-Encoding:')), `${f.name} ${kind}`).toEqual(hb.filter((l) => !l.startsWith('Content-Transfer-Encoding:')));
        // The transfer encoding is chosen by the text by the same rule as before (7bit for ASCII text whose lines are all
        // at most 998 characters, else quoted-printable), so it can differ only because the quoted text differs: a marker
        // bracket is non-ASCII, converted HTML has one line per paragraph, a padded plain part had non-ASCII spaces.
        for (const [msg, hs] of [[a, ha], [b, hb]] as const) {
          const t = (await PostalMime.parse(msg.bytes)).text ?? '';
          const safe = ![...t].some((c) => c.charCodeAt(0) > 0x7f) && !t.split(/\r?\n/).some((l) => l.length > 998);
          expect(cte(hs), `${f.name} ${kind}`).toBe(`Content-Transfer-Encoding: ${safe ? '7bit' : 'quoted-printable'}`);
        }
        if (cte(ha) !== cte(hb)) cteFlips.push(`${f.name} ${kind}: ${cte(hb).slice(27)} -> ${cte(ha).slice(27)}`);
      }
    }
    console.log(`transfer-encoding changes: ${JSON.stringify(cteFlips)}`);
    // Only messages whose quoted text changed for a rule can change encoding; ordinary mail never does.
    for (const flip of cteFlips) expect(Object.keys(CHANGED).some((n) => flip.startsWith(`${n} `)), flip).toBe(true);
  }, 120_000);
});

describe('the long-address, whole-body, snippet and nested-body rules through the real mail-reading path', () => {
  it('a report that fits maxChars 100,000 but not the result cap keeps its end (asking for more no longer shows less)', async () => {
    const at80 = await shown(NL.LONG_REPORT, 80_000);
    const at100 = await shown(NL.LONG_REPORT, LIMITS.bodyCharsMax);
    for (const { result, out } of [at80, at100]) {
      expect(out.length).toBeLessThanOrEqual(LIMITS.maxResultChars);
      expect(JSON.parse(out).resultTruncated).toBe(true);
      expect(count(result.body.text, MIDDLE_MARKER)).toBe(1);
      expect(result.body.text.trimEnd().endsWith('END-OF-REPORT')).toBe(true);
      expect(result.body.text.startsWith('"0"\t"ok"\t"0"\n"1"\t"ok"\t"1"')).toBe(true);
      expect(result.body).toMatchObject({ truncated: true, originalChars: NL.LONG_REPORT_CHARS });
      expect(Object.keys(result.body)).toEqual(['text', 'truncated', 'originalChars']);
      expect(out).not.toContain('wholeText');
      expect(out).not.toContain('middleCut');
    }
    // Both are shortened by the same result cap, so they are about as long (the kept parts differ a little in how much
    // JSON escaping they take); before the fix the 100,000 one was cut from the end and lost the report's end.
    expect(at100.result.body.text.length).toBeGreaterThan(at80.result.body.text.length * 0.99);
  });

  it('a long address the plain part writes out is in the HTML version mail_get returns', async () => {
    for (const raw of [NL.PLAIN_SHOWS_LONG_ADDRESS, NL.PLAIN_SHOWS_LONG_ADDRESS_UNLABELLED]) {
      const { result } = await shown(raw);
      expect(result.bodySource).toBe('html');
      expect(result.body.text).toContain(`View in browser [${NL.PLAIN_SHOWN_VIEW_URL}]`);
      expect(result.body.text).toContain(`click here [${NL.PLAIN_SHOWN_STOP_URL}].`);
      expect(serverMarkersIn(result.body.text)).toEqual([]);
    }
  });

  it('the snippets of 25 newsletters sharing a header are exactly what they were before this step', async () => {
    for (let i = 0; i < 25; i += 1) {
      const raw = enc.encode(NL.sharedHeaderNewsletter(i));
      expect(JSON.stringify(await snippetFromPartial(raw)), String(i)).toBe(JSON.stringify(await oldSnippet(raw)));
    }
  });

  it('footers whose long address used to be left out, and the digest: the address is in the body mail_get returns (except over 2,048)', async () => {
    for (const [name, address, footer] of NL.LOST_ADDRESS_FOOTERS) {
      const t = (await shown(NL.footerNewsletter('wiring-footer', footer))).result.body.text;
      expect(t.includes(`[${address}]`), name).toBe(address.length <= 2_048);
    }
    const digest = (await shown(NL.SECTIONED_DIGEST)).result.body.text;
    expect(digest.trimEnd().endsWith(`Unsubscribe from all emails [${NL.DIGEST_ALL_URL}]`)).toBe(true);
    expect(count(digest, MIDDLE_MARKER)).toBe(1);
  });

  it('one-row footers: the unsubscribe and preference links keep their address in the body mail_get returns, their neighbours do not', async () => {
    // By hand: the links whose address is in the body; every other link of the footer has the omission note.
    const KEPT: Readonly<Record<string, readonly string[]>> = {
      '1 retail row': ['unsubscribe'], '2 profile row': ['unsubscribe'], '3 preferences sentence, then a social row': ['preferences', 'unsubscribe'],
      '4 social row, then a dotted row': ['unsubscribe', 'preferences', 'cookies'], '5 retail row, unsubscribe last': ['unsubscribe'],
      '6a opt-out phrase as link text, then social links': ['optout', 'preferences'],
      '6b opt-out phrase as text before click here, then social links': ['optout'],
    };
    expect(NL.ONE_ROW_FOOTERS.map((f) => f.name)).toEqual(Object.keys(KEPT));
    for (const f of NL.ONE_ROW_FOOTERS) {
      const t = (await shown(NL.footerNewsletter('wiring-row', f.html))).result.body.text;
      const kept = f.links.filter(([, tag]) => t.includes(`[${NL.footerLinkUrl(tag)}]`)).map(([, tag]) => tag);
      expect(kept, f.name).toEqual(KEPT[f.name]);
      expect(serverMarkersIn(t).length, f.name).toBe(f.links.length - kept.length);
    }
    const retail = (await shown(NL.footerNewsletter('wiring-row', NL.ONE_ROW_FOOTERS[0]!.html))).result.body.text;
    const o = LINK_MARKERS.addressOmitted;
    expect(retail.endsWith(`Unsubscribe [${NL.footerLinkUrl('unsubscribe')}] | Privacy Policy ${o} | Terms ${o} | Contact us ${o}`)).toBe(true);
  });

  it('a body nested in a hidden block is not what mail_get returns', async () => {
    const { result } = await shown(NL.NESTED_BODY_IN_HIDDEN);
    expect(result.body.text.trim()).toBe('VISIBLE: your parcel is on its way.');
    expect(oldFullHtml((await partsOf(fx('nested', NL.NESTED_BODY_IN_HIDDEN))).html)).toContain('HIDDEN');
  });
});
