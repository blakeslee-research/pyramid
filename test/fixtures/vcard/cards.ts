// vCard fixtures (DESIGN §10.1 "vCard (K)"). Kept as TypeScript string constants so the exact bytes (CRLF line
// endings, folding, UTF-8) are identical in workerd unit tests and the Node integration test.
//
// - APPLE_CARD: an Apple export with item1./item2. groups, `_$!<…>!$_` labels, a custom label, X-ABADR, multiple TYPE
//   parameters, escaped commas/semicolons/newlines/backslashes, folded long lines (one with UTF-8), non-ASCII names,
//   a PHOTO URI, unknown X- properties (one with a quoted parameter holding ':' and ';') and lowercase property names.
// - GROUP_CARD: an X-ADDRESSBOOKSERVER-KIND:group card with members.
// - BRIDGE_CARD: a card created by the bridge (X-ICLOUD-MCP-BRIDGE:1).
// - withInlinePhoto(): the Apple card with a ~200 KB base64 PHOTO folded at 75 octets.

export const CRLF = '\r\n';
const card = (lines: string[]): string => lines.join(CRLF) + CRLF;

export const APPLE_UID = '5AD380FD-B2DE-4261-BA99-DE1D1DB52FBE';
export const GROUP_UID = '9F1C2E8A-0000-4000-8000-000000000001';
export const BRIDGE_UID = '22222222-3333-4444-8555-666666666666';

export const APPLE_CARD = card([
  'BEGIN:VCARD',
  'VERSION:3.0',
  'PRODID:-//Apple Inc.//iPhone OS 18.1//EN',
  'N:Müller-Lüdenscheidt;Zoë;Anne-Marie;Dr.;PhD',
  'FN:Dr. Zoë Anne-Marie Müller-Lüdenscheidt PhD',
  'NICKNAME:Zo',
  'ORG:Acme\\, Inc.;Research \\; Development',
  'TITLE:Leiterin der Abteilung für Grundlagenforschung und Entwicklung neuart',
  ' iger Materialien – Zweigstelle Köln',
  'item1.EMAIL;type=INTERNET;type=pref:zoe@example.com',
  'item1.X-ABLabel:_$!<Home>!$_',
  'EMAIL;type=INTERNET;type=WORK:Zoe.Mueller@Acme.example',
  'item2.EMAIL;type=INTERNET:zoe.private@example.net',
  'item2.X-ABLabel:Private\\, secret',
  'TEL;type=IPHONE;type=CELL;type=VOICE;type=pref:+49 (170) 555-0101',
  'TEL;type=HOME;type=VOICE:030 555 0102',
  'item3.TEL:+1-555-0103',
  'item3.X-ABLabel:_$!<Other>!$_',
  'item4.ADR;type=HOME;type=pref:;;Hauptstraße 1\\nHinterhaus;Berlin;;10115;Deutschland',
  'item4.X-ABADR:de',
  'item5.URL;type=pref:https://zoe.example.com/a\\,b',
  'item5.X-ABLabel:_$!<HomePage>!$_',
  'item6.X-ABRELATEDNAMES:Max',
  'item6.X-ABLabel:_$!<Spouse>!$_',
  'IMPP;X-SERVICE-TYPE=Skype;type=HOME;type=pref:skype:zoe.m',
  'X-SOCIALPROFILE;type=twitter:https://twitter.com/zoe',
  'x-custom-thing;X-Param="quoted:value;x":kept as is\\, verbatim',
  'BDAY;value=date:1985-04-12',
  'NOTE:Line one\\nLine two with a comma\\, a semicolon\\; and a backslash \\\\ in it. Th',
  ' is note is long enough that Apple folded it across several physical lines o',
  ' f the card.',
  'PHOTO;VALUE=uri:https://photos.example.invalid/zoe.jpg',
  `X-ABUID:${APPLE_UID}:ABPerson`,
  `UID:${APPLE_UID}`,
  'REV:2025-01-02T03:04:05Z',
  'END:VCARD',
]);

export const GROUP_CARD = card([
  'BEGIN:VCARD',
  'VERSION:3.0',
  'PRODID:-//Apple Inc.//Mac OS X 10.15.7//EN',
  'N:Family',
  'FN:Family',
  'X-ADDRESSBOOKSERVER-KIND:group',
  `X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:${APPLE_UID}`,
  'X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:11111111-2222-3333-4444-555555555555',
  `UID:${GROUP_UID}`,
  'REV:2025-01-02T03:04:05Z',
  'END:VCARD',
]);

export const BRIDGE_CARD = card([
  'BEGIN:VCARD',
  'VERSION:3.0',
  'PRODID:-//icloud-mcp-bridge//EN',
  'N:Bridge;Bea;;;',
  'FN:Bea Bridge',
  `UID:${BRIDGE_UID}`,
  'X-ICLOUD-MCP-BRIDGE:1',
  'EMAIL;type=INTERNET;type=HOME:bea@example.org',
  'TEL;type=CELL;type=VOICE:+1 555 0199',
  'URL:https://bea.example.org',
  'item1.ADR;type=HOME:;;1 Road;Town;ST;12345;USA',
  'item1.X-ABADR:us',
  'item2.EMAIL;type=INTERNET:bea.work@example.org',
  'item2.X-ABLabel:Lab',
  'REV:2025-01-02T03:04:05Z',
  'END:VCARD',
]);

/** Deterministic pseudo-random base64 of about `bytes` characters, folded Apple-style (75 octets, leading space). */
export function base64Blob(bytes: number): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let s = '';
  let x = 12345;
  for (let i = 0; i < bytes; i++) {
    x = (x * 1103515245 + 12345) & 0x7fffffff;
    s += alphabet[x % 64];
  }
  return s;
}

/** The Apple card with a ~200 KB inline PHOTO (ENCODING=b) inserted before UID, folded at 75 octets. */
export function withInlinePhoto(text: string = APPLE_CARD, bytes = 200_000): string {
  const value = `PHOTO;ENCODING=b;TYPE=JPEG:${base64Blob(bytes)}`;
  const parts: string[] = [value.slice(0, 75)];
  for (let i = 75; i < value.length; i += 74) parts.push(` ${value.slice(i, i + 74)}`);
  const photo = parts.join(CRLF) + CRLF;
  const at = text.indexOf(`${CRLF}UID:`) + CRLF.length;
  return text.slice(0, at) + photo + text.slice(at);
}

/** A minimal Apple-style person card for search tests. */
export function simpleCard(o: {
  uid: string; fn: string; family?: string; given?: string; org?: string; emails?: string[]; phones?: string[]; bridge?: boolean;
}): string {
  return card([
    'BEGIN:VCARD',
    'VERSION:3.0',
    'PRODID:-//Apple Inc.//iPhone OS 18.1//EN',
    `N:${o.family ?? ''};${o.given ?? ''};;;`,
    `FN:${o.fn}`,
    ...(o.org !== undefined ? [`ORG:${o.org};`] : []),
    ...(o.emails ?? []).map((e) => `EMAIL;type=INTERNET;type=HOME:${e}`),
    ...(o.phones ?? []).map((p) => `TEL;type=CELL;type=VOICE:${p}`),
    ...(o.bridge === true ? ['X-ICLOUD-MCP-BRIDGE:1'] : []),
    `UID:${o.uid}`,
    'END:VCARD',
  ]);
}
