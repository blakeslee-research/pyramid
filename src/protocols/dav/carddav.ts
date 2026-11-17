// CardDAV request bodies and listing rules for the CardDAV connectors (GATEWAY-CONTRACTS C§24). CONNECTOR-SAFE protocol
// code: it value-imports only other connector-safe protocol modules; exports are primitives and functions; regular
// expressions stay private. The definitions are those of the old CardDAV module (src/contacts/carddav.ts at commit
// 60195b3, since deleted), moved byte for byte (LISTING_BODY, ETAG_BODY, multigetBody, VCARD_CONTENT_TYPE and the listing's
// card filter, here a function); its CardDav class survives only as the frozen copy test/oracle/contacts-carddav-head.ts,
// which the tests compare against. Hrefs are kept exactly as received and validated with ./href; nothing is percent-decoded.
// Only the address-book collection and its .vcf resources are ever requested: URLs found inside cards (PHOTO URIs,
// URL properties, …) are never fetched.
import { propOk, type DavResponse } from './multistatus';
import { el, NS, renderXml } from './xml';

const D = (local: string): string => `{${NS.DAV}}${local}`;
export const VCARD_CONTENT_TYPE = 'text/vcard; charset=utf-8';

/** §9.4 step 2: the listing body. */
export const LISTING_BODY = renderXml(
  el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.DAV, 'getcontenttype')])]),
  { d: NS.DAV },
);
export const ETAG_BODY = renderXml(el(NS.DAV, 'propfind', [el(NS.DAV, 'prop', [el(NS.DAV, 'getetag')])]), { d: NS.DAV });

/** §9.4 step 3: an addressbook-multiget body for these paths. */
export function multigetBody(paths: readonly string[]): string {
  return renderXml(el(NS.CARDDAV, 'addressbook-multiget', [
    el(NS.DAV, 'prop', [el(NS.DAV, 'getetag'), el(NS.CARDDAV, 'address-data')]),
    ...paths.map((p) => el(NS.DAV, 'href', [p])),
  ]), { d: NS.DAV, card: NS.CARDDAV });
}

/** The listing's card filter (carddav.ts list): a listed resource is a card when its path ends in .vcf (any case) or its
 *  content type starts with text/vcard (trimmed, lower-cased). */
export function isCardListed(r: DavResponse, path: string): boolean {
  const ct = propOk(r, D('getcontenttype'))?.text.trim().toLowerCase() ?? '';
  return path.toLowerCase().endsWith('.vcf') || ct.startsWith('text/vcard');
}
