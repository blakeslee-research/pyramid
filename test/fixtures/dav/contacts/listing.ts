// CardDAV fixtures (DESIGN §9.4 "Address book"): an iCloud-style listing PROPFIND (Depth 1 on the address book)
// with hostile and odd hrefs mixed in, and an addressbook-multiget response with an absolute href and a 404.

/** Listing of /123/carddavhome/card/ as iCloud returns it, plus entries that must be skipped. */
export const LISTING_XML = `<?xml version="1.0" encoding="UTF-8"?>
<multistatus xmlns="DAV:">
 <response><href>/123/carddavhome/card/</href>
  <propstat><prop><getetag>"ctag-collection"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat>
  <propstat><prop><getcontenttype/></prop><status>HTTP/1.1 404 Not Found</status></propstat></response>
 <response><href>/123/carddavhome/card/A1B2.vcf</href>
  <propstat><prop><getetag>"e-a"</getetag><getcontenttype>text/vcard; charset=utf-8</getcontenttype></prop>
  <status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>https://p42-contacts.icloud.com:443/123/carddavhome/card/Abs%40olute.vcf</href>
  <propstat><prop><getetag>"e-b"</getetag><getcontenttype>text/vcard</getcontenttype></prop>
  <status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>/123/carddavhome/card/NoEtag.vcf</href>
  <propstat><prop><getcontenttype>text/vcard</getcontenttype></prop><status>HTTP/1.1 200 OK</status></propstat>
  <propstat><prop><getetag/></prop><status>HTTP/1.1 404 Not Found</status></propstat></response>
 <response><href>/123/carddavhome/card/readme.txt</href>
  <propstat><prop><getetag>"e-t"</getetag><getcontenttype>text/plain</getcontenttype></prop>
  <status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>/123/carddavhome/card/../../999/card/evil.vcf</href>
  <propstat><prop><getetag>"e-x"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>https://evil.example/123/carddavhome/card/foreign.vcf</href>
  <propstat><prop><getetag>"e-f"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>/123/carddavhome/card/sub/nested.vcf</href>
  <propstat><prop><getetag>"e-n"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response>
 <response><href>/123/carddavhome/other/out.vcf</href>
  <propstat><prop><getetag>"e-o"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response>
</multistatus>`;

/** The paths (and ETags) a correct listing keeps from LISTING_XML, in order. */
export const LISTING_KEPT = [
  { path: '/123/carddavhome/card/A1B2.vcf', etag: '"e-a"' },
  { path: '/123/carddavhome/card/Abs%40olute.vcf', etag: '"e-b"' },
  { path: '/123/carddavhome/card/NoEtag.vcf', etag: null },
];
