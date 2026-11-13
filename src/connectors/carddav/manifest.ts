// The generic CardDAV connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3). Declaration only: no
// capability probe, no factory and no connector code yet. On the live path only
// the observe-mode decorator (`gateway/checked-egress.ts`) reads it.
//
// The routes are an exact inventory of the CardDAV requests today's code sends (src/protocols/dav/discovery.ts,
// src/contacts/carddav.ts and card-index.ts, through src/protocols/dav/client.ts): discovery PROPFINDs on the service
// root, the principal and (Depth 1) the address-book home; the Depth-1 ETag listing and the addressbook-multiget REPORT on
// the address book; GET / PROPFIND getetag / PUT / DELETE of one card. Today every one of them goes to iCloud, so the
// paths have iCloud's shape: /<dsid>/principal/, /<dsid>/carddavhome/, /<dsid>/carddavhome/<book>/<name>.vcf (the book
// is `card` on iCloud, but discovery takes any child collection of the home typed addressbook, so it is a segment
// here). A non-iCloud server needs wider routes (P8). `icloud-contacts` reuses this list (its CONNECTOR_BASES entry).
//
// Path segment class: the characters src/protocols/dav/href.ts isValidPath admits, without '/', never starting with '.'.
// Response limits equal LIMITS.davMaxResponseBytes (dav/client.ts); body limits cover today's request bodies, the largest
// being a multiget of LIMITS.cardMultigetBatch hrefs of the maximum length (registry.test.ts measures them).
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const carddav = defineConnectorDecl({
  id: 'carddav',
  category: 'contacts',
  label: 'CardDAV server',
  contract: 1,
  settings: z.object({
    root: z.string().max(2048),
    extraHosts: z.array(z.string().max(253)).max(8).optional(),
  }).strict(),
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'carddav',
      host: { setting: 'root' },
      extraHostsSetting: 'extraHosts',
      auth: 'basic',
      routes: [
        // Discovery step 1 (discovery.ts discoverFresh): current-user-principal on the service root, Depth 0.
        { name: 'principal', method: 'PROPFIND', path: '/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 2: addressbook-home-set on the principal, Depth 0.
        { name: 'home-set', method: 'PROPFIND', path: '/[0-9]{1,20}/principal/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 3: Depth 1 listing of the home to find the address book collection.
        { name: 'home-list', method: 'PROPFIND', path: '/[0-9]{1,20}/carddavhome/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 1 ETag listing of the address book (carddav.ts list).
        {
          name: 'book-list', method: 'PROPFIND', path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // addressbook-multiget REPORT, Depth 1, on the address book (carddav.ts multiget; ≤ 20 hrefs per request).
        {
          name: 'multiget', method: 'REPORT', path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 65_536, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // GET one card: the snapshot route (carddav.ts get; the ETag comes from the response header).
        {
          name: 'card-get', method: 'GET',
          path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[vV][cC][fF])',
          class: 'read', maxBodyBytes: 0, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'vcard-contact' },
        },
        // Depth 0 PROPFIND getetag of one card after a PUT answered without an ETag (carddav.ts etagAfterWrite).
        {
          name: 'card-etag', method: 'PROPFIND',
          path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[vV][cC][fF])',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
        },
        // Create: PUT <book>/<UUID>.vcf with If-None-Match: * (carddav.ts create). Not an overwrite.
        {
          name: 'card-create', method: 'PUT',
          path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[vV][cC][fF])',
          class: 'write', headers: ['content-type', 'if-none-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          item: 'item', owner: 'owner', conditional: 'create',
        },
        // Update: PUT with If-Match over the card read and backed up in this call (carddav.ts update).
        {
          name: 'card-put', method: 'PUT',
          path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[vV][cC][fF])',
          class: 'write', headers: ['content-type', 'if-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'vcard-contact', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
        // Delete: DELETE with If-Match after the backup (carddav.ts remove).
        {
          name: 'card-delete', method: 'DELETE',
          path: '/[0-9]{1,20}/carddavhome/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[vV][cC][fF])',
          class: 'write', headers: ['if-match'], maxBodyBytes: 0, maxResponseBytes: 8_388_608,
          item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
      ],
    }],
  },
  limits: { concurrency: 2, requestMs: 20_000, maxResponseBytes: 8_388_608 },
  baseCapabilities: ['contacts.provenance.marker'],
});
