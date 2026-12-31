// The generic CardDAV connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§24). The connector code is
// src/connectors/carddav/index.ts, which the `icloud-contacts` preset (src/connectors/icloud-contacts/index.ts) runs over
// its own declaration. On the live path the contacts call entry (`gateway/contacts-call.ts`, over `gateway/dav-call.ts`)
// compiles this declaration into the request checker its handles apply to every connector request (enforcing since
// D4c-contacts), and the observe-mode decorator (`gateway/checked-egress.ts`) reads it too.
//
// The routes are an exact inventory of the CardDAV requests the connector sends: discovery PROPFINDs on /.well-known/carddav,
// the service root, the principal and (Depth 1) the address-book home; the Depth-1 ETag listing and the addressbook-multiget
// REPORT on the address book; GET / PROPFIND getetag / PUT / DELETE of one card.
//
// S5a, ANY SERVER. The paths are wide: any clean path of up to 8 segments below the root (every server lays its paths out
// differently), an item being `.../<collection>/<name>.vcf`. What holds a request on these routes is the account's
// hosts (the egress and this checker), the method, the inspector, the snapshot, the backup and the entity tag, not the path's
// shape; the collection is bound from the end of the path (handles.ts ownerSegmentOf). iCloud keeps its narrow path shapes:
// `icloud-contacts` declares its own routes and only runs this connector's code.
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
    // S5a: the path of the address book the owner chose, when the server has several (else the main one).
    book: z.string().max(1024).optional(),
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
        { name: 'principal', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/?)?', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // S5a, RFC 6764: asked first when the owner typed a host alone (connector-io.ts DavPreset.wellKnownPath).
        { name: 'well-known', method: 'PROPFIND', path: '/\\.well-known/carddav', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 2: addressbook-home-set on the principal, Depth 0.
        { name: 'home-set', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/?)?', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 3: Depth 1 listing of the home to find the address book collection.
        { name: 'home-list', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,8}', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 1 ETag listing of the address book (carddav.ts list).
        {
          name: 'book-list', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // addressbook-multiget REPORT, Depth 1, on the address book (carddav.ts multiget; ≤ 20 hrefs per request).
        {
          name: 'multiget', method: 'REPORT', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 65_536, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // GET one card: the snapshot route (carddav.ts get; the ETag comes from the response header).
        {
          name: 'card-get', method: 'GET',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[vV][cC][fF])',
          class: 'read', maxBodyBytes: 0, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'vcard-contact' },
        },
        // Depth 0 PROPFIND getetag of one card after a PUT answered without an ETag (carddav.ts etagAfterWrite).
        {
          name: 'card-etag', method: 'PROPFIND',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[vV][cC][fF])',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
        },
        // Create: PUT <book>/<UUID>.vcf with If-None-Match: * (carddav.ts create). Not an overwrite.
        {
          name: 'card-create', method: 'PUT',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[vV][cC][fF])',
          class: 'write', headers: ['content-type', 'if-none-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          item: 'item', owner: 'owner', conditional: 'create',
        },
        // Update: PUT with If-Match over the card read and backed up in this call (carddav.ts update).
        {
          name: 'card-put', method: 'PUT',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[vV][cC][fF])',
          class: 'write', headers: ['content-type', 'if-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'vcard-contact', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
        // Delete: DELETE with If-Match after the backup (carddav.ts remove).
        {
          name: 'card-delete', method: 'DELETE',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[vV][cC][fF])',
          class: 'write', headers: ['if-match'], maxBodyBytes: 0, maxResponseBytes: 8_388_608,
          item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
      ],
    }],
  },
  limits: { concurrency: 2, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 },
  baseCapabilities: ['contacts.provenance.marker'],
  // D6a: the input fields an error of each method may name: resolveResourcePath's for a contact (src/protocols/dav/href.ts),
  // and multiget's own check that the address book it is given is the connector's (index.ts), all `id`. The two listings
  // take no input.
  errorFields: {
    book: [],
    listCards: [],
    listBooks: [],
    multiget: ['id'],
    snapshot: ['id'],
    createCard: ['id'],
    putCard: ['id'],
    deleteCard: ['id'],
  },
});
