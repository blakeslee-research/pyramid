// The iCloud Contacts connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§24). The connector code is
// src/connectors/icloud-contacts/index.ts, a preset of the generic CardDAV connector's code.
//
// The CardDAV preset of `carddav` (its CONNECTOR_BASES entry: its CODE is the preset's). S5a: the routes are its own, the
// exact iCloud path shapes (they were the generic declaration's until the generic one got wide routes for any server), so
// an iCloud request is held as narrowly as before. The hosts equal what today's egress pin admits for CardDAV
// (src/core/egress.ts DAV_HOST_RE, narrowed per service by src/protocols/dav/client.ts and `isIcloudDavOrigin` in
// src/protocols/dav/connector-io.ts, the connector's own origin rule for discovery): the entry host
// contacts.icloud.com (discovery's root URL) and the server-assigned partitions p<1-3 digits>-contacts.icloud.com. The
// egress constants stay the outer pin; test/unit/connectors/manifest-hosts.test.ts asserts the equality.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

export const icloudContacts = defineConnectorDecl({
  id: 'icloud-contacts',
  category: 'contacts',
  label: 'iCloud Contacts',
  contract: 1,
  settings: z.object({}).strict(),
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'carddav',
      host: { fixed: 'contacts.icloud.com' },
      alsoHosts: [{ labels: 'p[0-9]{1,3}-contacts', suffix: 'icloud.com' }],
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
  limits: { concurrency: 2, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 },
  baseCapabilities: ['contacts.provenance.marker'],
  // D6a: the same code as the generic CardDAV connector, so the same lists (see ../carddav/manifest).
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
