// The iCloud Contacts connector's DECLARATION (GATEWAY-CONTRACTS C§3, C§24). The connector code is
// src/connectors/icloud-contacts/index.ts, a preset of the generic CardDAV connector's code.
//
// The CardDAV preset of `carddav` (its CONNECTOR_BASES entry, so importing the base's file is allowed): the same route
// list, the same object, on iCloud's hosts. The hosts equal what today's egress pin admits for CardDAV
// (src/core/egress.ts DAV_HOST_RE, narrowed per service by src/protocols/dav/client.ts and `isIcloudDavOrigin` in
// src/protocols/dav/connector-io.ts, the connector's own origin rule for discovery): the entry host
// contacts.icloud.com (discovery's root URL) and the server-assigned partitions p<1-3 digits>-contacts.icloud.com. The
// egress constants stay the outer pin; test/unit/connectors/manifest-hosts.test.ts asserts the equality.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';
import { carddav } from '../carddav/manifest';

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
      routes: carddav.egress.http[0].routes,
    }],
  },
  limits: { concurrency: 2, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 },
  baseCapabilities: ['contacts.provenance.marker'],
  // D6a: the same code as the generic CardDAV connector, so the same lists (see ../carddav/manifest).
  errorFields: {
    book: [],
    listCards: [],
    multiget: ['id'],
    snapshot: ['id'],
    createCard: ['id'],
    putCard: ['id'],
    deleteCard: ['id'],
  },
});
