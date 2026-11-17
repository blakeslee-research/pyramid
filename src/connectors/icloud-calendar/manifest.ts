// The iCloud Calendar connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3). Declaration only.
//
// The CalDAV preset of `caldav` (its CONNECTOR_BASES entry, so importing the base's file is allowed): the same route
// list, the same object, on iCloud's hosts. The hosts equal what today's egress pin admits for CalDAV
// (src/core/egress.ts DAV_HOST_RE, narrowed per service by src/protocols/dav/client.ts and discovery.ts): the entry host
// caldav.icloud.com (discovery's root URL) and the server-assigned partitions p<1-3 digits>-caldav.icloud.com. The egress
// constants stay the outer pin; test/unit/connectors/manifest-hosts.test.ts asserts the equality.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';
import { caldav } from '../caldav/manifest';

export const icloudCalendar = defineConnectorDecl({
  id: 'icloud-calendar',
  category: 'calendar',
  label: 'iCloud Calendar',
  contract: 1,
  settings: z.object({
    writableShared: z.array(z.string().max(1500)).max(50).optional(),
  }).strict(),
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'caldav',
      host: { fixed: 'caldav.icloud.com' },
      alsoHosts: [{ labels: 'p[0-9]{1,3}-caldav', suffix: 'icloud.com' }],
      auth: 'basic',
      routes: caldav.egress.http[0].routes,
    }],
  },
  limits: { concurrency: 1, requestMs: 20_000, maxResponseBytes: 8_388_608, requestsPerCall: 1000 },
  baseCapabilities: ['cal.list.clientExpand', 'cal.scope.instance', 'cal.concurrency.strong', 'cal.respond'],
  // D6a: the same code as the generic CalDAV connector, so the same lists (see ../caldav/manifest).
  errorFields: {
    listCalendars: [],
    containerOf: ['eventId'],
    probeCalendar: ['calendarId'],
    queryEvents: ['calendarId'],
    snapshot: ['eventId'],
    createEvent: ['eventId'],
    putEvent: ['eventId'],
    deleteEvent: ['eventId'],
  },
});
