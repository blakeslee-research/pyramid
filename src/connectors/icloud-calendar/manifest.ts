// The iCloud Calendar connector's DECLARATION (GATEWAY-CONTRACTS C§3; GATEWAY-P4c plan §4, §7 W3). Declaration only.
//
// The CalDAV preset of `caldav` (its CONNECTOR_BASES entry: its CODE is the preset's). S5a: the routes are its own, the
// exact iCloud path shapes (they were the generic declaration's until the generic one got wide routes for any server), so
// an iCloud request is held as narrowly as before. The hosts equal what today's egress pin admits for CalDAV
// (src/core/egress.ts DAV_HOST_RE, narrowed per service by src/protocols/dav/client.ts and discovery.ts): the entry host
// caldav.icloud.com (discovery's root URL) and the server-assigned partitions p<1-3 digits>-caldav.icloud.com. The egress
// constants stay the outer pin; test/unit/connectors/manifest-hosts.test.ts asserts the equality.
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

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
      routes: [
        // Discovery step 1 (discovery.ts discoverFresh): current-user-principal on the service root, Depth 0.
        { name: 'principal', method: 'PROPFIND', path: '/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 2: calendar-home-set on the principal, Depth 0.
        { name: 'home-set', method: 'PROPFIND', path: '/[0-9]{1,20}/principal/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 1 listing of the calendar home (caldav.ts listCalendarsAt).
        { name: 'home-list', method: 'PROPFIND', path: '/[0-9]{1,20}/calendars/', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 0 pre-write / pre-read probe of one calendar collection (caldav.ts probeCalendar).
        {
          name: 'calendar-probe', method: 'PROPFIND', path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // calendar-query REPORT, Depth 1, on one calendar collection (caldav.ts queryEvents).
        {
          name: 'events-query', method: 'REPORT', path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // GET one event: the snapshot route (caldav.ts getEvent; the ETag comes from the response header).
        {
          name: 'event-get', method: 'GET',
          path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
          class: 'read', maxBodyBytes: 0, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'ics-participants' },
        },
        // Depth 0 PROPFIND getetag of one event after a PUT answered without an ETag (caldav.ts fetchEtag).
        {
          name: 'event-etag', method: 'PROPFIND',
          path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
        },
        // Create: PUT <calendar>/<UID>.ics with If-None-Match: * (caldav.ts createEvent). Not an overwrite.
        {
          name: 'event-create', method: 'PUT',
          path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
          class: 'write', headers: ['content-type', 'if-none-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'ics-participants', item: 'item', owner: 'owner', conditional: 'create',
        },
        // Update, respond and delete-one-instance: PUT with If-Match over the event read and backed up in this call.
        {
          name: 'event-put', method: 'PUT',
          path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
          class: 'write', headers: ['content-type', 'if-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'ics-participants', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
        // Delete the whole event: DELETE with If-Match after the backup (caldav.ts deleteEvent).
        {
          name: 'event-delete', method: 'DELETE',
          path: '/[0-9]{1,20}/calendars/(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2047})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,2043}\\.[iI][cC][sS])',
          class: 'write', headers: ['if-match'], maxBodyBytes: 0, maxResponseBytes: 8_388_608,
          item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
      ],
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
