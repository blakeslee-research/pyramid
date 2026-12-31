// FROZEN copy of src/connectors/caldav/manifest.ts as committed in S4 (ecf4664), before step S5a gave the generic CalDAV
// declaration wide routes for any server. Never edit: test/unit/gateway/routes-dav-spellings.test.ts runs the request checker
// over these routes to show that the checker still answers every request that existed then exactly as the committed checker did.
// The generic CalDAV connector's DECLARATION (GATEWAY-CONTRACTS C§3). The connector code is src/connectors/caldav/index.ts,
// which the `icloud-calendar` preset (src/connectors/icloud-calendar/index.ts) runs over its own declaration. On the live
// path the calendar call entry (`gateway/calendar-call.ts`) compiles this declaration into the request checker its handles
// apply to every connector request, and the observe-mode decorator (`gateway/checked-egress.ts`) reads it too.
//
// The routes are an exact inventory of the CalDAV requests the connector sends (the same requests the old calendar code
// sent through src/protocols/dav/client.ts, discovery included): discovery PROPFINDs on the service root and the
// principal, the Depth-1 home listing, the Depth-0 calendar probe, the calendar-query REPORT, and GET / PROPFIND getetag /
// PUT / DELETE of one event. Today every one of them goes to iCloud (the egress pin admits nothing else), so the paths
// have iCloud's shape: /<dsid>/principal/, /<dsid>/calendars/, /<dsid>/calendars/<calendar>/<name>.ics. A non-iCloud
// server needs wider routes (P8, with configured hosts). `icloud-calendar` reuses this list (its CONNECTOR_BASES entry).
// The sync-collection REPORT and the sync-token PROPFIND are NOT declared: the connector sends neither (the old CalDAV
// module's `syncCollection`, which nothing called, was not carried over).
//
// Path segment class: the characters src/protocols/dav/href.ts isValidPath admits, without '/', and never starting with
// '.' (no dot segment can match). Response limits equal LIMITS.davMaxResponseBytes, which the DAV client passes on every
// request today (dav/client.ts); body limits cover today's request bodies (registry.test.ts measures them).
import { z } from 'zod';
import { defineConnectorDecl } from '../../../src/gateway/kit';

export const caldav = defineConnectorDecl({
  id: 'caldav',
  category: 'calendar',
  label: 'CalDAV server',
  contract: 1,
  settings: z.object({
    root: z.string().max(2048),
    extraHosts: z.array(z.string().max(253)).max(8).optional(),
    writableShared: z.array(z.string().max(1500)).max(50).optional(),
  }).strict(),
  auth: { kind: 'password', protocols: ['http-basic'] },
  egress: {
    http: [{
      name: 'caldav',
      host: { setting: 'root' },
      extraHostsSetting: 'extraHosts',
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
  // D6a: the input fields an error of each method may name: resolveResourcePath's (src/protocols/dav/href.ts), by the kind of
  // path the method checks. createEvent checks the new event's path, so it names the event.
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
