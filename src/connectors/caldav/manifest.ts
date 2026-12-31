// The generic CalDAV connector's DECLARATION (GATEWAY-CONTRACTS C§3). The connector code is src/connectors/caldav/index.ts,
// which the `icloud-calendar` preset (src/connectors/icloud-calendar/index.ts) runs over its own declaration. On the live
// path the calendar call entry (`gateway/calendar-call.ts`) compiles this declaration into the request checker its handles
// apply to every connector request, and the observe-mode decorator (`gateway/checked-egress.ts`) reads it too.
//
// The routes are an exact inventory of the CalDAV requests the connector sends: discovery PROPFINDs on /.well-known/caldav,
// the service root and the principal, the Depth-1 home listing, the Depth-0 calendar probe, the calendar-query REPORT, and
// GET / PROPFIND getetag / PUT / DELETE of one event.
//
// S5a, ANY SERVER. The paths are wide: any clean path of up to 8 segments below the root (every server lays its paths out
// differently), an item being `.../<collection>/<name>.ics`. What holds a request on these routes is the account's
// hosts (the egress and this checker), the method, the inspector, the snapshot, the backup and the entity tag, not the path's
// shape; the collection is bound from the end of the path (handles.ts ownerSegmentOf). iCloud keeps its narrow path shapes:
// `icloud-calendar` declares its own routes and only runs this connector's code.
// The sync-collection REPORT and the sync-token PROPFIND are NOT declared: the connector sends neither.
//
// Path segment class: the characters src/protocols/dav/href.ts isValidPath admits, without '/', and never starting with
// '.' (no dot segment can match). Response limits equal LIMITS.davMaxResponseBytes, which the DAV client passes on every
// request today (dav/client.ts); body limits cover today's request bodies (registry.test.ts measures them).
import { z } from 'zod';
import { defineConnectorDecl } from '../../gateway/kit';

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
        { name: 'principal', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/?)?', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // S5a, RFC 6764: asked first when the owner typed a host alone (connector-io.ts DavPreset.wellKnownPath).
        { name: 'well-known', method: 'PROPFIND', path: '/\\.well-known/caldav', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Discovery step 2: calendar-home-set on the principal, Depth 0.
        { name: 'home-set', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/?)?', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 1 listing of the calendar home (caldav.ts listCalendarsAt).
        { name: 'home-list', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,8}', class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608 },
        // Depth 0 pre-write / pre-read probe of one calendar collection (caldav.ts probeCalendar).
        {
          name: 'calendar-probe', method: 'PROPFIND', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // calendar-query REPORT, Depth 1, on one calendar collection (caldav.ts queryEvents).
        {
          name: 'events-query', method: 'REPORT', path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, owner: 'owner',
        },
        // GET one event: the snapshot route (caldav.ts getEvent; the ETag comes from the response header).
        {
          name: 'event-get', method: 'GET',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[iI][cC][sS])',
          class: 'read', maxBodyBytes: 0, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
          snapshot: { owner: 'path', etag: 'header', parse: 'ics-participants' },
        },
        // Depth 0 PROPFIND getetag of one event after a PUT answered without an ETag (caldav.ts fetchEtag).
        {
          name: 'event-etag', method: 'PROPFIND',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[iI][cC][sS])',
          class: 'read', headers: ['depth', 'content-type'], maxBodyBytes: 4096, maxResponseBytes: 8_388_608, item: 'item', owner: 'owner',
        },
        // Create: PUT <calendar>/<UID>.ics with If-None-Match: * (caldav.ts createEvent). Not an overwrite.
        {
          name: 'event-create', method: 'PUT',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[iI][cC][sS])',
          class: 'write', headers: ['content-type', 'if-none-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'ics-participants', item: 'item', owner: 'owner', conditional: 'create',
        },
        // Update, respond and delete-one-instance: PUT with If-Match over the event read and backed up in this call.
        {
          name: 'event-put', method: 'PUT',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[iI][cC][sS])',
          class: 'write', headers: ['content-type', 'if-match'], maxBodyBytes: 8_388_608, maxResponseBytes: 8_388_608,
          inspect: 'ics-participants', item: 'item', owner: 'owner', requiresSnapshot: true, overwrites: true, conditional: 'match',
        },
        // Delete the whole event: DELETE with If-Match after the backup (caldav.ts deleteEvent).
        {
          name: 'event-delete', method: 'DELETE',
          path: '/(?:[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}/){0,7}(?<owner>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254})/(?<item>[A-Za-z0-9_~%@+=,:-][A-Za-z0-9._~%@+=,:-]{0,254}\\.[iI][cC][sS])',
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
