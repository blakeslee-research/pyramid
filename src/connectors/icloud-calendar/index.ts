// The iCloud Calendar connector (D4c-calendar): the CalDAV preset. It runs the generic CalDAV connector's code
// (its CONNECTOR_BASES entry, src/connectors/caldav/index.ts) over ITS OWN declaration (./manifest: iCloud's fixed entry
// host and its partition hosts) and its own discovery preset: the entry URL https://caldav.icloud.com/ and today's iCloud
// origin rule (src/protocols/dav/connector-io.ts isIcloudDavOrigin, the old discovery's originOk). It adds no behaviour of
// its own: the skipped-entries event (`skip_malformed`, reported once per parsed response), the cache-failure swallowing,
// the acquisition on demand by whichever method runs first and the text and entity-tag helpers are all the generic
// connector's, as documented there.
import { defineConnector } from '../../gateway/kit';
import { isIcloudDavOrigin, type DavPreset } from '../../protocols/dav/connector-io';
import { caldavImpl } from '../caldav/index';
import { icloudCalendar } from './manifest';

/** iCloud's discovery preset, the same for every binding (the settings are not read): service 'caldav', rootUrl
 *  'https://caldav.icloud.com/', originOk = isIcloudDavOrigin('caldav', origin). Built per call, nothing kept. */
function icloudDavPreset(): DavPreset {
  return {
    service: 'caldav',
    rootUrl: 'https://caldav.icloud.com/',
    originOk: (origin: string): boolean => isIcloudDavOrigin('caldav', origin),
  };
}

/** The iCloud Calendar connector: its declaration (by identity) and the generic CalDAV code. */
export const icloudCalendarConnector = defineConnector(icloudCalendar, caldavImpl({ baseCapabilities: icloudCalendar.baseCapabilities, davPreset: icloudDavPreset }));
