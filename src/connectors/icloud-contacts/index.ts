// The iCloud Contacts connector (D4c-contacts): the CardDAV preset. It runs the generic CardDAV connector's code
// (its CONNECTOR_BASES entry, src/connectors/carddav/index.ts) over ITS OWN declaration (./manifest: iCloud's fixed entry
// host and its partition hosts) and its own discovery preset: the entry URL https://contacts.icloud.com/ and today's iCloud
// origin rule (src/protocols/dav/connector-io.ts isIcloudDavOrigin, the old discovery's originOk). It adds no behaviour of
// its own: the home acquisition per method, the skipped-entries and lookup-failure events, the cache-failure swallowing and
// the text and entity-tag helpers are all the generic connector's, as documented there.
import { defineConnector } from '../../gateway/kit';
import { isIcloudDavOrigin, type DavPreset } from '../../protocols/dav/connector-io';
import { carddavImpl } from '../carddav/index';
import { icloudContacts } from './manifest';

/** iCloud's discovery preset, the same for every binding (the settings are not read): service 'carddav', rootUrl
 *  'https://contacts.icloud.com/', originOk = isIcloudDavOrigin('carddav', origin). Built per call, nothing kept. */
function icloudDavPreset(): DavPreset {
  return {
    service: 'carddav',
    rootUrl: 'https://contacts.icloud.com/',
    originOk: (origin: string): boolean => isIcloudDavOrigin('carddav', origin),
  };
}

/** The iCloud Contacts connector: its declaration (by identity) and the generic CardDAV code. */
export const icloudContactsConnector = defineConnector(icloudContacts, carddavImpl({ baseCapabilities: icloudContacts.baseCapabilities, davPreset: icloudDavPreset }));
