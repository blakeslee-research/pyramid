// The static connector registry (GATEWAY-CONTRACTS C§2.4; GATEWAY-P4c plan §7 W3): every connector's DECLARATION (C§3
// minus `capabilities`/`create`), and, below, the categories and the full `CONNECTORS` map (from D4c-mail-2: the mail
// module, and the `icloud-mail` and `imap` connectors). On the live path the observe-mode decorator
// (`gateway/checked-egress.ts`) reads the declarations, and the call context (`gateway/call-context.ts`) reads the
// categories and the full manifests.
//
// Every manifest is imported statically: no dynamic import, and no work at module load beyond building the two frozen
// maps below. The order is fixed (the C§2.4 order, without the two calendar REST connectors, which have no manifest
// before P9); src/config/connectors.ts (the provisional table these declarations replace) and the connector rules'
// CONNECTOR_CATEGORY / CONNECTOR_BASES are checked against it by test/unit/gateway/registry.test.ts.
import type { ConnectorManifestDecl } from './contract';
import { caldav } from '../connectors/caldav/manifest';
import { carddav } from '../connectors/carddav/manifest';
import { gmailMail } from '../connectors/gmail-mail/manifest';
import { graphMail } from '../connectors/graph-mail/manifest';
import { icloudCalendar } from '../connectors/icloud-calendar/manifest';
import { icloudContacts } from '../connectors/icloud-contacts/manifest';
import { icloudMail } from '../connectors/icloud-mail/manifest';
import { imap } from '../connectors/imap/manifest';

/** Connector id → its declaration (deep-frozen by defineConnectorDecl, except each `settings` schema). */
export const CONNECTOR_DECLS = Object.freeze({
  'icloud-mail': icloudMail,
  imap,
  'graph-mail': graphMail,
  'gmail-mail': gmailMail,
  'icloud-calendar': icloudCalendar,
  caldav,
  'icloud-contacts': icloudContacts,
  carddav,
} as const satisfies Readonly<Record<string, ConnectorManifestDecl>>);

export type ConnectorDeclId = keyof typeof CONNECTOR_DECLS;

/** A connector may import the files of the connector it is based on, and nothing else under src/connectors (SEC-75). */
export const CONNECTOR_BASES: Readonly<Partial<Record<ConnectorDeclId, ConnectorDeclId>>> = Object.freeze({
  'icloud-mail': 'imap',
  'icloud-calendar': 'caldav',
  'icloud-contacts': 'carddav',
});

// =====================================================================================================================
// The category registry and the full connector map (C§2.4 `CATEGORIES`, `CONNECTORS`; D4c-mail plan §1.4).
//
// CATEGORIES holds the category modules: the mail, calendar and contacts modules.
// CONNECTORS holds each connector's FULL manifest (contract amendment B1: what the kit's defineConnector returns, the
// declaration kept by identity beside `capabilities` and `create`), keyed by connector id and typed per id: an entry must
// be built over that id's own declaration (its type is the declaration's literal type) and implement its category's
// connector interface. It holds the `icloud-mail`, `imap`, `graph-mail`, `gmail-mail`, `icloud-calendar` and `caldav`
// entries (their code: src/connectors/{icloud-mail,imap,graph-mail,gmail-mail,icloud-calendar,caldav}/index.ts). The
// generic `caldav` connector is bound to no account (no call entry wires it, as with the generic `imap` connector): the
// calendar call entry maps the legacy account to `icloud-calendar` from a fixed table. Until an id has an entry the call
// context refuses a call for it (internal, fail closed). test/unit/gateway/registry.test.ts checks that every entry's
// declaration is CONNECTOR_DECLS[id] and that each module in CATEGORIES is the very module object.
//
// Loading the two modules here puts the mail and calendar data models' schemas (src/categories/{mail,calendar}/dto.ts),
// the calendar hooks and the two CalDAV connectors' code (with the connector-safe DAV protocol modules they import) on the
// live load path (this module is imported by the observe decorator): building them is CPU only: no I/O, no clock, no
// random value.
import type { AnyConnectorManifest, CapabilityFor, CategoryName, ConnectorManifest } from './contract';
import type { CalendarConnector } from '../categories/calendar/dto';
import type { ContactsConnector } from '../categories/contacts/dto';
import { contactsModule } from '../categories/contacts/module';
import { calendarModule } from '../categories/calendar/module';
import type { MailConnector } from '../categories/mail/dto';
import { mailModule } from '../categories/mail/module';
import { hasOwnProperty } from '../core/intrinsics';
import { caldavConnector } from '../connectors/caldav/index';
import { carddavConnector } from '../connectors/carddav/index';
import { gmailMailConnector } from '../connectors/gmail-mail/index';
import { graphMailConnector } from '../connectors/graph-mail/index';
import { icloudCalendarConnector } from '../connectors/icloud-calendar/index';
import { icloudContactsConnector } from '../connectors/icloud-contacts/index';
import { icloudMailConnector } from '../connectors/icloud-mail/index';
import { imapConnector } from '../connectors/imap/index';

/** Category id → its module (deep-frozen by defineCategory, except its schemas; a module carries no conformance suite,
 *  amendment E11, C§20.6). */
export const CATEGORIES = Object.freeze({ mail: mailModule, calendar: calendarModule, contacts: contactsModule } as const);

/** The connector interface of a category: mail's and the calendar's in this deploy. Contacts has none until its module
 *  exists, so no entry of its connectors can be typed (and so added) before then. */
export type ConnectorInterfaceOf<C extends CategoryName> = C extends 'mail' ? MailConnector : C extends 'calendar' ? CalendarConnector : C extends 'contacts' ? ContactsConnector : never;
/** What CONNECTORS[K] holds: defineConnector's result over K's own declaration, implementing its category's interface. */
export type ConnectorEntry<K extends ConnectorDeclId> = ConnectorManifest<
  (typeof CONNECTOR_DECLS)[K]['category'], ConnectorInterfaceOf<(typeof CONNECTOR_DECLS)[K]['category']>,
  CapabilityFor<(typeof CONNECTOR_DECLS)[K]['category']>, unknown, (typeof CONNECTOR_DECLS)[K]
>;
export type ConnectorTable = { readonly [K in ConnectorDeclId]?: ConnectorEntry<K> };

/** Connector id → its full manifest, frozen. */
export const CONNECTORS: ConnectorTable = Object.freeze({
  'icloud-mail': icloudMailConnector,
  imap: imapConnector,
  'graph-mail': graphMailConnector,
  'gmail-mail': gmailMailConnector,
  'icloud-calendar': icloudCalendarConnector,
  caldav: caldavConnector,
  'icloud-contacts': icloudContactsConnector,
  carddav: carddavConnector,
} satisfies ConnectorTable);

/** The full manifest of connector `id`, or undefined: an id with no code yet, an unknown id, or a key that is not an own
 *  entry (`constructor`, `__proto__`, `toString`, … never resolve to an inherited value). */
export function connectorManifest(id: string): AnyConnectorManifest | undefined {
  if (typeof id !== 'string' || !hasOwnProperty(CONNECTORS, id)) return undefined;
  return (CONNECTORS as Readonly<Record<string, AnyConnectorManifest>>)[id];
}
