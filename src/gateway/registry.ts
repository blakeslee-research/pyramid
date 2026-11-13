// The static connector registry (GATEWAY-CONTRACTS C§2.4; GATEWAY-P4c plan §7 W3). In D4c-0 it holds DECLARATIONS only
// (C§3 minus `capabilities`/`create`): the categories, the full `CONNECTORS` map and its types arrive with the first
// category deploy (D4c-mail). On the live path only the observe-mode decorator (`gateway/checked-egress.ts`) reads it;
// the handles read it from the category deploys on.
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
