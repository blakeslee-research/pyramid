// The iCloud Mail connector (GATEWAY-CONTRACTS C§3, C§13): the IMAP preset. It runs the generic IMAP connector's code
// (its CONNECTOR_BASES entry, src/connectors/imap/index.ts) over ITS OWN declaration (./manifest: iCloud's fixed hosts,
// only the lease count and the role overrides settable). It differs from the generic connector in its declaration and in
// nothing else: the folder roles, the overrides and the iCloud quirks (no MOVE, so the session's UIDPLUS COPY fallback;
// EXAMINE answered READ-WRITE) are handled by the core session and the shared code exactly as today.
import { defineConnector } from '../../gateway/kit';
import { imapMailImpl } from '../imap/index';
import { icloudMail } from './manifest';

/** The iCloud Mail connector: its declaration (by identity) and the generic IMAP code. */
export const icloudMailConnector = defineConnector(icloudMail, imapMailImpl(icloudMail.baseCapabilities));
