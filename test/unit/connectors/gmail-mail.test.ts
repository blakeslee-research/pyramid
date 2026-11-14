// The Gmail connector (src/connectors/gmail-mail/index.ts): the mail conformance suite (GATEWAY-CONTRACTS C§15,
// src/categories/mail/conformance.ts) over its own manifest, in the HTTP world: the scripted Gmail API
// (test/kit/fake-http.ts) behind the bearer transport, the real handles, the real checker compiled from the declaration,
// production's recorder of errors raised below the connector, and the checked connector the linked call path builds.
// The cases that run are the 11 of every world and the 17 of the HTTP world; the IMAP world's cases are not registered.
// The connector's own unit tests are in ./gmail-mail-unit.test.ts.
import { gmailMailConnector } from '../../../src/connectors/gmail-mail/index';
import { runConformance } from '../../kit/conformance';

runConformance(gmailMailConnector);
