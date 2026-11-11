// iCloud-shaped IMAP transcript pieces (DESIGN §9.1, §9.9) for ScriptedTransport tests (M; also usable by the mail
// session/service tests). Facts encoded here:
//  - the greeting advertises SASL-IR and AUTH=PLAIN among Apple's own mechanisms;
//  - post-login capabilities are uncertain (U-3): this set has UIDPLUS and LITERAL+ but neither MOVE nor SPECIAL-USE,
//    and advertises ENABLE/CONDSTORE, which the bridge must never use (ENABLE gets no `* ENABLED` from iCloud);
//  - LIST carries no special-use attributes; folder names are Apple's ('Sent Messages', 'Deleted Messages', …);
//  - EXAMINE answers [READ-WRITE].
import type { ScriptStep } from '../../../fakes/scripted-transport';

export const ICLOUD_USER = 'owner@icloud.com';

export const ICLOUD_GREETING =
  '* OK [CAPABILITY XAPPLEPUSHSERVICE IMAP4 IMAP4rev1 SASL-IR AUTH=ATOKEN AUTH=PLAIN AUTH=ATOKEN2 AUTH=XOAUTH2] iCloud IMAP4 service 0123A456-7 ready';

/** Post-login capabilities: UIDPLUS + LITERAL+, no MOVE, no SPECIAL-USE; ENABLE/CONDSTORE/ID present but unused. */
export const ICLOUD_CAPS = 'XAPPLEPUSHSERVICE IMAP4 IMAP4rev1 ACL QUOTA LITERAL+ NAMESPACE UIDPLUS CHILDREN BINARY UNSELECT '
  + 'SORT CATENATE URLAUTH LANGUAGE ESEARCH ESORT THREAD=ORDEREDSUBJECT THREAD=REFERENCES CONDSTORE ENABLE '
  + 'CONTEXT=SEARCH CONTEXT=SORT WITHIN SASL-IR SEARCHRES XSENDER X-NETSCAPE XUM1 XAPPLELITERAL ID';

/** base64("\0" + user + "\0" + password), computed independently of the code under test (ASCII inputs only). */
export function plainIr(user: string, password: string): string {
  return btoa(`\u0000${user}\u0000${password}`);
}

/** Greeting and a successful SASL-IR login as tag a1; the next command the client sends is a2. */
export function icloudLogin(password: string, caps: string = ICLOUD_CAPS): ScriptStep[] {
  return [
    { s: ICLOUD_GREETING },
    { c: `a1 AUTHENTICATE PLAIN ${plainIr(ICLOUD_USER, password)}` },
    { s: `a1 OK [CAPABILITY ${caps}] Authentication successful` },
  ];
}

/** iCloud's LIST answer (no special-use attributes). */
export const ICLOUD_LIST: readonly string[] = [
  '* LIST (\\HasNoChildren) "/" INBOX',
  '* LIST (\\HasNoChildren) "/" "Sent Messages"',
  '* LIST (\\HasNoChildren) "/" Drafts',
  '* LIST (\\HasNoChildren) "/" "Deleted Messages"',
  '* LIST (\\HasNoChildren) "/" Junk',
  '* LIST (\\HasNoChildren) "/" Archive',
  '* LIST (\\HasNoChildren) "/" Notes',
  '* LIST (\\HasChildren) "/" Projects',
  '* LIST (\\HasNoChildren) "/" Projects/2026',
  '* LIST (\\HasNoChildren) "/" &AMQ-rger',
];

/** EXAMINE INBOX as iCloud answers it: READ-WRITE although EXAMINE was used. */
export function icloudExamine(tag: string, uidValidity: number, exists: number): ScriptStep[] {
  return [
    { c: `${tag} EXAMINE INBOX` },
    { s: '* FLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen $NotJunk NotJunk)' },
    { s: '* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen $NotJunk NotJunk \\*)] Flags permitted.' },
    { s: `* ${exists} EXISTS` },
    { s: '* 0 RECENT' },
    { s: `* OK [UIDVALIDITY ${uidValidity}] UIDs valid.` },
    { s: `* OK [UIDNEXT ${exists + 1}] Predicted next UID.` },
    { s: `${tag} OK [READ-WRITE] EXAMINE completed` },
  ];
}
