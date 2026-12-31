// The forms of the Settings page and of the iCloud settings on the iCloud page (S5b). A form is turned into the planner's edit
// (basics.*), which then decides whether the change needs the passkey. Nothing here decides that, and nothing here stores
// anything. The restore's upload has its own reader below (readRestoreForm).
//
// Form fields (the confirm page posts the same fields again, normalized):
//   basics-icloud       address, mailUser ('' = the address), calendarUser ('' = the address), aliases
//   basics-folders      folder.sent, folder.drafts, folder.trash, folder.junk, folder.archive ('' = found by itself)
//   basics-connections  connections ('1' | '2' | '3')
//   basics-timezone     timeZone
//   basics-switch       switch (one of the seven), on ('1' | '0')
//   basics-file         part (icloud | folders | connections | timeZone | a switch): as the config file says again
//   basics-copy         (nothing)
import { normalizeAddress } from '../core/address';
import type { MailboxRole } from '../core/config';
import { BASICS_SWITCHES, type BasicsSwitch } from '../settings/basics-doc';
import type { BasicsEdit } from '../settings/basics-plan';
import { decodeUtf8 } from './edge';
import { ICLOUD_PAGE_PATH } from './provider-form';

export const SETTINGS_PAGE_PATH = '/owner/settings';
export const SETTINGS_DOWNLOAD_PATH = '/owner/settings/download';
export const RESTORE_PATH = '/owner/settings/restore';
export const RESTORE_APPLY_PATH = '/owner/settings/restore/apply';

/** The forms this module reads. */
export const SETTINGS_FORM_EDITS = [
  'basics-icloud', 'basics-folders', 'basics-connections', 'basics-timezone', 'basics-switch', 'basics-file', 'basics-copy',
] as const;
export function isSettingsFormName(edit: string): boolean {
  return (SETTINGS_FORM_EDITS as readonly string[]).includes(edit);
}

/** The folder roles the iCloud page offers; `inbox` is read too, so a value copied from the config file is not lost. */
const FORM_FOLDER_ROLES: readonly MailboxRole[] = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'];

export const FORM_REASON = 'That form was not filled in correctly.';
export const ADDRESS_NEEDED_REASON = 'Enter the address Claude sends from.';
export const ADDRESS_REASON = 'The email address is not a valid address.';
export const MAIL_USER_REASON = 'The sign-in name for mail is not accepted.';
export const CALENDAR_USER_REASON = 'The sign-in name for calendars and contacts is an email address.';
export const ALIASES_MANY_REASON = 'Enter at most 5 further addresses of your own.';
export const ALIAS_REASON = 'One of your further addresses is not a valid email address.';
export const FOLDER_REASON = 'A folder name is at most 200 characters, on one line.';
export const CONNECTIONS_REASON = 'Choose 1, 2 or 3 mail connections.';
export const ZONE_REASON = 'Enter a time zone such as Europe/London.';

export type SettingsFormResult =
  | { ok: true; edit: BasicsEdit; fields: Record<string, string>; back: string; home: string }
  | { ok: false; reasons: string[]; back: string };

const words = (s: string): string[] => s.split(/[\s,;]+/).filter((x) => x.length > 0);
const isSwitch = (s: string): s is BasicsSwitch => (BASICS_SWITCHES as readonly string[]).includes(s);

const ok = (edit: BasicsEdit, fields: Record<string, string>, page: string): SettingsFormResult => (
  { ok: true, edit, fields, back: page, home: page }
);
const refused = (back: string, ...reasons: string[]): SettingsFormResult => ({ ok: false, reasons, back });

function icloudForm(get: (n: string) => string): SettingsFormResult {
  const reasons: string[] = [];
  const addressTyped = get('address').trim();
  const address = addressTyped === '' ? null : normalizeAddress(addressTyped);
  if (addressTyped === '') reasons.push(ADDRESS_NEEDED_REASON);
  else if (address === null) reasons.push(ADDRESS_REASON);

  // The mail sign-in name is an address or the part before the @, as IMAP_USERNAME may be; the planner judges the latter.
  const mailTyped = get('mailUser').trim();
  let mailUser: string | null = null;
  if (mailTyped !== '') {
    mailUser = mailTyped.includes('@') ? normalizeAddress(mailTyped) : mailTyped;
    if (mailUser === null || mailTyped.length > 254 || /[\s\p{Cc}]/u.test(mailTyped)) reasons.push(MAIL_USER_REASON);
  }
  const calTyped = get('calendarUser').trim();
  const calendarUser = calTyped === '' ? null : normalizeAddress(calTyped);
  if (calTyped !== '' && calendarUser === null) reasons.push(CALENDAR_USER_REASON);

  const typed = words(get('aliases'));
  const normalized = typed.map((x) => normalizeAddress(x));
  if (typed.length > 5) reasons.push(ALIASES_MANY_REASON);
  else if (normalized.some((x) => x === null)) reasons.push(ALIAS_REASON);
  const aliases = [...new Set(normalized.flatMap((x) => (x === null ? [] : [x])))];

  if (reasons.length > 0 || address === null) return refused(ICLOUD_PAGE_PATH, ...reasons);
  // A name equal to the address is "the address": stored as null, so a later change of the address carries it along.
  const identity = {
    address,
    mailUser: mailUser === address ? null : mailUser,
    calendarUser: calendarUser === address ? null : calendarUser,
    aliases,
  };
  return ok({ kind: 'basics.icloud', identity }, {
    edit: 'basics-icloud', address, mailUser: identity.mailUser ?? '', calendarUser: identity.calendarUser ?? '',
    aliases: aliases.join(' '),
  }, ICLOUD_PAGE_PATH);
}

function foldersForm(get: (n: string) => string): SettingsFormResult {
  const folders: Partial<Record<MailboxRole, string>> = {};
  const fields: Record<string, string> = { edit: 'basics-folders' };
  for (const role of FORM_FOLDER_ROLES) {
    // A folder name is kept exactly as the server writes it.
    const name = get(`folder.${role}`);
    if (name === '') continue;
    if (name.length > 200 || /\p{Cc}/u.test(name)) return refused(ICLOUD_PAGE_PATH, FOLDER_REASON);
    folders[role] = name;
    fields[`folder.${role}`] = name;
  }
  return ok({ kind: 'basics.folders', folders }, fields, ICLOUD_PAGE_PATH);
}

/** `part` of the "use the config file's value again" form. */
function fileForm(part: string): SettingsFormResult {
  const fields = { edit: 'basics-file', part };
  if (part === 'icloud') return ok({ kind: 'basics.icloud', identity: null }, fields, ICLOUD_PAGE_PATH);
  if (part === 'folders') return ok({ kind: 'basics.folders', folders: null }, fields, ICLOUD_PAGE_PATH);
  if (part === 'connections') return ok({ kind: 'basics.connections', connections: null }, fields, ICLOUD_PAGE_PATH);
  if (part === 'timeZone') return ok({ kind: 'basics.timeZone', timeZone: null }, fields, SETTINGS_PAGE_PATH);
  if (isSwitch(part)) return ok({ kind: 'basics.switch', name: part, on: null }, fields, SETTINGS_PAGE_PATH);
  return refused(SETTINGS_PAGE_PATH, FORM_REASON);
}

/** The edit of a Settings or iCloud settings form; null when `edit` is none of them. `get` reads one field. */
export function parseSettingsForm(edit: string, get: (n: string) => string): SettingsFormResult | null {
  switch (edit) {
    case 'basics-icloud':
      return icloudForm(get);
    case 'basics-folders':
      return foldersForm(get);
    case 'basics-connections': {
      const v = get('connections');
      if (v !== '1' && v !== '2' && v !== '3') return refused(ICLOUD_PAGE_PATH, CONNECTIONS_REASON);
      const connections = v === '1' ? 1 : v === '2' ? 2 : 3;
      return ok({ kind: 'basics.connections', connections }, { edit, connections: v }, ICLOUD_PAGE_PATH);
    }
    case 'basics-timezone': {
      const timeZone = get('timeZone').trim();
      if (timeZone === '' || timeZone.length > 100 || /[\s\p{Cc}]/u.test(timeZone)) return refused(SETTINGS_PAGE_PATH, ZONE_REASON);
      return ok({ kind: 'basics.timeZone', timeZone }, { edit, timeZone }, SETTINGS_PAGE_PATH);
    }
    case 'basics-switch': {
      const name = get('switch');
      const on = get('on');
      if (!isSwitch(name) || (on !== '1' && on !== '0')) return refused(SETTINGS_PAGE_PATH, FORM_REASON);
      return ok({ kind: 'basics.switch', name, on: on === '1' }, { edit, switch: name, on }, SETTINGS_PAGE_PATH);
    }
    case 'basics-file':
      return fileForm(get('part'));
    case 'basics-copy':
      return ok({ kind: 'basics.copy' }, { edit }, SETTINGS_PAGE_PATH);
    default:
      return null;
  }
}

// ----- the restore's multipart forms (the upload, and its confirm) -----

/** The fields the two restore forms have; any other, or one sent twice, refuses the whole form. */
const RESTORE_FIELDS: ReadonlySet<string> = new Set(['csrf', 'at', 'edit', 'hash', 'base', 'stepup', 'file']);

export type RestoreForm =
  | {
    ok: true; params: URLSearchParams;
    /** `file` came as an uploaded file, not as a field's text. */
    uploaded: boolean;
    /** The uploaded file is not UTF-8 (it is then not among `params`). */
    badText: boolean;
  }
  | { ok: false };

/**
 * Reads a multipart/form-data body that is already within its size limit. An uploaded file is decoded strictly: not one byte
 * of it is replaced. ok false: not a form of the two restore forms' shape.
 */
export async function readRestoreForm(bytes: Uint8Array, contentType: string): Promise<RestoreForm> {
  let form: FormData;
  try {
    form = await new Response(bytes, { headers: { 'Content-Type': contentType } }).formData();
  } catch {
    return { ok: false };
  }
  const params = new URLSearchParams();
  const seen = new Set<string>();
  let uploaded = false;
  let badText = false;
  for (const [name, value] of form.entries()) {
    if (!RESTORE_FIELDS.has(name) || seen.has(name)) return { ok: false };
    seen.add(name);
    if (typeof value === 'string') {
      params.append(name, value);
      continue;
    }
    if (name !== 'file') return { ok: false };
    uploaded = true;
    const text = decodeUtf8(new Uint8Array(await value.arrayBuffer()));
    if (text === null) badText = true;
    else params.append(name, text);
  }
  return { ok: true, params, uploaded, badText };
}
