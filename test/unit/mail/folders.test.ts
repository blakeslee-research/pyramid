// Folder-role resolution (DESIGN §9.1 "Folder roles"): MAILBOX_OVERRIDES first (fail closed when the named folder is
// missing), then SPECIAL-USE flags, then the name table; user-supplied folders are role keywords or exact LIST names.
import { describe, expect, it } from 'vitest';
import type { MailboxRole } from '../../../src/core/config';
import { BridgeError } from '../../../src/core/errors';
import {
  decodeFolderCache, encodeFolderCache, isSelectable, isViewFlagged, requireRole, resolveFolder, resolveRoles, roleOf, wideNameRole, type FolderEntry,
} from '../../../src/protocols/imap/folders';
import { testConfig } from '../../fakes/test-deps';

const f = (name: string, ...flags: string[]): FolderEntry => ({ name, delimiter: '/', flags });

/** iCloud: no special-use attributes. */
const ICLOUD: FolderEntry[] = [
  f('INBOX', '\\HasNoChildren'), f('Sent Messages', '\\HasNoChildren'), f('Drafts', '\\HasNoChildren'),
  f('Deleted Messages', '\\HasNoChildren'), f('Junk', '\\HasNoChildren'), f('Archive', '\\HasNoChildren'),
  f('Notes', '\\HasNoChildren'), f('Projects', '\\HasChildren'), f('Projects/2026', '\\HasNoChildren'), f('Ärger'),
  f('Shared', '\\Noselect', '\\HasChildren'),
];

/** A SPECIAL-USE server (e.g. Dovecot) with localized names. */
const SPECIAL: FolderEntry[] = [
  f('INBOX'), f('Gesendet', '\\Sent'), f('Entwürfe', '\\Drafts'), f('Papierkorb', '\\Trash'), f('Spam', '\\Junk'),
  f('Ablage', '\\Archive'), f('Sent Messages'), f('Trash'),
];

function err(fn: () => unknown): { code: string; detail: unknown } {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    return { code: (e as BridgeError).code, detail: (e as BridgeError).detail };
  }
  throw new Error('expected a BridgeError');
}

describe('resolveRoles', () => {
  it('uses the name table when LIST carries no special-use attributes (iCloud)', () => {
    expect(resolveRoles(ICLOUD, {})).toEqual({
      inbox: 'INBOX', sent: 'Sent Messages', drafts: 'Drafts', trash: 'Deleted Messages', junk: 'Junk', archive: 'Archive',
    });
  });

  it('prefers SPECIAL-USE flags over names', () => {
    expect(resolveRoles(SPECIAL, {})).toEqual({
      inbox: 'INBOX', sent: 'Gesendet', drafts: 'Entwürfe', trash: 'Papierkorb', junk: 'Spam', archive: 'Ablage',
    });
  });

  it('with several flagged candidates, prefers the one in the name table, else the first listed', () => {
    const two = [f('INBOX'), f('Copies', '\\Sent'), f('Sent', '\\Sent'), f('Bin', '\\Trash'), f('Bin2', '\\Trash')];
    const roles = resolveRoles(two, {});
    expect(roles.sent).toBe('Sent');
    expect(roles.trash).toBe('Bin');
  });

  it('falls back to "Sent" / "Trash" and to case-insensitive names', () => {
    const roles = resolveRoles([f('INBOX'), f('Sent'), f('trash'), f('JUNK')], {});
    expect(roles).toMatchObject({ sent: 'Sent', trash: 'trash', junk: 'JUNK', drafts: null, archive: null });
  });

  it('never assigns a \\Noselect or \\NonExistent folder', () => {
    const roles = resolveRoles([f('INBOX'), f('Trash', '\\Noselect', '\\Trash'), f('Junk', '\\NonExistent')], {});
    expect(roles.trash).toBeNull();
    expect(roles.junk).toBeNull();
  });

  it('applies MAILBOX_OVERRIDES first, from the real config parser', () => {
    const cfg = testConfig({ MAILBOX_OVERRIDES: '{"sent":"Sent Messages","trash":"Trash","archive":"Projects/2026"}' });
    expect(cfg.problems).not.toContain('mailbox_overrides_invalid');
    const roles = resolveRoles(SPECIAL.concat([f('Projects/2026')]), cfg.mailboxOverrides);
    expect(roles).toMatchObject({ sent: 'Sent Messages', trash: 'Trash', archive: 'Projects/2026', drafts: 'Entwürfe' });
  });

  it('fails closed when an override names a missing or unselectable folder (no silent fallback)', () => {
    const roles = resolveRoles(SPECIAL.concat([f('Locked', '\\Noselect')]), { sent: 'Sent Mesages', junk: 'Locked' });
    expect(roles.sent).toBeNull();
    expect(roles.junk).toBeNull();
    expect(err(() => requireRole(roles, 'sent'))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
    expect(requireRole(roles, 'trash')).toBe('Papierkorb');
  });

  it('resolves inbox to INBOX even when LIST omits it, and honours an inbox override', () => {
    expect(resolveRoles([f('Sent')], {}).inbox).toBe('INBOX');
    expect(resolveRoles([f('INBOX'), f('Main')], { inbox: 'Main' }).inbox).toBe('Main');
    expect(resolveRoles([f('INBOX')], { inbox: 'inbox' }).inbox).toBe('INBOX');
  });

  it('roleOf finds the role a folder holds', () => {
    const roles = resolveRoles(ICLOUD, {});
    expect(roleOf('Deleted Messages', roles)).toBe('trash');
    expect(roleOf('inbox', roles)).toBe('inbox');
    expect(roleOf('Notes', roles)).toBeNull();
    expect(isSelectable(f('x', '\\NOSELECT'))).toBe(false);
  });
});

describe('resolveFolder (user input)', () => {
  const roles = resolveRoles(ICLOUD, {});

  it.each([
    ['trash', 'Deleted Messages'],
    ['Trash', 'Deleted Messages'],
    ['SENT', 'Sent Messages'],
    ['inbox', 'INBOX'],
    ['Inbox', 'INBOX'],
    ['Projects/2026', 'Projects/2026'],
    ['Ärger', 'Ärger'],
    ['Deleted Messages', 'Deleted Messages'],
    ['Notes', 'Notes'],
  ])('%j → %j', (input, name) => {
    expect(resolveFolder(input, ICLOUD, roles)).toBe(name);
  });

  it('requires an exact name (case-sensitive except INBOX) of a selectable folder', () => {
    for (const bad of ['notes', 'Notes ', 'Shared', 'Nope', 'Projects/']) {
      expect(err(() => resolveFolder(bad, ICLOUD, roles))).toEqual({ code: 'not_found', detail: { field: 'folder' } });
    }
    expect(err(() => resolveFolder('Nope', ICLOUD, roles, 'moveTo'))).toEqual({ code: 'not_found', detail: { field: 'moveTo' } });
    expect(err(() => resolveFolder('', ICLOUD, roles))).toEqual({ code: 'invalid_input', detail: { field: 'folder' } });
  });

  it('reports a role keyword whose role is unresolved as unsupported{folder_role_missing}', () => {
    const bare = resolveRoles([f('INBOX'), f('Notes')], {});
    for (const role of ['sent', 'drafts', 'trash', 'junk', 'archive'] as MailboxRole[]) {
      expect(err(() => resolveFolder(role, [f('INBOX'), f('Notes')], bare))).toEqual({
        code: 'unsupported', detail: { reason: 'folder_role_missing' },
      });
    }
  });
});

describe('folder cache (mail:folders)', () => {
  it('round-trips entries', () => {
    const s = encodeFolderCache(ICLOUD)!;
    expect(decodeFolderCache(s)).toEqual(ICLOUD);
    expect(decodeFolderCache(encodeFolderCache([])!)).toEqual([]);
  });

  it('refuses to cache an oversized list', () => {
    const many = Array.from({ length: 9_000 }, (_, i) => f(`Folder number ${i} with a fairly long name`, '\\HasNoChildren'));
    expect(encodeFolderCache(many)).toBeNull();
  });

  it.each([
    [null, 'absent'],
    ['not json', 'not JSON'],
    ['{"v":2,"f":[]}', 'another version'],
    ['{"v":1,"f":{}}', 'f not an array'],
    ['{"v":1,"f":[["INBOX","/"]]}', 'a short entry'],
    ['{"v":1,"f":[["","/",[]]]}', 'an empty name'],
    ['{"v":1,"f":[["a\\r\\nb","/",[]]]}', 'a control character in a name'],
    ['{"v":1,"f":[["a","//",[]]]}', 'a two-character delimiter'],
    ['{"v":1,"f":[["a","/",[1]]]}', 'a non-string flag'],
    [JSON.stringify({ v: 1, f: [['a', '/', Array(65).fill('\\X')]] }), 'too many flags'],
  ] as [string | null, string][])('rejects %j (%s)', (s, _label) => {
    expect(decodeFolderCache(s)).toBeNull();
  });
});

// =====================================================================================================================
// S5a: accounts at other providers

describe('S5a: the wider name table (the generic IMAP connector only)', () => {
  const wide = (entries: FolderEntry[], overrides: Partial<Record<MailboxRole, string>> = {}) => resolveRoles(entries, overrides, { wideNames: true });
  const dot = (name: string, ...flags: string[]): FolderEntry => ({ name, delimiter: '.', flags });

  it('finds the roles by the names providers use, in any letter case and on the last path segment', () => {
    expect(wide([f('INBOX'), f('Sent Items'), f('DRAFT'), f('Deleted Items'), f('Junk E-mail'), f('Archives')])).toEqual({
      inbox: 'INBOX', sent: 'Sent Items', drafts: 'DRAFT', trash: 'Deleted Items', junk: 'Junk E-mail', archive: 'Archives' });
    expect(wide([dot('INBOX'), dot('INBOX.Sent'), dot('INBOX.Drafts'), dot('INBOX.Trash'), dot('INBOX.spam'), dot('INBOX.Archive')])).toEqual({
      inbox: 'INBOX', sent: 'INBOX.Sent', drafts: 'INBOX.Drafts', trash: 'INBOX.Trash', junk: 'INBOX.spam', archive: 'INBOX.Archive' });
    expect(wide([f('INBOX'), f('Gesendet'), f('Entwürfe'.normalize('NFD')), f('Papierkorb')])).toMatchObject({ sent: 'Gesendet', drafts: 'Entwürfe'.normalize('NFD'), trash: 'Papierkorb', junk: null, archive: null });
  });

  it('comes last: an owner\'s choice, a flag and the plain names win; a missing choice stays missing', () => {
    expect(wide([f('INBOX'), f('Sent Items'), f('Outbox copies', '\\Sent')]).sent).toBe('Outbox copies');
    expect(wide([f('INBOX'), f('Mail/Sent'), f('Sent')]).sent).toBe('Sent');
    expect(wide([f('INBOX'), f('Sent Items'), f('Mine')], { sent: 'Mine' }).sent).toBe('Mine');
    expect(wide([f('INBOX'), f('Sent Items')], { sent: 'Gone' }).sent).toBeNull();
    // A whole name before a last segment, by the table's order.
    expect(wide([f('INBOX'), f('Old/Sent Items'), f('Sent Items')]).sent).toBe('Sent Items');
  });

  it('never gives a role to an unselectable folder or a view', () => {
    expect(wide([f('INBOX'), f('Archives', '\\Noselect'), f('Old/Archives', '\\All')]).archive).toBeNull();
  });

  it('without it nothing changes: iCloud\'s rules know none of these names', () => {
    for (const set of [ICLOUD, SPECIAL]) expect(resolveRoles(set, {}, {})).toEqual(resolveRoles(set, {}));
    expect(resolveRoles([f('INBOX'), f('Sent Items'), f('Spam')], {})).toMatchObject({ sent: null, junk: null });
  });

  it('a role still missing is folder_role_missing', () => {
    expect(err(() => requireRole(wide([f('INBOX'), f('Notes')]), 'archive'))).toEqual({ code: 'unsupported', detail: { reason: 'folder_role_missing' } });
  });

  it('wideNameRole: what a name stands for, whoever holds the role', () => {
    expect([f('Entwürfe'), dot('INBOX.Sent'), f('Sent Mail'), f('Spamverdacht'), f('Notes'), f('Sent/2026'), { name: 'Trash', delimiter: null, flags: [] }].map(wideNameRole))
      .toEqual(['drafts', 'sent', 'sent', 'junk', null, null, 'trash']);
  });
});

describe('S5a: isViewFlagged', () => {
  it('\\All, \\Flagged and \\Important in any letter case, and nothing else', () => {
    for (const x of ['\\All', '\\ALL', '\\flagged', '\\Important']) expect(isViewFlagged(['\\HasNoChildren', x]), x).toBe(true);
    expect(isViewFlagged(new Set(['\\all']))).toBe(true);
    for (const x of ['\\Sent', '\\Archive', '\\Junk', '\\HasChildren', 'All', '\\Allow', '\\NoSelect']) expect(isViewFlagged([x]), x).toBe(false);
    expect(isViewFlagged([])).toBe(false);
  });
});
