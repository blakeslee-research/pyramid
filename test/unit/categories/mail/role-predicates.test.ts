// The parity proof the D4c-mail plan §2.6 demands: the category's role tests (src/categories/mail/hooks.ts
// isProtectedFolder, isTrashFolder, isDraftsFolder), applied to the container an IMAP connector returns, give exactly
// the verdicts of today's tests on the folder name (src/mail/service.ts at commit 20dd784: refuseProtectedDestination,
// isTrashDestination, isDraftsIn, isTrashIn). The oracle is a VERBATIM copy of today's functions below, changed only so
// it can be called here (the session is a stub answering one folder view; the log is a stub). The container's role and
// role hints are computed from the folder set by the documented rule (./write-fakes.ts containerFromView: role = roleOf
// over the view's resolved roles; hints = the other roles the view assigns to the same folder, the roles its entries'
// flags imply, and the roles its lower-cased name implies), the view's roles by today's resolveRoles with the overrides.
//
// The folder sets are drawn from a seeded generator: names in mixed case and several languages (built from numeric code
// points), INBOX spellings, nested names under '/' and '.', folders literally named like Drafts, Sent, Sent Messages,
// Trash or Deleted Messages, special-use flags present or absent in any case, \Noselect and \NonExistent folders,
// overrides that move roles onto other folders, onto each other and onto unlisted names, and one folder holding two
// roles. Each set is checked for every listed name, its case variants, every resolved role folder, today's resolveFolder
// of role keywords and names, and unlisted names. Any disagreement is reported with its folder set and both verdicts.
// The update operation's own protection check (src/categories/mail/ops/update.ts refuseProtectedDestination) is held to
// the same oracle.
import { describe, expect, it } from 'vitest';
import { MailContainerDto } from '../../../../src/categories/mail/dto';
import { isDraftsFolder, isProtectedFolder, isTrashFolder } from '../../../../src/categories/mail/hooks';
import { refuseProtectedDestination as opRefuseProtectedDestination } from '../../../../src/categories/mail/ops/update';
import type { MailboxRole } from '../../../../src/core/config';
import { BridgeError } from '../../../../src/core/errors';
import { MAILBOX_ROLES, resolveFolder, resolveRoles, sameFolder, type FolderEntry, type FolderRoles } from '../../../../src/protocols/imap/folders';
import { prng } from '../../../fixtures/mail/imap/search';
import { containerFromView, type FakeView } from './write-fakes';

// =====================================================================================================================
// The oracle: today's functions, verbatim (src/mail/service.ts at commit 20dd784, :70-79, :90, :520-543, :636-649)

interface FolderView { readonly entries: readonly FolderEntry[]; readonly roles: FolderRoles; readonly fromCache: boolean }
interface ImapSession { folders(): Promise<FolderView> }
const cid = 'property-test';
const log = { warn: (_event: string, _fields: object): void => undefined };

/** mail_update may never move messages into these (review D-2): see refuseProtectedDestination. */
const PROTECTED_ROLES = ['drafts', 'sent'] as const;
const PROTECTED_FLAGS: ReadonlySet<string> = new Set(['\\drafts', '\\sent']);
const PROTECTED_NAMES: ReadonlySet<string> = new Set(['drafts', 'sent', 'sent messages']);
const PROTECTED_FOLDER_HINT ='Messages cannot be moved into Drafts or Sent: the owner sends what is in Drafts, so only '
  + 'drafts the bridge writes itself (mail_draft, mail_send) may appear there. Moving messages out of those folders works.';

/** Trash cap (optional LIMIT_MAIL_TRASH_PER_DAY): what a moved-to-Trash message is recognised by, and the refusal's detail. */
const TRASH_FLAG = '\\trash';
const TRASH_NAMES: ReadonlySet<string> = new Set(['trash', 'deleted messages']);
const DRAFTS_FLAG = '\\drafts';

async function refuseProtectedDestination(s: ImapSession, dest: string, field: 'moveTo' | 'trash' | 'remove'): Promise<void> {
  const view = await s.folders();
  const isRole = PROTECTED_ROLES.some((role) => {
    const r = view.roles[role];
    return r !== null && r !== undefined && sameFolder(r, dest);
  });
  const flagged = view.entries.some((e) => sameFolder(e.name, dest) && e.flags.some((f) => PROTECTED_FLAGS.has(f.toLowerCase())));
  if (!isRole && !flagged && !PROTECTED_NAMES.has(dest.toLowerCase())) return;
  log.warn('gate', { cid, decision: 'refused', reason: 'protected_folder' });
  throw new BridgeError('gate_refused', { reason: 'protected_folder', field, hint: PROTECTED_FOLDER_HINT });
}

async function isTrashDestination(s: ImapSession, dest: string): Promise<boolean> {
  const view = await s.folders();
  const role = view.roles.trash;
  if (role !== null && role !== undefined && sameFolder(role, dest)) return true;
  if (view.entries.some((e) => sameFolder(e.name, dest) && e.flags.some((f) => f.toLowerCase() === TRASH_FLAG))) return true;
  return TRASH_NAMES.has(dest.toLowerCase());
}

/** A Drafts folder: the Drafts role folder, any folder flagged \Drafts, or a folder named "drafts" in any case. */
function isDraftsIn(view: FolderView, name: string): boolean {
  const role = view.roles.drafts;
  if (role !== null && role !== undefined && sameFolder(role, name)) return true;
  if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === DRAFTS_FLAG))) return true;
  return name.toLowerCase() === 'drafts';
}

/** A Trash folder: the Trash role folder, any folder flagged \Trash, or a folder named like the standard ones. */
function isTrashIn(view: FolderView, name: string): boolean {
  const role = view.roles.trash;
  if (role !== null && role !== undefined && sameFolder(role, name)) return true;
  if (view.entries.some((e) => sameFolder(e.name, name) && e.flags.some((f) => f.toLowerCase() === TRASH_FLAG))) return true;
  return TRASH_NAMES.has(name.toLowerCase());
}

/** The update operation's protection check (src/categories/mail/ops/update.ts): true where it refuses. */
const quietCtx = { log: { event: (): void => undefined, line: (): void => undefined } };
function opRefuses(c: MailContainerDto): boolean {
  try {
    opRefuseProtectedDestination(quietCtx, c, 'moveTo');
    return false;
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'gate_refused') return true;
    throw e;
  }
}

/** The oracle's verdict on protection: true where today's function refuses. */
async function oracleProtected(view: FolderView, dest: string): Promise<boolean> {
  try {
    await refuseProtectedDestination({ folders: async () => view }, dest, 'moveTo');
    return false;
  } catch (e) {
    if (e instanceof BridgeError && e.code === 'gate_refused') return true;
    throw e;
  }
}

// =====================================================================================================================
// The generator

const cp = (...points: number[]): string => String.fromCodePoint(...points);

const STANDARD = [
  'INBOX', 'Inbox', 'inbox', `${cp(0x131)}nbox`, 'Drafts', 'drafts', 'DRAFTS', 'Draft', 'Sent', 'sent', 'SENT', 'Sent Messages',
  'sent messages', 'SENT MESSAGES', 'Sent messages', 'Sent Mail', 'Deleted Messages', 'deleted messages', 'DELETED MESSAGES', 'Deleted Items',
  'Trash', 'trash', 'TRASH', 'Junk', 'junk', 'Spam', 'Archive', 'archive', 'ARCHIVE', 'Outbox', 'Notes',
];
const FOREIGN = [
  `Entw${cp(0xfc)}rfe`, `Entwu${cp(0x308)}rfe`, 'Brouillons', 'Borradores', 'Gesendet', `Envoy${cp(0xe9)}s`, 'Papierkorb', 'Corbeille', 'Papelera',
  cp(0x427, 0x435, 0x440, 0x43d, 0x43e, 0x432, 0x438, 0x43a, 0x438), cp(0x41e, 0x442, 0x43f, 0x440, 0x430, 0x432, 0x43b, 0x435, 0x43d, 0x43d, 0x44b, 0x435),
  cp(0x41a, 0x43e, 0x440, 0x437, 0x438, 0x43d, 0x430), cp(0x9001, 0x4fe1, 0x6e08, 0x307f), cp(0x30b4, 0x30df, 0x7bb1), cp(0x4e0b, 0x66f8, 0x304d),
  `Stra${cp(0xdf)}e`, `${cp(0x130)}NBOX`, `${cp(0x212a)}orb`, 'Bin', 'Mine', 'Receipts', 'Work', `${cp(0x1f5d1)} Old`, `Drafts${cp(0xa0)}`, 'drafts ',
];
const PARENTS = ['INBOX', 'Inbox', 'Archive', 'Work', 'Folders', '[Gmail]', `Entw${cp(0xfc)}rfe`, 'Sent Messages', 'Drafts'];
const FLAGS = ['\\Sent', '\\Drafts', '\\Trash', '\\Junk', '\\Archive', '\\Noselect', '\\NonExistent', '\\HasChildren', '\\HasNoChildren', '\\All', '\\Flagged', '\\Important'];
const KEYWORDS = ['inbox', 'sent', 'drafts', 'trash', 'junk', 'archive'];

type Rand = () => number;
const pick = <T>(r: Rand, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;

function recase(r: Rand, s: string): string {
  const k = Math.floor(r() * 5);
  if (k === 0) return s.toUpperCase();
  if (k === 1) return s.toLowerCase();
  if (k === 2) return s.length > 0 ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : s;
  return s;
}

function randomName(r: Rand): string {
  const roll = r();
  if (roll < 0.45) return recase(r, pick(r, STANDARD));
  if (roll < 0.75) return pick(r, FOREIGN);
  const leaf = r() < 0.6 ? recase(r, pick(r, STANDARD)) : pick(r, FOREIGN);
  return `${pick(r, PARENTS)}${r() < 0.8 ? '/' : '.'}${leaf}`;
}

function randomFlags(r: Rand): string[] {
  const out: string[] = [];
  const n = r() < 0.5 ? 0 : 1 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) {
    const f = pick(r, FLAGS);
    out.push(r() < 0.3 ? f.toUpperCase() : r() < 0.3 ? f.toLowerCase() : f);
  }
  return out;
}

interface Case { readonly entries: FolderEntry[]; readonly overrides: Partial<Record<MailboxRole, string>> }

function randomCase(r: Rand): Case {
  const entries: FolderEntry[] = [];
  const seen = new Set<string>();
  const n = 1 + Math.floor(r() * 12);
  for (let i = 0; i < n; i++) {
    const name = randomName(r);
    if (seen.has(name)) continue;
    seen.add(name);
    entries.push({ name, delimiter: name.includes('.') && !name.includes('/') ? '.' : r() < 0.9 ? '/' : null, flags: randomFlags(r) });
  }
  // Sometimes one folder holds two roles by its flags.
  if (r() < 0.2 && entries.length > 0) {
    const e = pick(r, entries);
    const i = entries.indexOf(e);
    entries[i] = { ...e, flags: [...e.flags, pick(r, ['\\Drafts', '\\Sent', '\\Trash']), pick(r, ['\\Trash', '\\Junk', '\\Archive', '\\sent'])] };
  }
  const overrides: Partial<Record<MailboxRole, string>> = {};
  for (const role of MAILBOX_ROLES) {
    if (r() >= 0.15) continue;
    const roll = r();
    overrides[role] = roll < 0.6 && entries.length > 0 ? recase(r, pick(r, entries).name) : roll < 0.8 ? randomName(r) : (overrides.drafts ?? overrides.sent ?? randomName(r));
  }
  // Sometimes two roles are overridden onto the same folder.
  if (r() < 0.1 && entries.length > 0) {
    const target = pick(r, entries).name;
    overrides[pick(r, ['drafts', 'sent', 'trash'] as const)] = target;
    overrides[pick(r, ['inbox', 'trash', 'archive', 'junk'] as const)] = target;
  }
  return { entries, overrides };
}

function candidates(r: Rand, view: FolderView): string[] {
  const out = new Set<string>();
  for (const e of view.entries) {
    out.add(e.name);
    out.add(e.name.toUpperCase());
    out.add(e.name.toLowerCase());
  }
  for (const role of MAILBOX_ROLES) {
    const n = view.roles[role];
    if (n !== null && n !== undefined) out.add(n);
  }
  // What today's resolveFolder answers for keywords and names (as `moveTo` would be resolved).
  for (const input of [...KEYWORDS.map((k) => recase(r, k)), ...view.entries.map((e) => e.name), randomName(r)]) {
    try {
      out.add(resolveFolder(input, view.entries, view.roles, 'moveTo'));
    } catch (e) {
      if (!(e instanceof BridgeError)) throw e;
    }
  }
  for (let i = 0; i < 3; i++) out.add(randomName(r));
  out.add('INBOX');
  return [...out].filter((s) => s.length > 0);
}

// =====================================================================================================================
// The property

const SEEDS = [0x5eed, 0x2026_1113, 0xd4c2];
const CASES_PER_SEED = 8_000;

interface Disagreement { seed: number; index: number; entries: FolderEntry[]; overrides: object; dest: string; test: string; hooks: boolean; today: boolean }

describe('role tests over role and role hints = today\'s tests on the folder name (plan §2.6)', () => {
  it(`agree on ${SEEDS.length * CASES_PER_SEED} seeded folder sets, every candidate destination`, async () => {
    const disagreements: Disagreement[] = [];
    let sets = 0;
    let checks = 0;
    const verdicts = { protected: 0, trash: 0, drafts: 0 };
    for (const seed of SEEDS) {
      const r = prng(seed);
      for (let index = 0; index < CASES_PER_SEED; index++) {
        const c = randomCase(r);
        const roles = resolveRoles(c.entries, c.overrides);
        const view: FolderView = { entries: c.entries, roles, fromCache: false };
        const fake: FakeView = { entries: c.entries, roles };
        sets++;
        for (const dest of candidates(r, view)) {
          const container = containerFromView(fake, dest);
          if (checks % 97 === 0) expect(MailContainerDto.safeParse(container).success).toBe(true);
          const today = await oracleProtected(view, dest);
          const pairs: [string, boolean, boolean][] = [
            ['isProtectedFolder / refuseProtectedDestination', isProtectedFolder(container), today],
            ['the update operation\'s refuseProtectedDestination / today\'s', opRefuses(container), today],
            ['isTrashFolder / isTrashDestination', isTrashFolder(container), await isTrashDestination({ folders: async () => view }, dest)],
            ['isTrashFolder / isTrashIn', isTrashFolder(container), isTrashIn(view, dest)],
            ['isDraftsFolder / isDraftsIn', isDraftsFolder(container), isDraftsIn(view, dest)],
          ];
          checks++;
          if (pairs[0]![2]) verdicts.protected++;
          if (pairs[2]![2]) verdicts.trash++;
          if (pairs[4]![2]) verdicts.drafts++;
          for (const [test, hooks, today] of pairs) {
            if (hooks !== today && disagreements.length < 20) {
              disagreements.push({ seed, index, entries: c.entries, overrides: c.overrides, dest, test, hooks, today });
            }
          }
        }
      }
    }
    expect(disagreements).toEqual([]);
    expect(sets).toBe(SEEDS.length * CASES_PER_SEED);
    // The space is not degenerate: each verdict occurs often both ways.
    expect(verdicts.protected).toBeGreaterThan(checks / 20);
    expect(verdicts.trash).toBeGreaterThan(checks / 20);
    expect(verdicts.drafts).toBeGreaterThan(checks / 20);
    expect(checks - verdicts.protected).toBeGreaterThan(checks / 5);
    expect(checks).toBeGreaterThan(400_000);
  }, 120_000);

  it('the cases the plan names: a \\Sent folder that is not the role folder; "sent messages" while another folder holds the role', async () => {
    const entries: FolderEntry[] = [
      { name: 'INBOX', delimiter: '/', flags: [] }, { name: 'Sent Messages', delimiter: '/', flags: ['\\Sent'] },
      { name: 'Gesendet', delimiter: '/', flags: ['\\Sent'] }, { name: 'sent messages', delimiter: '/', flags: [] },
      { name: 'Papierkorb', delimiter: '/', flags: ['\\TRASH'] },
    ];
    const roles = resolveRoles(entries, { sent: 'Gesendet' });
    const view: FolderView = { entries, roles, fromCache: false };
    for (const dest of ['Sent Messages', 'Gesendet', 'sent messages', 'Papierkorb', 'INBOX']) {
      const c = containerFromView({ entries, roles }, dest);
      expect([dest, isProtectedFolder(c)]).toEqual([dest, await oracleProtected(view, dest)]);
      expect([dest, isTrashFolder(c)]).toEqual([dest, isTrashIn(view, dest)]);
    }
    expect(containerFromView({ entries, roles }, 'Sent Messages')).toMatchObject({ role: null, roleHints: ['sent'] });
    expect(containerFromView({ entries, roles }, 'sent messages')).toMatchObject({ role: null, roleHints: ['sent'] });
  });

  it('without the hints the role alone would miss them (why the hints are mandatory)', () => {
    const entries: FolderEntry[] = [{ name: 'INBOX', delimiter: '/', flags: [] }, { name: 'Brouillons', delimiter: '/', flags: ['\\Drafts'] }, { name: 'Mine', delimiter: '/', flags: [] }];
    const roles = resolveRoles(entries, { drafts: 'Mine' });
    const c = containerFromView({ entries, roles }, 'Brouillons');
    expect(c.role).toBeNull();
    expect(isProtectedFolder(c)).toBe(true);
    expect(isProtectedFolder({ role: c.role, roleHints: [] })).toBe(false);
  });
});
