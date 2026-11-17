// SEC-102, the end-to-end clause (GATEWAY-DESIGN §7.6; P4c plan §2 item 20): once accounts are DECLARED, a
// MAILBOX_OVERRIDES variable still in the environment keeps protecting the folders it names. The loader folds the legacy
// overrides into the icloud mail binding (when the binding sets none); since P4c the mail session reads its overrides
// (and its logins) from that binding, so a move into the folder the override marks as the Sent or Drafts role must still
// be refused by the REAL mail service: before any quota or write, with a gate_refused{protected_folder}.
// The declared config is injected with the gated test hook (__setGatewayConfigForTest); the login user in the IMAP
// transcript is the DECLARED one, which differs from the Config's, so the session demonstrably runs on the binding.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { __setGatewayConfigForTest, getGatewayConfigFor } from '../../../src/config/load';
import type { Env } from '../../../src/core/env';
import { encodeMessageId } from '../../../src/core/ids';
import type { FolderEntry } from '../../../src/protocols/imap/folders';
import { createIcloudMailEntry as createMailService, PROTECTED_FOLDER_HINT } from '../../../src/categories/mail/entry';
import { smallMessage } from '../../fixtures/mail/service/originals';
import {
  caught, expectLeasesReleased, fetchSummaries, harness, ICLOUD_FOLDERS, imapCommands, imapLogin, logout, move, MOVE_CAPS, open,
  pinUuid, primeFolders, Tags, UV, type Harness,
} from './helpers';

const DECLARED_USER = 'declared-login@icloud.com';

/** A declared config: the icloud account with a mail binding that sets no mailbox overrides of its own. */
const DECLARED = Object.freeze({
  version: 1,
  tags: { personal: {} },
  accounts: [{
    id: 'icloud', label: 'iCloud', tags: ['personal'], address: 'owner@icloud.com',
    auth: { kind: 'password', username: DECLARED_USER, secret: 'APPLE_APP_PASSWORD' },
    services: { mail: { connector: 'icloud-mail', ops: { read: true, write: true } } },
  }],
});

const id = (uid: number, mailbox = 'INBOX', uv = UV): string => encodeMessageId(mailbox, uv, uid);

beforeEach(() => {
  pinUuid();
  __setGatewayConfigForTest(DECLARED);
});
afterEach(() => {
  __setGatewayConfigForTest(null);
  vi.restoreAllMocks();
});

async function declaredHarness(scripts: Parameters<typeof harness>[0], env: Partial<Env>, folders: readonly FolderEntry[]): Promise<Harness> {
  const h = await harness(scripts, { env, cachedFolders: false });
  await primeFolders(h.state, folders);
  return h;
}

const CASES = [
  ['an override marking a folder as Sent', 'sent', 'Outbox Archive'],
  ['an override marking a folder as Drafts', 'drafts', 'Brouillons perso'],
] as const;

describe('SEC-102: a legacy MAILBOX_OVERRIDES keeps refusing moves into Sent/Drafts once accounts are declared', () => {
  it.each(CASES)('%s: the declared binding carries it and the real mail service refuses the move', async (_label, role, folder) => {
    const env = { MAILBOX_OVERRIDES: JSON.stringify({ [role]: folder }) };
    const folders = [...ICLOUD_FOLDERS, { name: folder, delimiter: '/', flags: [] }];
    // Login with the DECLARED username (the Config's IMAP user is owner@icloud.com), then straight to LOGOUT.
    const h = await declaredHarness([[...imapLogin(MOVE_CAPS, DECLARED_USER), ...logout('a2')]], env, folders);

    // The model: declared, the legacy overrides applied to the icloud mail binding, the Config's login differs.
    const m = getGatewayConfigFor(h.env, h.cfg);
    expect(m.mode).toBe('declared');
    expect(m.legacy?.mailboxOverrides).toEqual({ overrides: { [role]: folder }, invalid: false, applied: true });
    expect(m.accounts[0]!.services.mail!.settings.mailboxOverrides).toEqual({ [role]: folder });
    expect(m.accounts[0]!.services.mail!.username).toBe(DECLARED_USER);
    expect(h.cfg.mail!.imapUser).not.toBe(DECLARED_USER);

    const e = await caught(createMailService(h.deps, h.sctx).update({ ids: [id(5)], moveTo: folder, markRead: true }));
    expect(e).toMatchObject({ code: 'gate_refused', detail: { reason: 'protected_folder', field: 'moveTo', hint: PROTECTED_FOLDER_HINT } });
    h.connector.assertDone();
    // Refused before any write or quota: only the login and the logout went upstream.
    expect(imapCommands(h, 0).filter((l) => !/^a\d+ (LOGOUT|AUTHENTICATE)\b/.test(l))).toEqual([]);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(0);
    expect(h.records().some((r) => r.event === 'gate' && r.reason === 'protected_folder')).toBe(true);
    expectLeasesReleased(h);
  });

  it.each(CASES)('control, %s absent: the same move into that folder goes through (the refusal above is the override\'s)', async (_label, _role, folder) => {
    const folders = [...ICLOUD_FOLDERS, { name: folder, delimiter: '/', flags: [] }];
    const t = new Tags();
    const h = await declaredHarness([[
      ...imapLogin(MOVE_CAPS, DECLARED_USER), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
      ...move(t.next(), [5], folder, { uv: 300, dest: [23] }), ...logout(t.next()),
    ]], {}, folders);
    expect(getGatewayConfigFor(h.env, h.cfg).legacy?.mailboxOverrides).toBeNull();
    const r = await createMailService(h.deps, h.sctx).update({ ids: [id(5)], moveTo: folder });
    expect(r.results.map((x) => x.newId)).toEqual([id(23, folder, 300)]);
    h.connector.assertDone();
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(1);
    expectLeasesReleased(h);
  });
});
