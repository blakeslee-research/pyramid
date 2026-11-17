// An idempotent replay of a `remove` call (owner decisions 43-46), through the REAL tool path: the MCP handler, the
// idempotency layer (withIdempotency, keyed `mail_update:<key>`), the real MailService and the real egress over the scripted
// iCloud IMAP transcript, with the FakeState behind all of it.
//
// The point: `remove` reads the owner's setting (Archive or Trash) at call time, and the owner may flip it on the owner page
// at any moment. A client that retries a call with the SAME idempotency key (a lost response, a timeout) must get the stored
// first result back, not a second move to a different folder, and the replay must not even look at the setting. A NEW call
// (a new key) after the flip follows the setting.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { __setEntriesForTest } from '../../../src/gateway/tools';
import { encodeMessageId } from '../../../src/core/ids';
import { createIcloudMailEntry as createMailService } from '../../../src/categories/mail/entry';
import { createFakeEntries } from '../../fakes/fake-entries';
import { callTool, CLIENT_ID, enveloped, resetSeam, v2Of, type Harness as McpHarness } from '../mcp/helpers';
import {
  copyMove, expectLeasesReleased, fetchSummaries, harness, imapCommands, imapLogin, logout, open, pinUuid, Tags, UV, TRASH_UV, type Harness,
} from './helpers';
import { smallMessage } from '../../fixtures/mail/service/originals';

beforeEach(() => {
  pinUuid();
});
afterEach(() => {
  resetSeam();
  vi.restoreAllMocks();
});

const id = (uid: number): string => encodeMessageId('INBOX', UV, uid);
// D6b: through the tool, ids are second-format (the client's) and a write names its account; the state keeps today's forms.
const v2 = (uid: number): string => v2Of(id(uid));

/** The mail harness (scripted IMAP, FakeState, real egress) wrapped as the MCP-layer harness, with the REAL MailService behind the tools. */
function toolHarness(h: Harness): McpHarness {
  h.state.oauthClientId = CLIENT_ID;
  h.scope.control = {
    killSwitch: false, circuit: { open: false, consecutiveFailures: 0, openedAt: null }, oauthClientId: CLIENT_ID,
    hasCredentials: true, connectArmedUntil: null,
  };
  __setEntriesForTest((deps, sctx) => ({ mail: createMailService(deps, sctx), calendar: null, contacts: null, m365: null, gmail: null }));
  return { ...h, fake: createFakeEntries(), bodies: [] };
}

describe('mail_update remove: an idempotent replay returns the stored first result', () => {
  it('replay after the owner flips Archive to Trash: still archived, no mail operation, the setting is not read again; a new call goes to Trash', async () => {
    const t = new Tags();
    const u = new Tags();
    const h = await harness([
      // Call 1 (key A): INBOX uid 5 is copied to Archive (UID COPY, \Deleted, UID EXPUNGE), the iCloud way.
      [...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
        ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next())],
      // Call 3 (key B, after the flip): INBOX uid 7 is copied to Deleted Messages. A replay would need a third connection; none is scripted.
      [...imapLogin(), ...open(u.next(), 'SELECT', 'INBOX'), ...fetchSummaries(u.next(), [{ uid: 7, raw: smallMessage(7) }]),
        ...copyMove(u, [7], 'Deleted Messages', { uv: TRASH_UV, dest: [40] }), ...logout(u.next())],
    ]);
    const th = toolHarness(h);
    const keyA = 'remove-key-aaaa-0001';
    const argsA = { account: 'icloud', ids: [v2(5)], remove: true, idempotencyKey: keyA };

    // 1. First call: the default (Archive).
    const first = enveloped(await callTool(th, 'mail_update', argsA));
    expect(first.result.removeTo).toBe('archive');
    expect(first.result.results).toEqual([{ id: v2(5), ok: true, newId: v2Of(encodeMessageId('Archive', 300, 21)), error: null, removal: 'archived' }]);
    expect(first.result.outcome).toMatch(/Archive/);
    expect(h.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(h.connector.calls).toHaveLength(1);
    expect(imapCommands(h, 0).filter((l) => / UID COPY /.test(l)).map((l) => l.replace(/^a\d+ /, ''))).toEqual(['UID COPY 5 Archive']);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(1);
    expect([...h.state.idem.keys()]).toEqual([`mail_update:${keyA}`]);

    // 2. The owner flips the stored preference to Trash (the owner page's action; here, the state it writes).
    await h.state.setMailRemoveDefault('trash');
    expect(h.state.mailRemoveTo).toBe('trash');
    const callsBeforeReplay = h.state.calls.length;
    const quotaBefore = h.state.quotaUsed('mail-updates', 'utc-day');
    const auditBefore = h.state.audit.length;

    // 3. Replay with the same key and the same input: the stored first result (still archived), nothing else.
    const replay = enveloped(await callTool(th, 'mail_update', argsA));
    expect(replay.result).toEqual(first.result);
    expect(replay.result.removeTo).toBe('archive');
    expect(replay.result.outcome).toBe(first.result.outcome);
    expect(replay.nonce).not.toBe(first.nonce);
    // No mail operation: no new connection, no new IMAP command, no quota consumed, no lease taken.
    expect(h.connector.calls).toHaveLength(1);
    expect(h.egressCalls.filter((c) => c.kind === 'tcp')).toHaveLength(1);
    expect(h.state.quotaUsed('mail-updates', 'utc-day')).toBe(quotaBefore);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(0);
    // The setting is NOT read again (the fake state records every call), and nothing mail-shaped touched the state either:
    // the replay used it for the idempotency record (and the audit line) only.
    const during = h.state.calls.slice(callsBeforeReplay).map((c) => c.method);
    expect(during).not.toContain('getMailRemoveDefault');
    expect(during).not.toContain('setMailRemoveDefault');
    expect(during.filter((m) => /quota|lease|cache|circuit|folders/i.test(m))).toEqual([]);
    expect(during).toContain('idemBegin');
    expect(h.state.callCount('getMailRemoveDefault')).toBe(1);
    expect(h.state.audit.length).toBe(auditBefore + 1);
    expect(h.state.audit.at(-1)).toMatchObject({ tool: 'mail_update', outcome: 'ok', decision: 'remove:archive' });

    // 4. A NEW call after the flip (a new key) follows the setting: Deleted Messages, labelled trashed, one trash move counted.
    const second = enveloped(await callTool(th, 'mail_update', { account: 'icloud', ids: [v2(7)], remove: true, idempotencyKey: 'remove-key-bbbb-0002' }));
    expect(second.result.removeTo).toBe('trash');
    expect(second.result.results).toEqual([{ id: v2(7), ok: true, newId: v2Of(encodeMessageId('Deleted Messages', TRASH_UV, 40)), error: null, removal: 'trashed' }]);
    expect(second.result.outcome).toMatch(/Trash/);
    expect(h.state.callCount('getMailRemoveDefault')).toBe(2);
    expect(h.state.quotaUsed('mail-trash', 'utc-day')).toBe(1);
    expect(h.connector.calls).toHaveLength(2);
    expect(imapCommands(h, 1).filter((l) => / UID COPY /.test(l)).map((l) => l.replace(/^a\d+ /, ''))).toEqual(['UID COPY 7 "Deleted Messages"']);
    expect([...h.state.idem.keys()].sort()).toEqual([`mail_update:${keyA}`, 'mail_update:remove-key-bbbb-0002']);

    // 5. Replaying the FIRST key once more, now that the stored preference and the last move both say Trash, is still the first result.
    const again = enveloped(await callTool(th, 'mail_update', argsA));
    expect(again.result).toEqual(first.result);
    expect(h.connector.calls).toHaveLength(2);
    expect(h.state.callCount('getMailRemoveDefault')).toBe(2);
    h.connector.assertDone();
    expectLeasesReleased(h);
  });

  it('the same key with a different input is refused (invalid_input, field idempotencyKey) and moves nothing, whatever the setting says', async () => {
    const t = new Tags();
    const h = await harness([
      [...imapLogin(), ...open(t.next(), 'SELECT', 'INBOX'), ...fetchSummaries(t.next(), [{ uid: 5, raw: smallMessage(5) }]),
        ...copyMove(t, [5], 'Archive', { uv: 300, dest: [21] }), ...logout(t.next())],
    ]);
    const th = toolHarness(h);
    const key = 'remove-key-cccc-0003';
    enveloped(await callTool(th, 'mail_update', { account: 'icloud', ids: [v2(5)], remove: true, idempotencyKey: key }));
    await h.state.setMailRemoveDefault('trash');
    const before = h.state.calls.length;
    const res = await callTool(th, 'mail_update', { account: 'icloud', ids: [v2(6)], remove: true, idempotencyKey: key });
    expect(res.isError).toBe(true);
    expect(JSON.parse(res.content[0]!.text).error).toMatchObject({ code: 'invalid_input', field: 'idempotencyKey' });
    expect(h.state.calls.slice(before).map((c) => c.method)).not.toContain('getMailRemoveDefault');
    expect(h.connector.calls).toHaveLength(1);
    h.connector.assertDone();
  });
});
