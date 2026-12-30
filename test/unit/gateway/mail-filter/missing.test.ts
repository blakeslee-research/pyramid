// src/gateway/mail-filter/missing.ts: the table of what a missing message or folder answers, per connector and form. The
// folder rows are compared with the real connectors here, over scripted handles; every row is compared with
// MAIL_MISSING_ANSWERS, which the mail conformance cases compare with each real connector.
import { describe, expect, it } from 'vitest';
import { MAIL_MISSING_ANSWERS, type MailMissingAnswer } from '../../../../src/categories/mail/conformance';
import type { MailContainerRef } from '../../../../src/categories/mail/dto';
import { createImapMail } from '../../../../src/connectors/imap/index';
import { createGraphMail } from '../../../../src/connectors/graph-mail/index';
import { BridgeError } from '../../../../src/core/errors';
import type { ConnectorHandles, HttpRequest, HttpResponse, LocalId } from '../../../../src/gateway/contract';
import { missingContainer, missingFolder, missingMessage } from '../../../../src/gateway/mail-filter/missing';
import type { DescribeMiss, DescribeMode, MailFilterConnectorId, OriginalField } from '../../../../src/gateway/mail-filter/types';
import { packMailboxLocal } from '../../../../src/protocols/imap/local-id';
import { requireRole, resolveFolder, resolveRoles, type FolderEntry } from '../../../../src/protocols/imap/folders';

const CONNECTORS: readonly MailFilterConnectorId[] = ['icloud-mail', 'imap', 'graph-mail', 'gmail-mail'];
const IMAP: readonly MailFilterConnectorId[] = ['icloud-mail', 'imap'];
const shown = (e: BridgeError) => ({ code: e.code, detail: { ...e.detail } });

describe('missingMessage', () => {
  const NOT_FOUND: DescribeMiss = { error: 'not_found' };
  const STALE: DescribeMiss = { error: 'stale_id' };
  const MAILBOX: DescribeMiss = { error: 'not_found', reason: 'mailbox' };
  const answer = (c: MailFilterConnectorId, mode: DescribeMode, field: OriginalField | null, miss: DescribeMiss | null) => shown(missingMessage(c, mode, field, miss));

  it('a withheld message answers what an absent one answers, for every connector and mode', () => {
    for (const c of CONNECTORS) {
      for (const [mode, field] of [['get', null], ['attachment', null], ['update', null], ['original', 'replyToId'], ['original', 'forwardId'], ['thread', 'replyToId']] as const) {
        expect(answer(c, mode, field, null), `${c} ${mode}`).toEqual(answer(c, mode, field, NOT_FOUND));
      }
    }
  });

  it('get and attachment: bare codes; on IMAP a missing mailbox says so', () => {
    for (const mode of ['get', 'attachment'] as const) {
      for (const c of CONNECTORS) {
        expect(answer(c, mode, null, null)).toEqual({ code: 'not_found', detail: {} });
        expect(answer(c, mode, null, STALE)).toEqual({ code: 'stale_id', detail: {} });
      }
      for (const c of IMAP) expect(answer(c, mode, null, MAILBOX)).toEqual({ code: 'not_found', detail: { reason: 'mailbox' } });
    }
  });

  it('an original names only the input field it came from; a thread names replyToId', () => {
    for (const c of CONNECTORS) {
      for (const field of ['replyToId', 'forwardId'] as const) {
        for (const miss of [null, NOT_FOUND, MAILBOX]) expect(answer(c, 'original', field, miss)).toEqual({ code: 'not_found', detail: { field } });
        expect(answer(c, 'original', field, STALE)).toEqual({ code: 'stale_id', detail: { field } });
      }
      expect(answer(c, 'thread', null, null)).toEqual({ code: 'not_found', detail: { field: 'replyToId' } });
    }
  });

  it('an update carries the code alone', () => {
    for (const c of CONNECTORS) for (const miss of [null, NOT_FOUND, MAILBOX]) expect(answer(c, 'update', null, miss)).toEqual({ code: 'not_found', detail: {} });
  });
});

describe('the table equals MAIL_MISSING_ANSWERS, the answers the conformance cases hold every connector to', () => {
  /** An answer as thrown; `input` stands for the input field that named the message or folder. */
  const row = (a: MailMissingAnswer, field: string | null) => ({
    code: a.code, detail: { ...(a.field === undefined ? {} : { field: a.field === 'input' ? field : a.field }), ...(a.reason === undefined ? {} : { reason: a.reason }) },
  });
  const GONE: DescribeMiss = { error: 'not_found', reason: 'mailbox' };
  const STALE: DescribeMiss = { error: 'stale_id' };

  it('has exactly the connectors the filter knows', () => {
    expect(Object.keys(MAIL_MISSING_ANSWERS).sort()).toEqual([...CONNECTORS].sort());
  });

  it.each(CONNECTORS)('%s: messages, every mode and cause', (c) => {
    const t = MAIL_MISSING_ANSWERS[c];
    for (const absent of [null, { error: 'not_found' } as DescribeMiss]) {
      for (const mode of ['get', 'attachment'] as const) expect(shown(missingMessage(c, mode, null, absent)), mode).toEqual(row(t[mode], null));
      for (const field of ['replyToId', 'forwardId'] as const) expect(shown(missingMessage(c, 'original', field, absent))).toEqual(row(t.original, field));
      if (t.thread !== null) expect(shown(missingMessage(c, 'thread', 'replyToId', absent))).toEqual(row(t.thread, 'replyToId'));
      expect(missingMessage(c, 'update', null, absent).code).toBe(t.update);
    }
    for (const [miss, plain, original] of [[GONE, t.mailboxGone, t.mailboxGoneOriginal], [STALE, t.stale, t.staleOriginal]] as const) {
      expect([plain === null, original === null]).toEqual([!IMAP.includes(c), !IMAP.includes(c)]);
      if (plain === null || original === null) continue;
      for (const mode of ['get', 'attachment'] as const) expect(shown(missingMessage(c, mode, null, miss)), mode).toEqual(row(plain, null));
      for (const field of ['replyToId', 'forwardId'] as const) expect(shown(missingMessage(c, 'original', field, miss))).toEqual(row(original, field));
    }
    if (t.updateStale !== null) expect(missingMessage(c, 'update', null, STALE).code).toBe(t.updateStale);
  });

  it.each(CONNECTORS)('%s: folders, every form of reference', (c) => {
    const t = MAIL_MISSING_ANSWERS[c];
    for (const field of ['folder', 'moveTo'] as const) expect(shown(missingFolder(c, { ref: 'Finance', field }))).toEqual(row(t.folderByName, field));
    expect(shown(missingFolder(c, { role: 'archive' }))).toEqual(row(t.folderByRole, null));
    const local = { local: (IMAP.includes(c) ? packMailboxLocal('Finance') : 'id:AAMkAGI2') as LocalId };
    expect(missingContainer(c, local) === null).toBe(t.folderByLocal !== null);
    if (t.folderByLocal !== null) expect(shown(missingFolder(c, local))).toEqual(row(t.folderByLocal, null));
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Folders, against the real connectors

const ENTRIES: readonly FolderEntry[] = [{ name: 'INBOX', delimiter: '/', flags: [] }];

/** The real IMAP connector over a session whose mailbox holds only INBOX. */
function imapConnector() {
  const roles = resolveRoles(ENTRIES, {});
  const session = {
    usable: true, folders: async () => ({ entries: ENTRIES, roles, fromCache: false }), forgetFolders: async () => undefined,
    resolveFolder: async (input: string, field: string) => resolveFolder(input, ENTRIES, roles, field), roleFolder: async (role: Parameters<typeof requireRole>[1]) => requireRole(roles, role),
  };
  return createImapMail({ imap: (_kind: string, run: (s: unknown) => unknown) => run(session) } as unknown as ConnectorHandles<unknown>);
}

/** The real Graph connector over a mailbox with no folder at all. */
function graphConnector() {
  const http = async (r: HttpRequest): Promise<HttpResponse> => (r.route === 'folders'
    ? { status: 200, headers: {}, body: new TextEncoder().encode('{"value":[]}') }
    : { status: 404, headers: {}, body: new Uint8Array(0) }) as unknown as HttpResponse;
  return createGraphMail({ http, log: { event: () => undefined } } as unknown as ConnectorHandles<unknown>);
}

async function refusal(run: Promise<unknown>): Promise<unknown> {
  try {
    return { answered: await run };
  } catch (e) {
    return e instanceof BridgeError ? shown(e) : e;
  }
}

describe('missingFolder and missingContainer answer what the connector answers', () => {
  const refs: readonly MailContainerRef[] = [
    { role: 'archive' }, { role: 'trash' }, { ref: 'Finance', field: 'folder' }, { ref: 'Finance', field: 'moveTo' }, { ref: 'archive', field: 'folder' }, { ref: 'Trash', field: 'moveTo' },
  ];
  it('IMAP: a role, a name, a role word given as a name', async () => {
    for (const ref of refs) for (const c of IMAP) expect(shown(missingFolder(c, ref)), JSON.stringify(ref)).toEqual(await refusal(imapConnector().resolveContainer(ref)));
  });

  it('IMAP: a local id is described from its name', async () => {
    for (const name of ['Finance', 'Finance/Bank', 'Trash', 'Deleted Messages', 'Sent', 'Sent Messages', 'drafts', 'Archive', 'INBOX']) {
      const ref = { local: packMailboxLocal(name) as LocalId };
      const real = await imapConnector().resolveContainer(ref);
      for (const c of IMAP) expect(missingContainer(c, ref), name).toEqual(real);
    }
  });

  it('Graph: a role, a name, a role word given as a name, a local id', async () => {
    for (const ref of [...refs, { local: 'id:AAMkAGI2' as LocalId }]) {
      expect(shown(missingFolder('graph-mail', ref)), JSON.stringify(ref)).toEqual(await refusal(graphConnector().resolveContainer(ref)));
      expect(missingContainer('graph-mail', ref)).toBeNull();
    }
  });

  it('only an IMAP local id has a description', () => {
    for (const ref of refs) expect(missingContainer('imap', ref)).toBeNull();
    expect(missingContainer('gmail-mail', { local: 'Label_1' as LocalId })).toBeNull();
    expect(missingContainer('imap', { local: '!!' as LocalId })).toBeNull();
    expect(shown(missingFolder('gmail-mail', { local: 'Label_1' as LocalId }))).toEqual({ code: 'not_found', detail: {} });
  });
});
