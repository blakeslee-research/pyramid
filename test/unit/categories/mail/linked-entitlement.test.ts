// D4c-mail-3 amendment A-M11, through the EXPORTED checked connector (src/gateway/call-context.ts checkedMailConnector):
// the two linked providers' malformed-answer reasons (`graph_malformed`, `gmail_malformed`) and every linked hint are
// entitled by DECLARATION. A connector under the Microsoft declaration (graph-mail, auth.provider 'microsoft') may raise
// upstream_unavailable{graph_malformed}; under the Google declaration (gmail-mail) only gmail_malformed; under an IMAP
// declaration neither. A linked hint passes only with its own code and reason, under its own provider. A refused error
// reaches the category as the bare internal error after one `connector_error` line (thrown), or as
// upstream_unavailable{connector_output_invalid} (update's first fatal error, as data).
//
// The data path: `update` is a write-op method, so in a READ call the checked connector refuses it with
// internal{read_session} before the connector runs. Since Run 2 S2 a Google or Microsoft account also has WRITE calls
// (mail_update, mail_draft, mail_send through runRestMailCall) and both connectors implement `update`; the entitlement
// rule is the same function for both paths, so the data path is exercised here with a WRITE call over a fake connector
// that has an `update`, under each declaration (the real connectors' write answers are W3's and the conformance kit's).
import { describe, expect, it } from 'vitest';
import { MAIL_LINKED_ERRORS, type MailConnector } from '../../../../src/categories/mail/dto';
import { MAIL_CONNECTOR_METHODS } from '../../../../src/categories/mail/module';
import { gmailMail } from '../../../../src/connectors/gmail-mail/manifest';
import { graphMail } from '../../../../src/connectors/graph-mail/manifest';
import { imap as imapDecl } from '../../../../src/connectors/imap/manifest';
import { BridgeError } from '../../../../src/core/errors';
import { createLogger } from '../../../../src/core/log';
import { checkedMailConnector } from '../../../../src/gateway/call-context';
import type { ConnectorManifestDecl, LocalId, MailCapability } from '../../../../src/gateway/contract';
import { LINKED_HINTS } from '../../../../src/gateway/kit';
import { createWriteGate } from '../../../../src/gateway/session-scope';

type Provider = 'microsoft' | 'google' | 'imap';
const DECLS: readonly (readonly [Provider, ConnectorManifestDecl])[] = [
  ['microsoft', graphMail as ConnectorManifestDecl], ['google', gmailMail as ConnectorManifestDecl], ['imap', imapDecl as ConnectorManifestDecl],
];
const LOCAL = 'AAMkAGI2THVSAAA=' as LocalId;
type Detail = Readonly<Record<string, unknown>>;

/** A fake connector raising `thrown` from fetchMessage and returning `fatal` as update's first fatal error. */
function fake(thrown: BridgeError, fatal: { code: string; detail: Detail }): MailConnector {
  return {
    listContainers: async () => [],
    resolveContainer: async () => { throw thrown; },
    search: async () => ({ items: [], next: null }),
    fetchMessage: async () => { throw thrown; },
    update: async () => ({ results: [{ local: LOCAL, ok: false, newLocal: null, error: fatal.code }], firstFatal: fatal }) as never,
  } as MailConnector;
}

function checked(decl: ConnectorManifestDecl, connector: MailConnector, kind: 'read' | 'write') {
  const lines: string[] = [];
  const c = checkedMailConnector({
    connector, methods: MAIL_CONNECTOR_METHODS, decl, kind, baseCapabilities: decl.baseCapabilities as readonly MailCapability[],
    coreError: () => undefined, writes: createWriteGate(), log: createLogger((l) => lines.push(l)), correlationId: 'cid-entitled-0001',
    tool: 'mail_get',
  });
  return { conn: c.conn, end: c.end, lines };
}

/** What a thrown connector error becomes under `decl`: the category's error and the call's log lines. */
async function thrownUnder(decl: ConnectorManifestDecl, code: string, detail: Detail): Promise<{ e: BridgeError; lines: string[] }> {
  const raised = new BridgeError(code as never, detail as never);
  const { conn, end, lines } = checked(decl, fake(raised, { code: 'conflict', detail: {} }), 'read');
  try {
    await conn.fetchMessage(LOCAL, { mode: 'get' });
  } catch (e) {
    return { e: e as BridgeError, lines };
  } finally {
    end();
  }
  throw new Error('expected a rejection');
}

/** Whether update's first fatal error (code, detail) passes under `decl` in a write call. */
async function fatalUnder(decl: ConnectorManifestDecl, code: string, detail: Detail): Promise<{ ok: boolean; lines: string[] }> {
  const { conn, end, lines } = checked(decl, fake(new BridgeError('conflict'), { code, detail }), 'write');
  try {
    await conn.update!([LOCAL], { markRead: true });
    return { ok: true, lines };
  } catch (e) {
    expect(e).toBeInstanceOf(BridgeError);
    expect({ code: (e as BridgeError).code, detail: (e as BridgeError).detail }).toEqual({ code: 'upstream_unavailable', detail: { reason: 'connector_output_invalid' } });
    return { ok: false, lines };
  } finally {
    end();
  }
}

/** Asserts the thrown error passed unchanged (code and detail, in order) or became the bare internal error after one line. */
async function expectThrown(provider: Provider, decl: ConnectorManifestDecl, code: string, detail: Detail, accepted: boolean): Promise<void> {
  const { e, lines } = await thrownUnder(decl, code, detail);
  const label = `${provider} ${code} ${JSON.stringify(detail)}`;
  if (accepted) {
    expect(e.code, label).toBe(code);
    expect(JSON.stringify(e.detail), label).toBe(JSON.stringify(detail));
    expect(lines, label).toEqual([]);
  } else {
    expect({ code: e.code, detail: e.detail }, label).toEqual({ code: 'internal', detail: {} });
    expect(lines, label).toHaveLength(1);
    expect(JSON.parse(lines[0]!), label).toMatchObject({ event: 'internal_error', reason: 'connector_error', connector: decl.id, method: 'fetchMessage' });
  }
}

const MALFORMED: Readonly<Record<'graph_malformed' | 'gmail_malformed', Provider>> = { graph_malformed: 'microsoft', gmail_malformed: 'google' };

describe('A-M11: the malformed reasons are entitled by declaration (thrown)', () => {
  for (const [reason, owner] of Object.entries(MALFORMED)) {
    for (const [provider, decl] of DECLS) {
      const accepted = provider === owner;
      it(`upstream_unavailable{${reason}} under the ${provider} declaration (${decl.id}): ${accepted ? 'passes unchanged' : 'refused as the bare internal error'}`, async () => {
        await expectThrown(provider, decl, 'upstream_unavailable', { reason }, accepted);
        // Never with a hint, not even its own provider's.
        for (const hint of LINKED_HINTS) await expectThrown(provider, decl, 'upstream_unavailable', { reason, hint }, false);
        // Never under another code.
        await expectThrown(provider, decl, 'unsupported', { reason }, false);
      });
    }
  }
});

describe('A-M11: the malformed reasons are entitled by declaration (update\'s first fatal error, write call)', () => {
  for (const [reason, owner] of Object.entries(MALFORMED)) {
    for (const [provider, decl] of DECLS) {
      const accepted = provider === owner;
      it(`firstFatal upstream_unavailable{${reason}} under the ${provider} declaration: ${accepted ? 'passes' : 'connector_output_invalid'}`, async () => {
        const r = await fatalUnder(decl, 'upstream_unavailable', { reason });
        expect(r.ok).toBe(accepted);
        if (!accepted) expect(r.lines.map((l) => JSON.parse(l) as Record<string, unknown>)).toEqual([expect.objectContaining({ reason: 'connector_output_invalid', method: 'update' })]);
      });
    }
  }

  it('in a read call the data path never runs: update is refused (internal{read_session}) before the connector is called', async () => {
    let called = false;
    const conn0 = fake(new BridgeError('conflict'), { code: 'upstream_unavailable', detail: { reason: 'graph_malformed' } });
    const spy: MailConnector = { ...conn0, update: async (...a) => { called = true; return conn0.update!(...a); } };
    const { conn, end } = checked(graphMail as ConnectorManifestDecl, spy, 'read');
    await expect(conn.update!([LOCAL], { markRead: true })).rejects.toMatchObject({ code: 'internal', detail: { reason: 'read_session' } });
    expect(called).toBe(false);
    end();
  });
});

describe('A-M11 and the kit\'s statuses: a linked hint passes only with its own code and reason, under its own provider', () => {
  const owners: readonly (readonly ['microsoft' | 'google', ConnectorManifestDecl])[] = [['microsoft', graphMail as ConnectorManifestDecl], ['google', gmailMail as ConnectorManifestDecl]];

  /** True when `provider`'s own entries list this (code, reason): the shared reasons linked_auth and linked_forbidden
   *  are both providers' (each with its own hint); the `<p>_…` reasons are one provider's. */
  const listsPair = (provider: Provider, code: string, reason: string): boolean =>
    provider !== 'imap' && MAIL_LINKED_ERRORS[provider].some((x) => x.code === code && x.reason === reason);

  it('every hinted entry: accepted with its hint only under its provider; without the hint, under each provider that lists its (code, reason)', async () => {
    let hinted = 0;
    for (const [p] of owners) {
      for (const x of MAIL_LINKED_ERRORS[p]) {
        if (x.hint === null) continue;
        hinted++;
        for (const [provider, decl] of DECLS) await expectThrown(provider, decl, x.code, { reason: x.reason, hint: x.hint }, provider === p);
        for (const [provider, decl] of DECLS) await expectThrown(provider, decl, x.code, { reason: x.reason }, listsPair(provider, x.code, x.reason));
      }
    }
    expect(hinted).toBe(8);
    // The provider-named reasons are one provider's alone, even without a hint.
    await expectThrown('google', gmailMail as ConnectorManifestDecl, 'upstream_unavailable', { reason: 'm365_status' }, false);
    await expectThrown('microsoft', graphMail as ConnectorManifestDecl, 'rate_limited', { reason: 'gmail_throttled', retryAfterSec: 7 }, false);
    await expectThrown('microsoft', graphMail as ConnectorManifestDecl, 'rate_limited', { reason: 'm365_throttled', retryAfterSec: 7 }, true);
  });

  it('a hint with a (code, reason) it does not belong to is refused everywhere (the other provider\'s hint included)', async () => {
    const all = [...MAIL_LINKED_ERRORS.microsoft, ...MAIL_LINKED_ERRORS.google].filter((x) => x.hint !== null);
    let probes = 0;
    for (const x of all) {
      for (const y of all) {
        // A pair (x's code and reason, y's hint) that is y's own entry is not a probe.
        if (y.hint === x.hint || (y.code === x.code && y.reason === x.reason)) continue;
        for (const [provider, decl] of DECLS) {
          await expectThrown(provider, decl, x.code, { reason: x.reason, hint: y.hint }, false);
          probes++;
        }
      }
    }
    // 8 hinted entries; for each, 7 other hints minus the one other-provider entry with the same (code, reason) when
    // that pair is shared (linked_auth, linked_forbidden: 4 of the 8 entries).
    expect(probes).toBe((8 * 7 - 4) * 3);
    // The other provider's hint with a shared (code, reason), under each declaration.
    const m365Relink = MAIL_LINKED_ERRORS.microsoft.find((x) => x.reason === 'linked_auth')!.hint!;
    await expectThrown('google', gmailMail as ConnectorManifestDecl, 'upstream_auth_failed', { reason: 'linked_auth', hint: m365Relink }, false);
    await expectThrown('microsoft', graphMail as ConnectorManifestDecl, 'upstream_auth_failed', { reason: 'linked_auth', hint: m365Relink }, true);
    await expectThrown('imap', imapDecl as ConnectorManifestDecl, 'upstream_auth_failed', { reason: 'linked_auth', hint: m365Relink }, false);
    // A malformed reason carrying a hint of its own provider's entries.
    const m365Hint = MAIL_LINKED_ERRORS.microsoft.find((x) => x.code === 'upstream_unavailable' && x.hint !== null)!.hint!;
    await expectThrown('microsoft', graphMail as ConnectorManifestDecl, 'upstream_unavailable', { reason: 'graph_malformed', hint: m365Hint }, false);
  });

  it('the same rule holds for update\'s first fatal error (write call)', async () => {
    const x = MAIL_LINKED_ERRORS.google.find((e) => e.code === 'upstream_unavailable' && e.hint !== null)!;
    const results: Record<string, boolean> = {};
    for (const [provider, decl] of DECLS) results[provider] = (await fatalUnder(decl, x.code, { reason: x.reason, hint: x.hint })).ok;
    expect(results).toEqual({ microsoft: false, google: true, imap: false });
  });
});
