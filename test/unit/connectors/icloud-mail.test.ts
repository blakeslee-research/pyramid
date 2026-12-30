// The iCloud Mail connector (src/connectors/icloud-mail/index.ts): the mail conformance suite (GATEWAY-CONTRACTS C§15,
// src/categories/mail/conformance.ts) over its own manifest, and what makes it the IMAP preset: its declaration is the
// registry's very `icloud-mail` declaration, its code is the generic IMAP connector's, and the registry holds it.
// The differential tests against the old mail service (the frozen test oracle test/oracle/mail-service-head.ts; the
// proof of "no behaviour change") are in ./imap.test.ts: the two connectors run one implementation, and those tests drive
// it through this manifest.
import { describe, expect, it } from 'vitest';
import { icloudMailConnector } from '../../../src/connectors/icloud-mail/index';
import { icloudMail } from '../../../src/connectors/icloud-mail/manifest';
import { imapConnector } from '../../../src/connectors/imap/index';
import { connectorManifest, CONNECTOR_BASES, CONNECTOR_DECLS, CONNECTORS } from '../../../src/gateway/registry';
import { runConformance } from '../../kit/conformance';
import { fakeHandles } from '../../kit/fake-handles';
import { ICLOUD_MAIL_SEED } from '../../../src/categories/mail/conformance';

runConformance(icloudMailConnector, {
  notApplicable: { 'mail.update.stable-ids': 'IMAP UIDs change when a message moves (no mail.ids.stable)' },
});

describe('the icloud-mail preset', () => {
  it('is built over the registry\'s very icloud-mail declaration, and the registry holds this manifest', () => {
    expect(icloudMailConnector.decl).toBe(icloudMail);
    expect(icloudMailConnector.decl).toBe(CONNECTOR_DECLS['icloud-mail']);
    expect(CONNECTORS['icloud-mail']).toBe(icloudMailConnector);
    expect(connectorManifest('icloud-mail')).toBe(icloudMailConnector);
    expect(CONNECTOR_BASES['icloud-mail']).toBe('imap');
    expect(Object.isFrozen(icloudMailConnector)).toBe(true);
  });

  it('runs the generic connector\'s code: the same methods, and the same capability rule', async () => {
    const f = fakeHandles(icloudMailConnector, { mode: 'read', seed: ICLOUD_MAIL_SEED });
    const g = fakeHandles(imapConnector, { mode: 'read', seed: ICLOUD_MAIL_SEED, settings: { imapHost: 'imap.example.com', smtpHost: 'smtp.example.com' } });
    try {
      const a = icloudMailConnector.create(f.handles) as unknown as Record<string, unknown>;
      const b = imapConnector.create(g.handles as never) as unknown as Record<string, unknown>;
      expect(Object.keys(a).sort()).toEqual(Object.keys(b).sort());
      expect(Object.keys(a).sort()).toEqual(['describe', 'fetchMessage', 'listContainers', 'resolveContainer', 'saveDraft', 'saveSentCopy', 'search', 'update']);
      // iCloud: UIDPLUS without MOVE, so moves are available through the COPY fallback; nothing is sent for it.
      const before = f.world.commands().length;
      expect(await icloudMailConnector.capabilities(f.handles)).toEqual([...icloudMail.baseCapabilities, 'mail.update.move']);
      expect(f.world.commands().filter((c) => c.verb !== 'AUTHENTICATE' && c.verb !== 'CAPABILITY').length).toBe(0);
      expect(f.world.commands().length).toBeGreaterThanOrEqual(before);
    } finally {
      await f.end();
      await g.end();
    }
  });
});
