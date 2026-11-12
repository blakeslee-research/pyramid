// P1 changes nothing the live worker computes (GATEWAY-DESIGN §18, P1): parseConfig must return exactly what the D0
// parser (a frozen copy, test/fixtures/config-d0.ts) returned, for every environment: same fields, same values, same
// problem order, Sets equal by content.
import { describe, expect, it } from 'vitest';
import { CONFIG_VARS, DAILY_CAP_SETTINGS, parseConfig } from '../../../src/core/config';
import type { Env } from '../../../src/core/env';
import { parseConfigD0 } from '../../fixtures/config-d0';
import { TEST_PASSWORD } from '../../fakes/test-deps';
import { GMAIL_VARS, M365_VARS, randomEnvs, shippedEnv, standardEnv, STRONG_KEY } from './helpers';

function same(env: Env): void {
  expect(parseConfig(env)).toStrictEqual(parseConfigD0(env));
}

const CAPS = ['CAP_MAIL_READ', 'CAP_MAIL_WRITE', 'CAP_MAIL_SEND', 'CAP_CALENDAR_READ', 'CAP_CALENDAR_WRITE', 'CAP_CONTACTS_READ',
  'CAP_CONTACTS_WRITE', 'CAP_M365_MAIL_READ', 'CAP_GMAIL_MAIL_READ'] as const;

describe('parseConfig equals the D0 parser over a fixed matrix', () => {
  it('the shipped wrangler vars (stubbed bindings, with and without the password)', () => {
    same(shippedEnv());
    same(shippedEnv({ APPLE_APP_PASSWORD: undefined }));
  });

  it('the test suite standard vars', () => {
    same(standardEnv());
  });

  it.each(CAPS)('%s on and off', (cap) => {
    for (const v of ['true', 'false', undefined, 'TRUE', '', ' true', 'true ', ' true ', 'True', 'tru', null, 1, true]) {
      same(standardEnv({ [cap]: v }));
      same(shippedEnv({ [cap]: v }));
    }
  });

  it.each([['absent', undefined], ['empty', ''], ['whitespace', '   '], ['populated', 'a@example.com, b@example.org'],
    ['invalid', 'a@example.com,,bad']] as const)('OUTBOUND_ALLOWLIST %s', (_n, v) => {
    same(standardEnv({ OUTBOUND_ALLOWLIST: v }));
    same(shippedEnv({ OUTBOUND_ALLOWLIST: v }));
  });

  it.each(Object.values(DAILY_CAP_SETTINGS).map((s) => [s.variable, s.max] as const))('%s: absent, empty, valid, max, over, negative, fractional, number', (variable, max) => {
    for (const v of [undefined, '', ' 3 ', String(max), String(max + 1), '-1', '1.5', 7, max + 1, 'x']) same(standardEnv({ [variable]: v }));
  });

  it('M365 and Gmail fully set, partly set, invalid, and without a secret; the linked-token key weak and strong', () => {
    const secrets = { M365_CLIENT_SECRET: 's1', GMAIL_CLIENT_SECRET: 's2' };
    for (const key of [undefined, 'weak', STRONG_KEY]) {
      same(standardEnv({ ...M365_VARS, ...GMAIL_VARS, ...secrets, LINKED_TOKEN_KEY: key }));
      same(standardEnv({ ...M365_VARS, ...GMAIL_VARS, LINKED_TOKEN_KEY: key }));
      same(standardEnv({ M365_MAIL_ADDRESS: 'me@corp.example', GMAIL_CLIENT_ID: GMAIL_VARS.GMAIL_CLIENT_ID, LINKED_TOKEN_KEY: key }));
      same(standardEnv({ ...M365_VARS, M365_TENANT_ID: 'common', ...GMAIL_VARS, GMAIL_CLIENT_ID: 'nope', ...secrets, LINKED_TOKEN_KEY: key }));
      same(standardEnv({ CAP_M365_MAIL_READ: 'true', CAP_GMAIL_MAIL_READ: 'true', LINKED_TOKEN_KEY: key }));
    }
  });

  it('M365 tenant: shared authorities (any case, padded), GUIDs, hostnames and near misses', () => {
    const secrets = { M365_CLIENT_SECRET: 's1', LINKED_TOKEN_KEY: STRONG_KEY };
    for (const tenant of ['common', 'organizations', 'consumers', 'COMMON', ' Consumers ', 'Organizations', 'consumers.example', 'common.com',
      'corp.example', 'CORP.EXAMPLE', ' corp.example ', '00000000-0000-0000-0000-000000000000', 'not a tenant', '', undefined]) {
      same(standardEnv({ ...M365_VARS, M365_TENANT_ID: tenant, ...secrets }));
      same(standardEnv({ M365_MAIL_ADDRESS: M365_VARS.M365_MAIL_ADDRESS, M365_TENANT_ID: tenant, M365_CLIENT_ID: M365_VARS.M365_CLIENT_ID }));
    }
  });

  it('a hostile environment (the core config tests\' one)', () => {
    const hostile = {
      PUBLIC_HOSTNAME: 'EVIL-HOST', MAIL_ADDRESS: 'mail-secret-value', IMAP_USERNAME: 'imap secret', DAV_USERNAME: 'dav-secret',
      OWNER_TIMEZONE: 'tz-secret/x/y/z', OUTBOUND_ALLOWLIST: 'allow-secret', OAUTH_EXTRA_REDIRECT_URI: 'redirect-secret',
      IP_ALLOWLIST_EXTRA: 'ip-secret', MAILBOX_OVERRIDES: '{"x":"mbox-secret"}', CALENDAR_WRITE_SHARED: 'cal-secret',
      SETUP_TOKEN: 'short-setup-secret', APPLE_APP_PASSWORD: TEST_PASSWORD, RL_MCP: undefined, BRIDGE_DISABLED: 'kill-secret',
    };
    same(standardEnv(hostile));
    same({ ...hostile } as unknown as Env);
  });

  it('every CONFIG_VARS entry set to a non-string', () => {
    for (const v of [1, true, {}, null]) same(standardEnv(Object.fromEntries(CONFIG_VARS.map((k) => [k, v]))));
  });
});

describe('parseConfig equals the D0 parser over 2,000 seeded random environments', () => {
  it('holds for every one', () => {
    const envs = randomEnvs(2000);
    let withProblems = 0;
    let withEffective = 0;
    for (const env of envs) {
      const a = parseConfig(env);
      expect(a).toStrictEqual(parseConfigD0(env));
      if (a.problems.length > 0) withProblems++;
      if (Object.values(a.effective).some(Boolean)) withEffective++;
    }
    // Not vacuous: the generator reaches broken environments and working ones.
    expect(withProblems).toBeGreaterThan(100);
    expect(withEffective).toBeGreaterThan(100);
  });
});
