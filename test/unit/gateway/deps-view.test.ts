// The tool layer (src/gateway/tools.ts; createServices in src/services/registry.ts before D6b) wraps `deps.egress` in the
// observe-mode decorator through a lazy Proxy view of `deps` whose `get` trap returns the WRAPPED egress (D4c-0; review
// C-N2 "deps view" pin). A Proxy `get` trap may not return another value for a target property that is a
// non-configurable, non-writable data property (the engine throws a TypeError), so the view works only while
// `deps.egress` is configurable or writable. This file pins:
//  - the deps object the app builds (src/app.ts makeDeps) satisfies that: the tool layer builds every enabled group;
//  - exactly what breaks it: freezing deps (or making `egress` both non-writable and non-configurable) makes every group
//    whose constructor reads `deps.egress` (calendar, contacts) unavailable; sealing, preventing extensions, or making
//    `egress` only non-writable or only non-configurable does not.
// D6b stage 1: the groups are built through `legacyServices` (what `ToolCall.legacyService` serves) over the per-call
// view; the assertions are the ones pinned against createServices before the move.
import { describe, expect, it } from 'vitest';
import { env as runtimeEnv } from 'cloudflare:workers';
import { makeDeps } from '../../../src/app';
import { parseConfig } from '../../../src/core/config';
import type { AppDeps } from '../../../src/core/context';
import type { Env } from '../../../src/core/env';
import { legacyServices } from '../../../src/gateway/tools';
import { captureLogger, TEST_VARS, testScope, testServiceContext } from '../../fakes/test-deps';

function appDeps(): AppDeps {
  const { OAUTH_KV, STATE, RL_MCP, RL_AUTH } = runtimeEnv as Env;
  const env = { OAUTH_KV, STATE, RL_MCP, RL_AUTH, ...TEST_VARS } as Env;
  return makeDeps(env, parseConfig(env), captureLogger().log);
}

/** Builds the service groups over the per-call view of `deps` and reports which exist and which constructor failures were logged. */
function build(deps: AppDeps): { groups: Record<string, boolean>; failures: string[] } {
  const cap = captureLogger();
  const s = legacyServices({ deps, scope: testScope(), nonce: 'deps-view' }, { sctx: testServiceContext(cap.log) });
  const groups = { mail: s.mail !== null, calendar: s.calendar !== null, contacts: s.contacts !== null };
  const failures = cap.records().filter((l) => l.event === 'internal_error').map((l) => `${String(l.reason)} ${String(l.errName)}`);
  return { groups, failures };
}

describe('the lazy deps view of the tool layer', () => {
  it('works on the deps object exactly as the app builds it (extensible; egress a writable, configurable data property)', () => {
    const deps = appDeps();
    expect(Object.isExtensible(deps)).toBe(true);
    expect(Object.isFrozen(deps)).toBe(false);
    const d = Object.getOwnPropertyDescriptor(deps, 'egress');
    expect(d).toMatchObject({ writable: true, configurable: true, enumerable: true });
    expect(build(deps)).toEqual({ groups: { mail: true, calendar: true, contacts: true }, failures: [] });
  });

  it('freezing deps breaks it: every group whose constructor reads deps.egress becomes unavailable (a TypeError from the Proxy invariant)', () => {
    expect(build(Object.freeze({ ...appDeps() }))).toEqual({
      groups: { mail: true, calendar: false, contacts: false },
      failures: ['service_unavailable_calendar TypeError', 'service_unavailable_contacts TypeError'],
    });
    const pinned = { ...appDeps() };
    Object.defineProperty(pinned, 'egress', { writable: false, configurable: false });
    expect(build(pinned).groups).toEqual({ mail: true, calendar: false, contacts: false });
  });

  it('what it does NOT require: sealing, preventing extensions, or egress only non-writable or only non-configurable', () => {
    const sealed = Object.seal({ ...appDeps() });
    const closed = Object.preventExtensions({ ...appDeps() });
    const readOnly = { ...appDeps() };
    Object.defineProperty(readOnly, 'egress', { writable: false });
    const fixed = { ...appDeps() };
    Object.defineProperty(fixed, 'egress', { configurable: false });
    for (const deps of [sealed, closed, readOnly, fixed]) {
      expect(build(deps)).toEqual({ groups: { mail: true, calendar: true, contacts: true }, failures: [] });
    }
  });
});
