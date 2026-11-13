// Service registry (DESIGN §5.1). A group is null when none of its families is effective, or when its constructor
// throws (then only that group is missing; the others stay available). Constructors do no I/O.
import { createCalendarService } from '../calendar/service';
import { createContactsService } from '../contacts/service';
import type { AppDeps, ServiceContext } from '../core/context';
import { realmIntact } from '../core/intrinsics';
import type { CalendarService, ContactsService, MailService, ReadMailService } from '../core/services';
import { checkedEgress } from '../gateway/checked-egress';
import { createGmailMailService } from '../linked/gmail';
import { createGraphMailService } from '../linked/graph';
import { createMailService } from '../mail/service';

/** `m365` and `gmail`: the linked work mail accounts (DESIGN §14), read-only. */
export type Services = {
  mail: MailService | null; calendar: CalendarService | null; contacts: ContactsService | null;
  m365: ReadMailService | null; gmail: ReadMailService | null;
};

type ServicesFactory = (deps: AppDeps, sctx: ServiceContext) => Services;

let override: ServicesFactory | null = null;

/** Test mode (Vite/Vitest set `import.meta.env.MODE`; the wrangler bundle leaves it undefined). Same check as app.ts. */
function isTestMode(): boolean {
  return (import.meta as { env?: { MODE?: string } }).env?.MODE === 'test';
}

/**
 * Internal hook for app.ts's `__setServicesFactoryForTest` seam. Inert outside test mode (it neither sets nor is
 * read), so a deployed Worker can never have its services replaced. Never call this from anywhere else.
 */
export function __setServicesOverride(f: ServicesFactory | null): void {
  if (!isTestMode()) return;
  override = f;
}

function errName(e: unknown): string {
  return e !== null && typeof e === 'object' && typeof (e as { constructor?: unknown }).constructor === 'function'
    ? (e as { constructor: { name: string } }).constructor.name : typeof e;
}

/**
 * One service group, built independently of the others: a constructor that throws makes only its own group null
 * (its tools are then not listed) and is logged with a reason code and the error's class name only.
 */
function buildGroup<T>(sctx: ServiceContext, group: keyof Services, enabled: boolean, build: () => T): T | null {
  if (!enabled) return null;
  try {
    return build();
  } catch (e) {
    try {
      sctx.log.error('internal_error', { cid: sctx.correlationId, reason: `service_unavailable_${group}`, errName: errName(e) });
    } catch {
      // logging never breaks the other groups
    }
    return null;
  }
}

/** D4c-mail-1: true once this isolate ran the realm observation below (never reset; once per isolate). */
let realmObserved = false;

export function createServices(deps: AppDeps, sctx: ServiceContext): Services {
  if (override !== null && isTestMode()) return override(deps, sctx);
  // D4c-mail-1 realm observation (plan §2.9 item 4; owner decision 2026-11-13: OBSERVE FIRST). Once per isolate, on the
  // first call: is every captured built-in (src/core/intrinsics.ts) still the live one? If not, ONE closed-code error
  // line (`realm_tampered` and the number of changed entries, never a name or value). Nothing is refused, nothing
  // changes. It reads neither `deps` nor the view below, never throws (a failing check or logger is swallowed), and
  // costs a boolean test on every later call.
  if (!realmObserved) {
    realmObserved = true;
    try {
      const r = realmIntact();
      if (!r.intact) sctx.log.error('internal_error', { cid: sctx.correlationId, reason: 'realm_tampered', count: r.changed.length });
    } catch {
      // observation only
    }
  }
  // GATEWAY-P4c D4c-0: every service built here sees the observe-mode checked egress (the request always goes out as
  // today; a request no declared route matches is only logged). See src/gateway/checked-egress.ts. A transparent view of
  // `deps`: every read passes through unchanged, and `egress` is wrapped only when a constructor reads it (inside its
  // group, so a failing read still disables only that group, with the same error); the wrapper is reused per egress.
  // REQUIRES that `deps.egress` is not a non-configurable, non-writable data property: a Proxy `get` trap may not return
  // another value for one (TypeError). The deps object app.ts makeDeps builds is a plain extensible object with a
  // writable, configurable `egress`; freezing deps would make the calendar and contacts groups unavailable.
  // test/unit/gateway/deps-view.test.ts pins both.
  const raw = deps;
  let wrapped: { inner: unknown; outer: unknown } | null = null;
  deps = new Proxy(raw, {
    get(t, p) {
      const v: unknown = Reflect.get(t, p);
      if (p !== 'egress' || v === null || typeof v !== 'object') return v;
      if (wrapped === null || wrapped.inner !== v) {
        let publicHostname = '';
        try { publicHostname = t.cfg.hostname; } catch { /* the observer then applies no public-hostname rule */ }
        wrapped = { inner: v, outer: checkedEgress(v as AppDeps['egress'], { log: sctx.log, publicHostname }) };
      }
      return wrapped.outer;
    },
  });
  const e = deps.cfg.effective;
  return {
    mail: buildGroup(sctx, 'mail', e['mail.read'] || e['mail.write'] || e['mail.send'], () => createMailService(deps, sctx)),
    calendar: buildGroup(sctx, 'calendar', e['calendar.read'] || e['calendar.write'], () => createCalendarService(deps, sctx)),
    contacts: buildGroup(sctx, 'contacts', e['contacts.read'] || e['contacts.write'], () => createContactsService(deps, sctx)),
    m365: buildGroup(sctx, 'm365', e['m365.mail.read'], () => createGraphMailService(deps, sctx)),
    gmail: buildGroup(sctx, 'gmail', e['gmail.mail.read'], () => createGmailMailService(deps, sctx)),
  };
}
