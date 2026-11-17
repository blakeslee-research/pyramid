// Test kit (GATEWAY-CONTRACTS C§15): which conformance suite each category's connectors run. Test code.
//
// A category owns its conformance cases (src/categories/<id>/conformance.ts: the executable form of its connector
// contracts), but they are test material, so the category MODULE does not carry them: the module is on the Worker's live
// path (the registry's CATEGORIES table), and nothing reachable from the entry module may import a suite (pinned by
// test/unit/categories/mail/module.test.ts). The kit joins the two here, by category id.
//
// The table's type has one key per category of CATEGORIES (src/gateway/registry.ts), each typed with that module's
// connector interface, so a category added to the registry without a suite fails to compile; test/unit/kit/
// conformance.test.ts checks the same at run time, and that each suite's `category` is its key.
import { calendarConformance } from '../../src/categories/calendar/conformance';
import { contactsConformance } from '../../src/categories/contacts/conformance';
import { mailConformance } from '../../src/categories/mail/conformance';
import type { ConformanceSuite, ConnectorOfModule } from '../../src/gateway/contract';
import type { CATEGORIES } from '../../src/gateway/registry';

/** A category that has a module in the registry (and so a suite here). */
export type SuiteCategory = keyof typeof CATEGORIES;

/** Category id → its conformance suite, over that category's connector interface. */
export const CONFORMANCE_SUITES: { readonly [C in SuiteCategory]: ConformanceSuite<ConnectorOfModule<(typeof CATEGORIES)[C]>> } = Object.freeze({
  mail: mailConformance,
  calendar: calendarConformance,
  contacts: contactsConformance,
});
