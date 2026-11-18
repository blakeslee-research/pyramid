// Every inspector name a real connector declaration uses (a route's `inspect`, a snapshot's `parse`) is a name the
// production inspector registry holds (GATEWAY-CONTRACTS C§5; C§23.6: this test "ties every inspector name
// in a real declaration to the registry"). A route that names an unregistered inspector is refused at request time (fail
// closed), so a missing registration would refuse every calendar write: this test finds it before a deploy does.
//
// The declarations are read through the registry module (CONNECTOR_DECLS), so a connector added there is covered without
// editing this file. No name is pending any more: `vcard-contact`, which the CardDAV declarations name, shipped with D4c-contacts
// (the PENDING list below is empty and must stay so: a name may be listed there only until its inspector is registered).
// S2: the REST mail write routes name the six inspectors of src/gateway/inspectors/rest-mail.ts, registered with them.
import { describe, expect, it } from 'vitest';
import { icsParticipantsInspector } from '../../../src/categories/calendar/inspect';
import { vcardContactInspector } from '../../../src/categories/contacts/inspect';
import type { ConnectorManifestDecl, RouteSpec } from '../../../src/gateway/contract';
import { createInspectorRegistry, INSPECTORS } from '../../../src/gateway/inspect';
import { REST_MAIL_INSPECTOR_IDS, REST_MAIL_INSPECTORS } from '../../../src/gateway/inspectors/rest-mail';
import { CONNECTOR_DECLS } from '../../../src/gateway/registry';

/** Names a declaration uses before their inspector ships, with the step that ships it. Nothing else may be here. */
const PENDING: Readonly<Record<string, string>> = {};

interface Use { connector: string; route: string; name: string; via: 'inspect' | 'snapshot.parse' }

function usesOf(decls: Readonly<Record<string, ConnectorManifestDecl>>): Use[] {
  const out: Use[] = [];
  for (const [connector, decl] of Object.entries(decls)) {
    const http = (decl.egress as { readonly http?: readonly { readonly routes: readonly RouteSpec[] }[] }).http ?? [];
    for (const ep of http) {
      for (const r of ep.routes) {
        if (typeof r.inspect === 'string') out.push({ connector, route: r.name, name: r.inspect, via: 'inspect' });
        const parse = r.snapshot?.parse;
        if (typeof parse === 'string') out.push({ connector, route: r.name, name: parse, via: 'snapshot.parse' });
      }
    }
  }
  return out;
}

const USES = usesOf(CONNECTOR_DECLS as unknown as Readonly<Record<string, ConnectorManifestDecl>>);

describe('inspector names in real connector declarations', () => {
  it('the declarations name inspectors at all (the walk is not vacuous), and the calendar routes name ics-participants', () => {
    expect(USES.length).toBeGreaterThan(0);
    const calendar = USES.filter((u) => u.connector === 'caldav' || u.connector === 'icloud-calendar')
      .map((u) => `${u.connector} ${u.route} ${u.via} ${u.name}`).sort();
    expect(calendar).toEqual([
      'caldav event-create inspect ics-participants', 'caldav event-get snapshot.parse ics-participants', 'caldav event-put inspect ics-participants',
      'icloud-calendar event-create inspect ics-participants', 'icloud-calendar event-get snapshot.parse ics-participants',
      'icloud-calendar event-put inspect ics-participants',
    ]);
  });

  it('every name used is registered in the production registry INSPECTORS, except the pinned pending ones', () => {
    const registered = new Set(INSPECTORS.ids);
    const missing = USES.filter((u) => !registered.has(u.name) && !(u.name in PENDING)).map((u) => `${u.connector}/${u.route} ${u.via} ${u.name}`);
    expect(missing).toEqual([]);
  });

  it('a pending name is really still unregistered and really still used (so the list cannot rot)', () => {
    const registered = new Set(INSPECTORS.ids);
    for (const name of Object.keys(PENDING)) {
      expect(registered.has(name), `${name} is registered now: remove it from PENDING`).toBe(false);
      expect(USES.some((u) => u.name === name), `${name} is no longer used: remove it from PENDING`).toBe(true);
    }
  });

  it('the calendar, contacts and REST mail inspector exports alone satisfy every name in use (a registry built from them here)', () => {
    const local = new Set(createInspectorRegistry([icsParticipantsInspector, vcardContactInspector, ...REST_MAIL_INSPECTORS]).ids);
    const names = new Set(USES.filter((u) => !(u.name in PENDING)).map((u) => u.name));
    for (const n of names) expect(local.has(n), n).toBe(true);
    expect([...names].sort()).toEqual([
      'gmail-draft-create', 'gmail-empty-body', 'gmail-modify', 'graph-draft-mime', 'graph-flags-patch', 'graph-move', 'ics-participants', 'vcard-contact',
    ]);
  });

  it('S2: each REST mail write route names its inspector, and every REST mail inspector is used by exactly the routes listed', () => {
    const mail = USES.filter((u) => u.connector === 'graph-mail' || u.connector === 'gmail-mail').map((u) => `${u.connector} ${u.route} ${u.via} ${u.name}`).sort();
    expect(mail).toEqual([
      'gmail-mail draft-create inspect gmail-draft-create', 'gmail-mail message-modify inspect gmail-modify', 'gmail-mail message-trash inspect gmail-empty-body',
      'graph-mail draft-create inspect graph-draft-mime', 'graph-mail message-flags inspect graph-flags-patch', 'graph-mail message-move inspect graph-move',
    ]);
    expect([...REST_MAIL_INSPECTOR_IDS].sort()).toEqual([...new Set(USES.filter((u) => u.name.startsWith('g')).map((u) => u.name))].sort());
    for (const id of REST_MAIL_INSPECTOR_IDS) expect(INSPECTORS.ids, id).toContain(id);
  });
});
