// The forms of the Settings page and of the iCloud settings (S5b), and the strict reader of the restore's multipart forms.
import { describe, expect, it } from 'vitest';
import {
  ADDRESS_NEEDED_REASON, ALIASES_MANY_REASON, CONNECTIONS_REASON, FOLDER_REASON, FORM_REASON, SETTINGS_PAGE_PATH, ZONE_REASON,
  isSettingsFormName, parseSettingsForm, readRestoreForm, type SettingsFormResult,
} from '../../../src/auth/settings-form';

const ICLOUD = '/owner/account?id=icloud';

function parse(edit: string, fields: Record<string, string> = {}): SettingsFormResult {
  const r = parseSettingsForm(edit, (n) => (Object.hasOwn(fields, n) ? fields[n]! : ''));
  if (r === null) throw new Error(`not a settings form: ${edit}`);
  return r;
}

function good(edit: string, fields: Record<string, string> = {}): Extract<SettingsFormResult, { ok: true }> {
  const r = parse(edit, fields);
  if (!r.ok) throw new Error(r.reasons.join(' '));
  return r;
}

const reasons = (edit: string, fields: Record<string, string> = {}): string[] => {
  const r = parse(edit, fields);
  return r.ok ? [] : r.reasons;
};

describe('parseSettingsForm', () => {
  it('knows its own forms only', () => {
    expect(parseSettingsForm('icloud-switches', () => '')).toBeNull();
    expect(parseSettingsForm('restore', () => '')).toBeNull();
    expect(isSettingsFormName('restore')).toBe(false);
    expect(isSettingsFormName('basics-copy')).toBe(true);
  });

  it('normalizes the identity, and stores a name equal to the address as the address', () => {
    const r = good('basics-icloud', {
      address: ' Me@iCloud.com ', mailUser: 'me@icloud.com', calendarUser: 'Cal@Example.com', aliases: 'a@example.org, A@example.org;b@example.org',
    });
    expect(r.edit).toEqual({
      kind: 'basics.icloud',
      identity: { address: 'me@icloud.com', mailUser: null, calendarUser: 'cal@example.com', aliases: ['a@example.org', 'b@example.org'] },
    });
    expect(r.fields).toEqual({ edit: 'basics-icloud', address: 'me@icloud.com', mailUser: '', calendarUser: 'cal@example.com', aliases: 'a@example.org b@example.org' });
    expect(r.back).toBe(ICLOUD);
    // The confirm form posts the normalized fields again and gets the same edit.
    expect(good('basics-icloud', r.fields).edit).toEqual(r.edit);
  });

  it('keeps a mail sign-in name without a domain', () => {
    expect(good('basics-icloud', { address: 'me@icloud.com', mailUser: 'me.name' }).edit)
      .toMatchObject({ identity: { mailUser: 'me.name' } });
  });

  it('refuses an identity without an address, or with too many further ones', () => {
    expect(reasons('basics-icloud', {})).toEqual([ADDRESS_NEEDED_REASON]);
    const six = Array.from({ length: 6 }, (_, i) => `a${i}@example.org`).join(' ');
    expect(reasons('basics-icloud', { address: 'me@icloud.com', aliases: six })).toEqual([ALIASES_MANY_REASON]);
    expect(reasons('basics-icloud', { address: 'me@icloud.com', calendarUser: 'nobody' })).toHaveLength(1);
  });

  it('keeps folder names exactly, leaves empty ones out, and saves an all-empty form as no override', () => {
    expect(good('basics-folders', { 'folder.sent': 'Sent Messages ', 'folder.junk': '' }).edit)
      .toEqual({ kind: 'basics.folders', folders: { sent: 'Sent Messages ' } });
    expect(good('basics-folders').edit).toEqual({ kind: 'basics.folders', folders: {} });
    expect(reasons('basics-folders', { 'folder.trash': 'a\nb' })).toEqual([FOLDER_REASON]);
    expect(reasons('basics-folders', { 'folder.trash': 'x'.repeat(201) })).toEqual([FOLDER_REASON]);
  });

  it('reads the connections, the time zone and a switch', () => {
    expect(good('basics-connections', { connections: '3' }).edit).toEqual({ kind: 'basics.connections', connections: 3 });
    for (const v of ['', '0', '4', '2.0']) expect(reasons('basics-connections', { connections: v })).toEqual([CONNECTIONS_REASON]);
    const zone = good('basics-timezone', { timeZone: ' Europe/Berlin ' });
    expect([zone.edit, zone.back]).toEqual([{ kind: 'basics.timeZone', timeZone: 'Europe/Berlin' }, SETTINGS_PAGE_PATH]);
    expect(reasons('basics-timezone', {})).toEqual([ZONE_REASON]);
    expect(good('basics-switch', { switch: 'mail.send', on: '0' }).edit).toEqual({ kind: 'basics.switch', name: 'mail.send', on: false });
    expect(good('basics-switch', { switch: 'mail.send', on: '1' }).edit).toEqual({ kind: 'basics.switch', name: 'mail.send', on: true });
    for (const f of [{ switch: 'mail.delete', on: '1' }, { switch: '__proto__', on: '1' }, { switch: 'mail.send', on: '' }]) {
      expect(reasons('basics-switch', f)).toEqual([FORM_REASON]);
    }
  });

  it('gives one value back to the config file', () => {
    expect(good('basics-file', { part: 'icloud' }).edit).toEqual({ kind: 'basics.icloud', identity: null });
    expect(good('basics-file', { part: 'folders' }).edit).toEqual({ kind: 'basics.folders', folders: null });
    expect(good('basics-file', { part: 'connections' }).edit).toEqual({ kind: 'basics.connections', connections: null });
    expect(good('basics-file', { part: 'timeZone' }).edit).toEqual({ kind: 'basics.timeZone', timeZone: null });
    expect(good('basics-file', { part: 'contacts.write' }).edit).toEqual({ kind: 'basics.switch', name: 'contacts.write', on: null });
    expect(reasons('basics-file', { part: 'everything' })).toEqual([FORM_REASON]);
    expect(good('basics-copy').edit).toEqual({ kind: 'basics.copy' });
  });
});

describe('readRestoreForm', () => {
  async function read(fill: (f: FormData) => void): ReturnType<typeof readRestoreForm> {
    const form = new FormData();
    fill(form);
    const res = new Response(form);
    return readRestoreForm(new Uint8Array(await res.arrayBuffer()), res.headers.get('Content-Type')!);
  }

  it('reads an uploaded file strictly, and a posted field as text', async () => {
    const up = await read((f) => { f.append('csrf', 'c'); f.append('file', new Blob(['{"a":"é"}']), 's.json'); });
    expect(up.ok && [up.uploaded, up.badText, up.params.get('file'), up.params.get('csrf')]).toEqual([true, false, '{"a":"é"}', 'c']);
    const field = await read((f) => { f.append('file', '{}'); });
    expect(field.ok && [field.uploaded, field.params.get('file')]).toEqual([false, '{}']);
  });

  it('says that a file is not UTF-8 and keeps none of it', async () => {
    const r = await read((f) => { f.append('file', new Blob([new Uint8Array([0x7b, 0xff, 0xfe, 0x7d])]), 's.json'); });
    expect(r.ok && [r.badText, r.params.get('file')]).toEqual([true, null]);
  });

  it('refuses an unknown field, a field sent twice, a file anywhere else, and a body that is no form', async () => {
    expect((await read((f) => { f.append('hostile', 'x'); })).ok).toBe(false);
    expect((await read((f) => { f.append('file', 'a'); f.append('file', 'b'); })).ok).toBe(false);
    expect((await read((f) => { f.append('csrf', new Blob(['x']), 'x'); })).ok).toBe(false);
    expect((await readRestoreForm(new TextEncoder().encode('nothing'), 'multipart/form-data; boundary=zz')).ok).toBe(false);
  });
});
