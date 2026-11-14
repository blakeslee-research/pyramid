// Pins the frozen oracle (test/oracle/mail-service-head.ts) to the bytes of src/mail/service.ts at commit 20dd784, the
// last version of the mail service before it became a facade. The differential tests use the oracle as 'today'; they
// are only as good as this copy is exact. So: strip the oracle's header, undo its relative import specifier change, and
// the sha256 of what is left must be the one written below (computed from `git show 20dd784:src/mail/service.ts` when
// the oracle was frozen). Any edit of the oracle's body fails this file. Also pinned: the change is limited to import
// specifiers, and no file under src/ imports anything under test/ (the oracle is test code, never product code).
import { describe, expect, it } from 'vitest';
import * as oracle from '../../oracle/mail-service-head';
import { importsOf, resolveSpec, SRC_FILES, stripSource } from '../../security/scan-lib';

/** sha256 of `git show 20dd784:src/mail/service.ts` (937 lines, 52,791 bytes). */
const HEAD_SERVICE_SHA256 = '350bddf6b4b52e92c21e675bba2e86c36d3afa2dd02ce56b792736362ea79163';

const ORACLE_RAW = Object.values(import.meta.glob('/test/oracle/mail-service-head.ts', { query: '?raw', import: 'default', eager: true }))[0] as string;
const MARKER = '// ===== end of the oracle header; below: src/mail/service.ts at 20dd784, byte for byte except relative import specifiers =====\n';

/** The oracle without its header: everything after the one end-of-header marker line. */
function body(raw: string): string {
  const at = raw.indexOf(MARKER);
  expect(at).toBeGreaterThan(0);
  expect(raw.indexOf(MARKER, at + 1)).toBe(-1);
  return raw.slice(at + MARKER.length);
}

/** Undoes the specifier change: '../../src/mail/session' → './session', '../../src/X' → '../X'. */
function restore(b: string): string {
  return b.replace(/from '\.\.\/\.\.\/src\/mail\/session'/g, "from './session'").replace(/from '\.\.\/\.\.\/src\//g, "from '../");
}

async function sha256Hex(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

describe('the frozen oracle of the mail service (test/oracle/mail-service-head.ts)', () => {
  it('is src/mail/service.ts at 20dd784, byte for byte, once its header is stripped and its specifiers restored', async () => {
    expect(typeof ORACLE_RAW).toBe('string');
    const restored = restore(body(ORACLE_RAW));
    expect(new TextEncoder().encode(restored).byteLength).toBe(52_791);
    expect(await sha256Hex(restored)).toBe(HEAD_SERVICE_SHA256);
  });

  it('differs from that file only in its 17 relative import specifiers, each re-rooted from src/mail/ to test/oracle/', () => {
    const now = body(ORACLE_RAW).split('\n');
    const then = restore(body(ORACLE_RAW)).split('\n');
    expect(now.length).toBe(then.length);
    const changed: string[] = [];
    for (let i = 0; i < now.length; i++) {
      const a = now[i]!;
      const b = then[i]!;
      if (a === b) continue;
      // Only the specifier of an import statement changed (a one-line import, or the closing line of a multi-line one).
      expect(a, a).toMatch(/^(?:import\b.*|\}) from '\.\.\/\.\.\/src\/[\w/.-]+';$/);
      expect(b, b).toMatch(/^(?:import\b.*|\}) from '\.{1,2}\/[\w/.-]+';$/);
      expect(a.replace(/from '[^']*';$/, '')).toBe(b.replace(/from '[^']*';$/, ''));
      const sa = /from '([^']*)';$/.exec(a)![1]!;
      const sb = /from '([^']*)';$/.exec(b)![1]!;
      expect(sa).toBe(sb.startsWith('./') ? `../../src/mail/${sb.slice(2)}` : `../../src/${sb.slice(3)}`);
      changed.push(sb);
    }
    const relativeImports = [...restore(body(ORACLE_RAW)).matchAll(/ from '(\.{1,2}\/[^']*)';$/gm)].map((m) => m[1]);
    expect(changed).toEqual(relativeImports);
    expect(changed.length).toBe(17);
  });

  it('fails on any edit of its body (the pin is not vacuous)', async () => {
    const b = body(ORACLE_RAW);
    const edits = [
      b.replace('export const LIST_ADDRESSES_MAX = 20;', 'export const LIST_ADDRESSES_MAX = 19;'),
      `${b} `,
      b.replace('\n', '\r\n'),
      b.replace("if (!req.remove) return withImapSession(deps, sctx, 'write'", "if (!req.remove) return withImapSession(deps, sctx, 'read'"),
    ];
    for (const edited of edits) {
      expect(edited).not.toBe(b);
      expect(await sha256Hex(restore(edited))).not.toBe(HEAD_SERVICE_SHA256);
    }
  });

  it('exports today\'s thirteen names, with today\'s values', () => {
    expect(Object.keys(oracle).sort()).toEqual([
      'ATTACHMENTS_LISTED_MAX', 'FOLDERS_LISTED_MAX', 'GET_ADDRESSES_MAX', 'LIST_ADDRESSES_MAX', 'PROTECTED_FOLDER_HINT',
      'REMOVE_ARCHIVE_MISSING_HINT', 'REMOVE_TRASH_MISSING_HINT', 'SENT_CLAIM_TTL_SEC', 'STATUS_MAX', 'TRASH_CAP_HINT', 'TRASH_CAP_REASON',
      'createMailService', 'uncertainSendHint',
    ]);
    expect([oracle.LIST_ADDRESSES_MAX, oracle.GET_ADDRESSES_MAX, oracle.ATTACHMENTS_LISTED_MAX, oracle.FOLDERS_LISTED_MAX, oracle.STATUS_MAX,
      oracle.SENT_CLAIM_TTL_SEC]).toEqual([20, 50, 100, 1000, 200, 604_800]);
    expect(oracle.TRASH_CAP_REASON).toBe('daily_trash_cap');
    expect(typeof oracle.createMailService).toBe('function');
  });

  it('is test code: no file under src/ imports anything under test/', () => {
    const into = (file: string, src: string): string[] => importsOf(stripSource(src).noComments)
      .filter((r) => r.spec.startsWith('.') && resolveSpec(file, r.spec).startsWith('test/'))
      .map((r) => `${file} -> ${r.spec}`);
    // The check sees such an import (not vacuous) ...
    expect(into('src/mail/service.ts', "import { createMailService } from '../../test/oracle/mail-service-head';")).toHaveLength(1);
    expect(into('src/mail/x.ts', "export { createMailService } from '../../test/oracle/mail-service-head';")).toHaveLength(1);
    // ... and no file under src/ has one.
    const found: string[] = [];
    for (const [file, src] of SRC_FILES) found.push(...into(file, src));
    expect(SRC_FILES.size).toBeGreaterThan(100);
    expect(found).toEqual([]);
  });
});
