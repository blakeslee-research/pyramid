// Drift guard for the frozen D2 fixture. test/fixtures/bridge-state-d2.ts is a frozen copy of the D2 Durable Object, but at
// runtime it imports the LIVE src/core/crypto, errors and limits modules. They are byte-identical to their D2 versions
// (commit b73d3e8) today; if one of them changes, the fixture silently stops being "the D2 code" and the rollback
// rehearsal (test/unit/state/rollback-d3.test.ts, test:rehearsal) stops proving what it claims. This suite pins each
// module's exact length and SHA-256 (of the file text as the bundler reads it, with no filesystem access).
//
// To re-pin after a deliberate change: FIRST vendor frozen copies of the old modules next to the fixture and point the
// fixture at them; only then update the pins (git show b73d3e8:src/core/<name>.ts | wc -c ; … | sha256sum).
import { describe, expect, it } from 'vitest';

declare global {
  interface ImportMeta {
    glob(pattern: string, options: { query: '?raw'; import: 'default'; eager: true }): Record<string, string>;
  }
}

const RAW = import.meta.glob('/src/core/{crypto,errors,limits}.ts', { query: '?raw', import: 'default', eager: true });

/** The pinned D2 content of each module the fixture imports at runtime: [exact UTF-8 length, SHA-256 hex]. */
const PINS: Record<string, { bytes: number; sha256: string; anchor: string }> = {
  '/src/core/crypto.ts': { bytes: 3637, sha256: '2938e15652e87d3a89756388fab42aa4574144f18676cf2eaf68a46198699224', anchor: 'export function b64urlEncode' },
  '/src/core/errors.ts': { bytes: 4328, sha256: '2f0f5a04c72e78cb5e5ccd08af27d1594b1dceebb42e60bbf580271484cc3388', anchor: 'ERROR_MESSAGES' },
  '/src/core/limits.ts': { bytes: 1859, sha256: 'd952165218db3b536fa348b480ecc38a3ad517c3f3e2d3e1872253f1b1854d6b', anchor: 'maxBackupChars' },
};

const MESSAGE = (path: string): string =>
  `${path}: these modules changed since D2; vendor frozen copies for the D2 fixture before relying on the rollback rehearsal`;

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

describe('frozen D2 fixture: the live modules it imports are unchanged since D2', () => {
  it('loads exactly the three modules the fixture imports', () => {
    expect(Object.keys(RAW).sort()).toEqual(Object.keys(PINS).sort());
  });

  for (const [path, pin] of Object.entries(PINS)) {
    it(`${path} matches its D2 content`, async () => {
      const text = RAW[path];
      expect(text, MESSAGE(path)).toBeTypeOf('string');
      expect(text!, MESSAGE(path)).toContain(pin.anchor);
      expect(new TextEncoder().encode(text!).byteLength, MESSAGE(path)).toBe(pin.bytes);
      expect(await sha256Hex(text!), MESSAGE(path)).toBe(pin.sha256);
    });
  }
});
