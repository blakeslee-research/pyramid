// The canonical JSON form of the settings document and its byte length (Run 2). Pure, no imports: src/settings/doc.ts
// re-exports both, and src/settings/tools-doc.ts uses them without importing doc.ts (doc.ts imports tools-doc.ts at load,
// so the reverse edge would be a load-order cycle).

function canon(v: unknown, depth: number): string {
  if (depth > 64) throw new RangeError('canonicalJson: too deep');
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') return Number.isFinite(v) ? JSON.stringify(v) : 'null';
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${Array.from(v as unknown[], (x) => (x === undefined || typeof x === 'function' ? 'null' : canon(x, depth + 1))).join(',')}]`;
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).filter((k) => o[k] !== undefined && typeof o[k] !== 'function').sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canon(o[k], depth + 1)}`).join(',')}}`;
  }
  return 'null';
}

/** Sorted keys (code-unit order), no whitespace; `undefined` members are dropped, as JSON.stringify does. */
export function canonicalJson(v: unknown): string {
  return canon(v, 0);
}

/** UTF-8 byte length of `s`. */
export function utf8Bytes(s: string): number {
  return new TextEncoder().encode(s).length;
}
