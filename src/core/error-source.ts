// Which provider a failed call was for, beside the error and never inside it: the error's own fields stay the closed set of
// errors.ts (SEC-33), and the renderer (src/mcp/render.ts) words its message by this. Absent: iCloud, or no account at all.

/** 'other': a call over accounts of several providers. */
export type ErrorProvider = 'Google' | 'Microsoft' | 'other';

const PROVIDERS = new WeakMap<object, ErrorProvider>();

/** Notes the provider of a thrown error (the newest note counts); anything that is not an object is left alone. */
export function noteErrorProvider(e: unknown, provider: ErrorProvider): void {
  if (typeof e === 'object' && e !== null) PROVIDERS.set(e, provider);
}

export function errorProviderOf(e: unknown): ErrorProvider | null {
  return typeof e === 'object' && e !== null ? PROVIDERS.get(e) ?? null : null;
}
