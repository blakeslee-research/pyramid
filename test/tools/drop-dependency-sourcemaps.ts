// Keeps the unit pool's per-file module payload under workerd's WebSocket message limit.
//
// The Cloudflare vitest plugin sends each test file's whole module graph (every transformed module, with the inline
// source map vitest appends) to the workerd test worker in ONE WebSocket message. workerd refuses a message over 32 MiB
// (1009, "Message is too large") and the worker dies with "Worker exited unexpectedly during started state". Files that
// import test/security/scan-lib (which pulls in all of src/) were at 28-33 MiB, so as src/ grew, a few files per run
// crossed the limit, taking every file running at that moment with them (the 2026-11-17 `pnpm deploy:checked` failure).
//
// About two thirds of the payload was source maps, and most of those belonged to dependency bundles (ical.js, the MCP
// SDK, the OAuth provider, zod, pkijs), whose maps are several times the size of their code and which no test reads.
// This plugin marks every module under node_modules as having no map. Maps for src/ and test/ stay, so stack traces in
// our own code are unchanged. test/unit/tools/drop-dependency-sourcemaps.test.ts pins the behaviour.
import type { Plugin } from 'vitest/config';

/** True for a module id inside a node_modules directory (also the optimizer's cache under node_modules/.vite). */
export function isDependencyId(id: string): boolean {
  return id.replace(/\\/g, '/').includes('/node_modules/');
}

export function dropDependencySourcemaps(): Plugin {
  return {
    name: 'pyramid:drop-dependency-sourcemaps',
    enforce: 'post',
    transform(code, id) {
      if (!isDependencyId(id)) return null;
      // An empty `mappings` is vite's "this module has no source map" signal; the SSR transform keeps it that way.
      return { code, map: { mappings: '' } };
    },
  };
}
