// The unit pool's per-file module payload must stay under workerd's 32 MiB WebSocket message limit, so dependency modules
// ship without source maps (test/tools/drop-dependency-sourcemaps.ts). Our own code keeps its maps.
import { describe, expect, it } from 'vitest';
import { dropDependencySourcemaps, isDependencyId } from '../../tools/drop-dependency-sourcemaps';

type TransformFn = (this: unknown, code: string, id: string) => { code: string; map: { mappings: string } } | null;
const transform = dropDependencySourcemaps().transform as unknown as TransformFn;
const run = (id: string): ReturnType<TransformFn> => transform.call({}, 'export const x = 1;', id);

describe('dropDependencySourcemaps', () => {
  it('runs after the other plugins, so it sees the final code', () => {
    expect(dropDependencySourcemaps().enforce).toBe('post');
  });

  it.each([
    '/repo/node_modules/ical.js/dist/ical.js',
    '/repo/node_modules/.pnpm/zod@4.0.0/node_modules/zod/index.js',
    '/repo/node_modules/.vite/deps_ssr/zod.js',
    'C:\\repo\\node_modules\\zod\\index.js',
  ])('marks the dependency module %s as having no map, leaving its code unchanged', (id) => {
    expect(isDependencyId(id)).toBe(true);
    expect(run(id)).toEqual({ code: 'export const x = 1;', map: { mappings: '' } });
  });

  it.each([
    '/repo/src/gateway/routes.ts',
    '/repo/test/security/scan-lib.ts',
    '/repo/test/unit/tools/drop-dependency-sourcemaps.test.ts',
    '/repo/src/node_modules_like/x.ts',
    '/repo/src/connectors/imap/index.ts?raw',
  ])('leaves our own module %s alone (it keeps its map, so stack traces stay accurate)', (id) => {
    expect(isDependencyId(id)).toBe(false);
    expect(run(id)).toBeNull();
  });

  it('with src: true also drops the maps of the project\'s src/ modules, and of no other module of ours', () => {
    const plugin = dropDependencySourcemaps({ src: true });
    (plugin.configResolved as unknown as (config: { root: string }) => void)({ root: '/repo' });
    const withSrc = (id: string): ReturnType<TransformFn> => (plugin.transform as unknown as TransformFn).call({}, 'export const x = 1;', id);
    for (const id of ['/repo/src/gateway/routes.ts', '/repo/src/connectors/imap/index.ts?raw', '/repo/node_modules/zod/index.js']) {
      expect(withSrc(id), id).toEqual({ code: 'export const x = 1;', map: { mappings: '' } });
    }
    for (const id of ['/repo/test/security/scan-lib.ts', '/repo/test/unit/src/x.ts', '/other/src/x.ts']) expect(withSrc(id), id).toBeNull();
  });
});
