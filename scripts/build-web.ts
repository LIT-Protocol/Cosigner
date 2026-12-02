// Bundles the dashboard into dist/web.
import { build } from 'esbuild';
import { copyFileSync, mkdirSync } from 'node:fs';

mkdirSync('dist/web', { recursive: true });
await build({
  entryPoints: ['web/app.ts'],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: 'es2022',
  minify: true,
  legalComments: 'none',
  outfile: 'dist/web/app.js',
});
for (const f of ['index.html', 'style.css', 'favicon.svg']) copyFileSync(`web/${f}`, `dist/web/${f}`);
console.log('built dist/web');
