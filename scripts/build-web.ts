// Bundles the dashboard and the public pages into dist/web.
import { build } from 'esbuild';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

mkdirSync('dist/web', { recursive: true });
await build({
  entryPoints: { app: 'web/app.ts', site: 'web/site.ts' },
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: 'es2022',
  minify: true,
  legalComments: 'none',
  outdir: 'dist/web',
});
for (const f of ['app.html', 'style.css', 'site.css', 'favicon.svg']) copyFileSync(`web/${f}`, `dist/web/${f}`);

// The public pages share a header and a footer.
const part = (name: string) => readFileSync(`web/site/_${name}.html`, 'utf8');
for (const page of ['home', 'scan', 'pricing']) {
  const html = readFileSync(`web/site/${page}.html`, 'utf8').replace('<!--header-->', part('header')).replace('<!--footer-->', part('footer'));
  if (html.includes('<!--')) throw new Error(`${page}.html has a placeholder that was not filled`);
  writeFileSync(`dist/web/${page}.html`, html);
}
console.log('built dist/web');
