// Bundles the co-signer into one self-contained script: the Lit Action template.
// A per-Safe action is this template with one line of configuration in front (see stamp()).
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

mkdirSync('dist', { recursive: true });
await build({
  entryPoints: ['src/action/main.ts'],
  bundle: true,
  format: 'iife',
  globalName: '__cosigner',
  platform: 'browser',
  target: 'es2022',
  minify: true,
  legalComments: 'none',
  charset: 'ascii',
  outfile: 'dist/action.template.js',
  footer: { js: 'async function main(params) { return __cosigner.run(__COSIGNER_CONFIG__, params); }' },
});
const code = readFileSync('dist/action.template.js');
const sha256 = createHash('sha256').update(code).digest('hex');
writeFileSync('dist/action.template.json', JSON.stringify({ sha256, bytes: code.length }, null, 2) + '\n');
console.log(`dist/action.template.js  ${code.length} bytes  sha256 ${sha256}`);
