// Freezes the current action build as a release. Released files are never edited or deleted: a
// Safe's co-signer key is derived from the exact bytes of the release it enrolled with.
//   npm run release:action
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

execFileSync('npx', ['tsx', 'scripts/build-action.ts'], { stdio: 'inherit' });
const code = readFileSync('dist/action.template.js');
const sha256 = createHash('sha256').update(code).digest('hex');
mkdirSync('action/releases', { recursive: true });
const path = `action/releases/${sha256}.js`;
if (existsSync(path)) console.log(`release ${sha256} already exists`);
else writeFileSync(path, code);
writeFileSync('action/current.json', JSON.stringify({ sha256, bytes: code.length }, null, 2) + '\n');
console.log(`current release: ${sha256}`);
