import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, lstatSync, realpathSync } from 'node:fs';
import { resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONTRACT, LOCK_SHA256, UPSTREAM_PINS, demand } from './contract.mjs';
export const ROOT = fileURLToPath(new URL('../', import.meta.url));
export const PATHS = Object.freeze([
  '.github/workflows/cloudflare-lock-offline.yml',
  'README.md',
  'security/contract.mjs',
  'security/offline-deployment-model.mjs',
  'security/security-lock-worker.mjs',
  'security/verify-integrity.mjs',
  'security/verify-dispatch.mjs',
  'tests/cf-security.test.mjs'
]);
export function sha256(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function checkedRead(root, name) {
  demand(PATHS.includes(name) || name === 'security/integrity-manifest.json', 'PATH_DENIED');
  const base = realpathSync(root);
  const path = resolve(base, name);
  demand(path.startsWith(base + sep), 'PATH_ESCAPE');
  for (const part of relative(base, path).split(sep).reduce((a,p)=>[...a,resolve(a.at(-1) || base,p)],[])) {
    demand(!lstatSync(part).isSymbolicLink(), 'SYMLINK_DENIED');
  }
  demand(lstatSync(path).isFile() && realpathSync(path) === path, 'NOT_REGULAR_FILE');
  return readFileSync(path);
}
export function verifyIntegrity(root = ROOT) {
  const m = JSON.parse(checkedRead(root, 'security/integrity-manifest.json'));
  demand(m.schema === 'worknely.cf.offline.integrity.v1' && m.baseline === CONTRACT.baseline && m.stage === CONTRACT.stage && m.liveAuthorization === false && m.fixtureIncluded === false, 'MANIFEST_CONTRACT_DENIED');
  demand(m.upstreamSourcePins && Object.keys(m.upstreamSourcePins).length===3 && Object.entries(UPSTREAM_PINS).every(([k,v])=>m.upstreamSourcePins[k]===v), 'UPSTREAM_PINS_DENIED');
  demand(Array.isArray(m.files) && m.files.length === PATHS.length && new Set(m.files.map(x=>x.path)).size === PATHS.length && PATHS.every(p=>m.files.some(x=>x.path===p)), 'INVENTORY_DENIED');
  const actual = [];
  function walk(dir, prefix='') {
    for (const item of readdirSync(dir,{withFileTypes:true})) {
      const p=prefix+item.name;
      if (!prefix && item.name === '.git' && item.isDirectory()) continue;
      demand(!item.isSymbolicLink(), 'SYMLINK_DENIED');
      if(item.isDirectory()) walk(resolve(dir,item.name),p+'/');
      else { demand(item.isFile(), 'NOT_REGULAR_FILE'); actual.push(p); }
    }
  }
  walk(root);
  demand(actual.length === PATHS.length+1 && actual.every(p=>PATHS.includes(p)||p==='security/integrity-manifest.json'), 'UNEXPECTED_FILE');
  for (const f of m.files) {
    const b = checkedRead(root,f.path);
    demand(Number.isSafeInteger(f.bytes) && b.length===f.bytes && /^[a-f0-9]{64}$/.test(f.sha256) && sha256(b)===f.sha256, 'DIGEST_MISMATCH');
  }
  demand(m.files.find(f=>f.path==='security/security-lock-worker.mjs').sha256===LOCK_SHA256, 'LOCK_PIN_DENIED');
  return Object.freeze({ count: m.files.length, workerSha256: m.files.find(f=>f.path==='security/security-lock-worker.mjs').sha256 });
}
if (process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try { const r=verifyIntegrity(); console.log(JSON.stringify({status:'PASS',files:r.count,workerSha256:r.workerSha256,liveAuthorization:false})); }
  catch { console.error('INTEGRITY_VALIDATION_FAILED'); process.exitCode=1; }
}
