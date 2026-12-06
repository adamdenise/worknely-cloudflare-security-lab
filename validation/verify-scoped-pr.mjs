// Stage 06.10.5.7.3.2.5 — candidate preflight; no live access.
import {readFileSync,readdirSync,lstatSync} from 'node:fs';
import {join,dirname,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const baseline='c4641af10893080ba9521d8ef1787c5d7b659f5b';
const repo='adamdenise/worknely-cloudflare-security-lab';
const branch='security/scoped-transport-offline-validation';
const pins=Object.freeze({
  ".github/workflows/cloudflare-lock-offline.yml": "ef2bf659d2dd0b1ecc8d1063ee2458dd23307241d4005eb46995966bed751a6e",
  ".github/workflows/scoped-transport-offline-pr.yml": "eb22d133f9b4050457756a8d40ce410e0a83675330ceca0722c6b0939cb05c71",
  "README.md": "5906d3801e58f27020e363ecbb6067a84439e41d7dc1231cfa81cbd0fdd05037",
  "security/contract.mjs": "535216f9ac37e04ade5876a265571c002ce1fa7bf8443464b1df2aeceaf7cd76",
  "security/integrity-manifest.json": "79d98fe156c0f8ae299ecf3f0c2bb478ab0c1c62bdd93faef30c28cb8a84f70c",
  "security/offline-deployment-model.mjs": "7d23b02877ba9825efe83f1194d45b98a6db000dd15e2ca6523faa468b18afa1",
  "security/security-lock-worker.mjs": "96e4c3f4156e036e2681223f369758a3170993905cee412cc4172ddaa0492f50",
  "security/verify-dispatch.mjs": "324041125e8f86da5df5342740d09cc5c334db76765f34463c50754afd1abb82",
  "security/verify-integrity.mjs": "cd14a59e080af1484658d167617d5263dc4983f0e20ec2d347d480db0db92b78",
  "tests/cf-security.test.mjs": "edeb4407fd6b1babb9036b3b1dc5537c57a87ad372ba80c997cd83570164ec23",
  "validation/scoped-transport-v1/README.md": "85cb2d4e0479771c3c13da179ff744c62308472089768a5dbf405158b8792652",
  "validation/scoped-transport-v1/baseline/.github/workflows/cloudflare-lock-offline.yml": "ef2bf659d2dd0b1ecc8d1063ee2458dd23307241d4005eb46995966bed751a6e",
  "validation/scoped-transport-v1/baseline/README.md": "5906d3801e58f27020e363ecbb6067a84439e41d7dc1231cfa81cbd0fdd05037",
  "validation/scoped-transport-v1/baseline/security/contract.mjs": "535216f9ac37e04ade5876a265571c002ce1fa7bf8443464b1df2aeceaf7cd76",
  "validation/scoped-transport-v1/baseline/security/integrity-manifest.json": "79d98fe156c0f8ae299ecf3f0c2bb478ab0c1c62bdd93faef30c28cb8a84f70c",
  "validation/scoped-transport-v1/baseline/security/offline-deployment-model.mjs": "7d23b02877ba9825efe83f1194d45b98a6db000dd15e2ca6523faa468b18afa1",
  "validation/scoped-transport-v1/baseline/security/security-lock-worker.mjs": "96e4c3f4156e036e2681223f369758a3170993905cee412cc4172ddaa0492f50",
  "validation/scoped-transport-v1/baseline/security/verify-dispatch.mjs": "324041125e8f86da5df5342740d09cc5c334db76765f34463c50754afd1abb82",
  "validation/scoped-transport-v1/baseline/security/verify-integrity.mjs": "cd14a59e080af1484658d167617d5263dc4983f0e20ec2d347d480db0db92b78",
  "validation/scoped-transport-v1/baseline/tests/cf-security.test.mjs": "edeb4407fd6b1babb9036b3b1dc5537c57a87ad372ba80c997cd83570164ec23",
  "validation/scoped-transport-v1/manifest.json": "79a975efa26208827035369663f86cdba19782de2df804e874692771ee32b131",
  "validation/scoped-transport-v1/transport/scoped-transport.mjs": "7008d777b8bcb80755475af1cd609fafd8f56c902f3c412873dbb7d2a381ad20",
  "validation/scoped-transport-v1/transport/scoped-transport.test.mjs": "99f88c386d1dc3e032e889af87c5217da1beb78ac8cf434c9bbf7a3baaa0f4fb",
  "validation/scoped-transport-v1/verify-package.mjs": "f4b22fbaeead3fcca718993902c7fab7dbb1ef17b97269ffd23d97aa1f2525b0"
});
const own='validation/verify-scoped-pr.mjs';
const fail=()=>{throw new Error('SCOPED_PR_PREFLIGHT_DENIED')};
const demand=x=>{if(!x)fail()};
const git=(...args)=>execFileSync('git',args,{cwd:root,encoding:'utf8'}).trim();
const sha=b=>createHash('sha256').update(b).digest('hex');
function walk(dir,prefix=''){let paths=[];for(const e of readdirSync(dir,{withFileTypes:true})){if(!prefix&&e.name==='.git'&&e.isDirectory())continue;const p=join(dir,e.name);demand(!lstatSync(p).isSymbolicLink());if(e.isDirectory())paths.push(...walk(p,prefix+e.name+'/'));else{demand(e.isFile());paths.push(prefix+e.name)}}return paths.sort()}
try{
 demand(Number(process.versions.node.split('.')[0])>=22);
 const mode=process.argv[2];demand(mode==='--ci'||mode==='--local-rehearsal');
 if(mode==='--ci'){
  const e=process.env;demand(e.GITHUB_EVENT_NAME==='pull_request'&&e.GITHUB_REPOSITORY===repo&&e.GITHUB_RUN_ATTEMPT==='1');
  const event=JSON.parse(readFileSync(e.GITHUB_EVENT_PATH,'utf8')),p=event.pull_request;
  demand(['opened','reopened','synchronize'].includes(event.action)&&p?.head?.repo?.full_name===repo&&p.head.ref===branch&&p.base?.repo?.full_name===repo&&p.base.ref==='main'&&p.base.sha===baseline);
  demand(/^[0-9a-f]{40}$/.test(p.head.sha)&&git('rev-parse','HEAD')===p.head.sha);
  demand(git('rev-list','--parents','-n','1','HEAD')===p.head.sha+' '+baseline);
  demand(git('status','--porcelain','--untracked-files=all')==='');
  const tree=git('ls-tree','-r','HEAD').split('\n');
  demand(tree.length===25&&tree.every(x=>x.startsWith('100644 blob ')));
 }
 const paths=[...Object.keys(pins),own].sort();
 demand(JSON.stringify(walk(root))===JSON.stringify(paths));
 for(const [p,h] of Object.entries(pins))demand(sha(readFileSync(join(root,p)))===h);
 // The nine root baseline files must also match the exact nested copies.
 const original=Object.keys(pins).filter(p=>!p.startsWith('validation/')&&p!=='.github/workflows/scoped-transport-offline-pr.yml');
 demand(original.length===9&&original.every(p=>readFileSync(join(root,p)).equals(readFileSync(join(root,'validation/scoped-transport-v1/baseline',p)))));
 console.log(JSON.stringify({status:'PASS',mode,baseline,files:paths.length,originalFiles:original.length,pinnedFiles:Object.keys(pins).length,liveAuthorization:false}));
}catch{console.error('SCOPED_PR_PREFLIGHT_DENIED');process.exitCode=1;}
