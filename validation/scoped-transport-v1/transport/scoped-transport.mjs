// Stage 06.10.5.7.3.2.4 — Offline transport only. No network adapter exists.
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
const BASELINE = 'c4641af10893080ba9521d8ef1787c5d7b659f5b';
const UPSTREAM = '04e19540259e8b51cb9832c2e01fc4a852bc952a';
const DIGEST = '96e4c3f4156e036e2681223f369758a3170993905cee412cc4172ddaa0492f50';
const NAME = 'worknely-rc4-security-lab';
const ACCOUNT = '0'.repeat(32), WORKER_ID = '1'.repeat(32); // reserved synthetic values only
const ROOT = 'https://api.cloudflare.com/client/v4/accounts/'+ACCOUNT+'/workers/';
const SCRIPT = ROOT+'scripts/'+NAME;
const MODULE = 'worker.mjs', MIME = 'application/javascript+module';
const DATE = '2026-12-06', MAX_RESPONSE = 65536, TTL = 300000;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const hash = b => createHash('sha256').update(b).digest('hex');
const goodId = x => typeof x==='string' && UUID.test(x);
const fail = code => { throw new Error(code); };
const check = (v,code) => { if (!v) fail(code); };
const plain = x => x!==null && typeof x==='object' && !Array.isArray(x) && Object.getPrototypeOf(x)===Object.prototype;
const exact = (x,y) => plain(x) && Object.keys(x).length===Object.keys(y).length && Object.keys(y).every(k=>Object.hasOwn(x,k)&&x[k]===y[k]);
export const CONTRACT = Object.freeze({stage:'06.10.5.7.3.2.4',baseline:BASELINE,upstream:UPSTREAM,repository:'adamdenise/worknely-cloudflare-security-lab',account:ACCOUNT,workerId:WORKER_ID,workerName:NAME,digest:DIGEST,liveAuthorization:false,fixtureIncluded:false,securityLock:'ACTIVE_IN_SOURCE',was:'DEFERRED'});
export function executeLive(){ fail('LIVE_DISABLED'); }
const lock = () => { const b=readFileSync(new URL('../baseline/security/security-lock-worker.mjs',import.meta.url)); check(hash(b)===DIGEST,'LOCK_DIGEST_DENIED'); return b; };
const versionURL = id => {check(goodId(id),'VERSION_ID_DENIED');return ROOT+'workers/'+WORKER_ID+'/versions/'+id+'?include=modules%2Csourcemaps';};
// Internal-only simulated wire. Scripted primitive replies are copied at construction;
// no callback, adapter injection, token, fetch, socket or child process.
function wireRequest(method,url,body) { return new Request(url,{method,body,redirect:'error',credentials:'omit',cache:'no-store',headers:{Accept:'application/json',...(typeof body==='string'?{'Content-Type':'application/json'}:{})}}); }
function parseReply(r){
  check(plain(r)&&r.status===200&&r.redirected===false&&r.contentType==='application/json'&&typeof r.body==='string'&&Buffer.byteLength(r.body)<=MAX_RESPONSE,'RESPONSE_DENIED');
  let body;try{body=JSON.parse(r.body)}catch{fail('RESPONSE_DENIED')}
  check(plain(body)&&body.success===true&&Array.isArray(body.errors)&&body.errors.length===0&&plain(body.result),'RESPONSE_DENIED');return body.result;
}
function versionCheck(r, id){
  check(r.id===id&&r.main_module===MODULE&&r.compatibility_date===DATE&&Array.isArray(r.compatibility_flags)&&r.compatibility_flags.length===0,'VERSION_METADATA_DENIED');
  check(Array.isArray(r.bindings)&&r.bindings.length===0&&r.assets==null&&r.migrations==null&&r.migration_tag==null&&r.placement==null&&r.tail_consumers==null&&r.package_dependencies==null,'VERSION_RESOURCES_DENIED');
  check(Array.isArray(r.modules)&&r.modules.length===1,'VERSION_MODULES_DENIED');
  const m=r.modules[0];check(plain(m)&&m.name===MODULE&&m.content_type===MIME&&typeof m.content_base64==='string'&&m.content_base64.length<=8192,'VERSION_MODULES_DENIED');
  const bytes=Buffer.from(m.content_base64,'base64');check(bytes.toString('base64')===m.content_base64&&hash(bytes)===DIGEST,'VERSION_DIGEST_DENIED');
  // URLs in the beta response do not prove access policies or absence of aliases.
  check(Array.isArray(r.urls)&&r.urls.length===0,'VERSION_URLS_DENIED');
}
function deploymentCheck(r,id){check(goodId(r.id)&&r.strategy==='percentage'&&Array.isArray(r.versions)&&r.versions.length===1&&plain(r.versions[0])&&r.versions[0].version_id===id&&r.versions[0].percentage===100,'DEPLOYMENT_RECEIPT_DENIED');return r.id;}
export function createOfflineSession(options){
  check(plain(options)&&Object.keys(options).every(k=>['target','replies'].includes(k))&&exact(options.target,{account:ACCOUNT,workerId:WORKER_ID,workerName:NAME})&&Array.isArray(options.replies)&&options.replies.length<=8,'TARGET_DENIED');
  const replies=options.replies.map(r=>{check(plain(r)&&Object.keys(r).every(k=>['status','redirected','contentType','body','fault'].includes(k)),'SCRIPT_DENIED');if(r.fault!==undefined){check(r.fault==='timeout'||r.fault==='disconnect','SCRIPT_DENIED');return {fault:r.fault}}check(typeof r.body==='string'&&Buffer.byteLength(r.body)<=MAX_RESPONSE&&Number.isInteger(r.status)&&typeof r.redirected==='boolean'&&typeof r.contentType==='string'&&r.contentType.length<=128,'SCRIPT_DENIED');return {...r}});
  let state='READY', version=null, deployment=null, pending=null, pendingMono=0, requests=0, uploads=0, activations=0, reads=0;
  const sessionId=randomUUID();
  function evidence(){return Object.freeze({schema:'worknely.cf.transport.offline.v1',stage:CONTRACT.stage,baseline:BASELINE,upstream:UPSTREAM,state,requests,uploads,activations,reads,mode:'SIMULATED',liveAuthorization:false,liveDeployment:false,accessLive:'OPEN',safari:'OPEN',nativeShareSettlementVisibility:'OPEN',securityLock:CONTRACT.securityLock,was:CONTRACT.was});}
  function challenge(operation){
    const needed=operation==='UPLOAD_LOCK'?'READY':operation==='ACTIVATE_LOCK'?'VERIFIED':null;
    check(needed&&state===needed&&!pending,'STATE_DENIED');
    const tuple=Object.freeze({sessionId,nonce:randomUUID(),operation,baseline:BASELINE,account:ACCOUNT,workerId:WORKER_ID,workerName:NAME,sha256:DIGEST,version:operation==='UPLOAD_LOCK'?null:version,expiresAt:Date.now()+TTL,mode:'OFFLINE_ONLY'});
    pendingMono=performance.now()+TTL;pending=tuple;return tuple;
  }
  function consume(approval,operation,required,next){
    check(state===required&&pending&&pending.operation===operation,'STATE_DENIED');
    check(exact(approval,{...pending,approved:true})&&Date.now()<=pending.expiresAt&&performance.now()<=pendingMono,'APPROVAL_DENIED');
    const deadline={wall:pending.expiresAt,mono:pendingMono};pending=null;state=next;return deadline; // reserve before the first await; cannot reuse
  }
  async function exchange(req,kind){
    const expected=kind==='upload'?SCRIPT+'/versions':kind==='activate'?SCRIPT+'/deployments':versionURL(version);
    check(req.url===expected&&req.method===(kind==='read'?'GET':'POST')&&req.redirect==='error'&&req.credentials==='omit'&&!req.headers.has('authorization'),'WIRE_DENIED');
    requests++; if(kind==='upload')uploads++; else if(kind==='activate')activations++; else reads++;
    // Serialize and inspect actual Fetch API request bytes without calling fetch.
    if(kind==='upload'){
      const form=await req.formData();check([...form.keys()].join(',')==='metadata,'+MODULE,'WIRE_DENIED');
      const meta=JSON.parse(form.get('metadata'));check(JSON.stringify(meta)===JSON.stringify({main_module:MODULE,bindings:[],compatibility_date:DATE,compatibility_flags:[]}), 'WIRE_DENIED');
      const file=form.get(MODULE);check(file.name===MODULE&&file.type===MIME&&hash(Buffer.from(await file.arrayBuffer()))===DIGEST,'WIRE_DENIED');
    } else if(kind==='activate'){
      const b=await req.json();check(JSON.stringify(b)===JSON.stringify({strategy:'percentage',versions:[{version_id:version,percentage:100}]}),'WIRE_DENIED');
    }
    const r=replies.shift();check(r&&!r.fault,'TRANSPORT_UNCERTAIN');return parseReply(r);
  }
  async function upload(approval){
    consume(approval,'UPLOAD_LOCK','READY','UPLOADING');
    try{const b=lock(),form=new FormData();form.append('metadata',JSON.stringify({main_module:MODULE,bindings:[],compatibility_date:DATE,compatibility_flags:[]}));form.append(MODULE,new Blob([b],{type:MIME}),MODULE);
      const r=await exchange(wireRequest('POST',SCRIPT+'/versions',form),'upload');check(goodId(r.id),'UPLOAD_RECEIPT_DENIED');version=r.id;state='UPLOADED';return Object.freeze({version,mode:'SIMULATED'});
    }catch{state='HOLD_RECONCILIATION';fail('UPLOAD_UNCERTAIN_NO_RETRY')}
  }
  async function verify(){check(state==='UPLOADED','STATE_DENIED');state='VERIFYING';try{versionCheck(await exchange(wireRequest('GET',versionURL(version)),'read'),version);state='VERIFIED';return Object.freeze({version,sha256:DIGEST,mode:'SIMULATED'});}catch{state='HOLD_RECONCILIATION';fail('VERSION_UNVERIFIED_NO_RETRY')}}
  async function activate(approval){
    const deadline=consume(approval,'ACTIVATE_LOCK','VERIFIED','ACTIVATING');
    try{lock();versionCheck(await exchange(wireRequest('GET',versionURL(version)),'read'),version); // fresh readback before POST
      check(Date.now()<=deadline.wall&&performance.now()<=deadline.mono,'APPROVAL_EXPIRED');
      const body=JSON.stringify({strategy:'percentage',versions:[{version_id:version,percentage:100}]});deployment=deploymentCheck(await exchange(wireRequest('POST',SCRIPT+'/deployments',body),'activate'),version);state='MOCK_ACTIVATED';return Object.freeze({deployment,version,mode:'SIMULATED'});
    }catch{state='HOLD_RECONCILIATION';fail('ACTIVATION_UNCERTAIN_NO_RETRY')}
  }
  return Object.freeze({challenge,upload,verify,activate,evidence});
}
