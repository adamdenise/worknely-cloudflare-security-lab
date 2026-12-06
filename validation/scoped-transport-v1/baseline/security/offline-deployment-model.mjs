// Pure offline model. No fetch(), HTTP client, subprocess, secret access or live adapter.
import { CONTRACT, LOCK_SHA256, UUID, demand } from './contract.mjs';
import { sha256 } from './verify-integrity.mjs';
const prefix = 'https://api.cloudflare.com/client/v4/accounts/';
function target(account, worker) {
  demand(account===CONTRACT.simulationAccount && worker===CONTRACT.worker,'TARGET_DENIED');
  return prefix+account+'/workers/scripts/'+worker;
}
export function liveDeployment() { throw new Error('LIVE_DEPLOYMENT_NOT_AUTHORIZED'); }
export function buildUpload({account, worker, bytes, expectedSha256}) {
  demand(bytes instanceof Uint8Array && expectedSha256===LOCK_SHA256 && sha256(bytes)===expectedSha256,'UPLOAD_INTEGRITY_DENIED');
  const url=target(account,worker)+'/versions';
  return Object.freeze({method:'POST',url,metadata:Object.freeze({main_module:'worker.mjs',bindings:Object.freeze([]),compatibility_date:'2026-12-06'}),moduleName:'worker.mjs',moduleType:'application/javascript+module',bodySha256:expectedSha256,live:false});
}
function validResponse(r) { return r && Number.isInteger(r.status) && r.status>=200 && r.status<300 && r.body?.success===true && Array.isArray(r.body.errors) && r.body.errors.length===0; }
export function acceptUpload(r) {
  demand(validResponse(r) && typeof r.body.result?.id==='string' && UUID.test(r.body.result.id),'UPLOAD_RESULT_DENIED');
  return r.body.result.id;
}
export function buildActivation({account,worker,version,approvedVersion,uploadedVersion,approved,workerDigest,verifiedDigest}) {
  demand(approved===true && typeof version==='string' && UUID.test(version) && version===approvedVersion && version===uploadedVersion,'VERSION_APPROVAL_DENIED');
  demand(workerDigest===LOCK_SHA256 && workerDigest===verifiedDigest,'VERSION_DIGEST_DENIED');
  return Object.freeze({method:'POST',url:target(account,worker)+'/deployments',body:Object.freeze({strategy:'percentage',versions:Object.freeze([Object.freeze({version_id:version,percentage:100})])}),live:false});
}
export function acceptActivation(r,expected) {
  const v=r?.body?.result?.versions;
  demand(validResponse(r) && typeof r.body.result?.id==='string' && UUID.test(r.body.result.id) && r.body.result?.strategy==='percentage' && Array.isArray(v)&&v.length===1&&v[0].version_id===expected&&v[0].percentage===100,'ACTIVATION_RESULT_DENIED');
  return Object.freeze({status:'MOCK_ACTIVATION_MATCHED',live:false,version:expected});
}
export function evaluateAccess({anonymousStatus,loginRedirectVerified,accessDenialVerified,unauthorizedIdentityDenied,httpsVerified,authorizedStatus,authorizedBody,previewCoverage,memberScopeVerified}) {
  // Synthetic evidence evaluator only; 302 alone does not prove Access.
  const anonymous=(anonymousStatus===302 && loginRedirectVerified===true)||([401,403].includes(anonymousStatus)&&accessDenialVerified===true);
  const locked=authorizedStatus===403 && authorizedBody==='SECURITY LOCK ACTIVE';
  return Object.freeze({modelPass:anonymous&&locked&&previewCoverage===true&&memberScopeVerified===true&&unauthorizedIdentityDenied===true&&httpsVerified===true,liveEvidence:'OPEN'});
}
export function rollbackPlan() { throw new Error('ROLLBACK_REQUIRES_SEPARATE_AUTHORIZATION'); }
export function sanitizedEvidence({integrity,upload,activation,access}) {
  return Object.freeze({schema:'worknely.cf.offline.evidence.v1',stage:CONTRACT.stage,baseline:CONTRACT.baseline,mode:'OFFLINE_MODEL',integrity:integrity===true,uploadModel:upload===true,activationModel:activation===true,accessModel:access===true,liveDeployment:false,tokenProvisioned:false,accessLive:'OPEN',safari:'OPEN',nativeShareSettlementVisibility:'OPEN',securityLock:CONTRACT.securityLock,was:CONTRACT.was});
}
