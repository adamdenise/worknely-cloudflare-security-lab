export const CONTRACT = Object.freeze({
  stage: '06.10.5.7.3.2',
  version: '1.0.0',
  baseline: '04e19540259e8b51cb9832c2e01fc4a852bc952a',
  repository: 'adamdenise/worknely-cloudflare-security-lab', // proposed; not provisioned
  branch: 'refs/heads/main',
  actor: 'adamdenise',
  worker: 'worknely-rc4-security-lab',
  environment: 'cloudflare-rc4-security-lab',
  simulationAccount: '00000000000000000000000000000000',
  liveAuthorization: false,
  fixtureIncluded: false,
  securityLock: 'ACTIVE_IN_SOURCE',
  was: 'DEFERRED'
});
export const LOCK_SHA256 = '96e4c3f4156e036e2681223f369758a3170993905cee412cc4172ddaa0492f50';
export const UPSTREAM_PINS = Object.freeze({
  'rc4-safari-security-harness.html':'3bc22b127458ff753b1b109b6ace27939fb60ede',
  'rc4-safari-security-harness.js':'6225ddcc07a73e543ce90d191d9e8ba060dfc041',
  'data-export-release-candidate-rc4.js':'5dfaff495926c1652488db97e9d2bb44bdd16425'
});
export const SHA = /^[a-f0-9]{40}$/;
export const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export const CHECKOUT = '3d3c42e5aac5ba805825da76410c181273ba90b1';
export function demand(ok, code) { if (!ok) throw new Error(code); }
export function verifyDispatch(c) {
  demand(c && c.event === 'workflow_dispatch', 'EVENT_DENIED');
  demand(c.repository === CONTRACT.repository && c.ref === CONTRACT.branch, 'REPOSITORY_OR_REF_DENIED');
  demand(c.actor === CONTRACT.actor && c.triggeringActor === CONTRACT.actor, 'ACTOR_DENIED');
  demand(c.attempt === '1', 'RERUN_DENIED');
  demand(typeof c.sha === 'string' && SHA.test(c.sha) && c.sha === c.approvedSha && c.sha === c.checkedOutSha, 'COMMIT_DENIED');
  demand(c.baseline === CONTRACT.baseline, 'BASELINE_DENIED');
  demand(c.operation === 'OFFLINE_VALIDATE', 'OPERATION_DENIED');
  return true;
}
