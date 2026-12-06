import { execFileSync } from 'node:child_process';
import { verifyDispatch } from './contract.mjs';
try {
  const e=process.env;
  const checkedOutSha=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
  verifyDispatch({event:e.GITHUB_EVENT_NAME,repository:e.GITHUB_REPOSITORY,ref:e.GITHUB_REF,actor:e.GITHUB_ACTOR,triggeringActor:e.GITHUB_TRIGGERING_ACTOR,attempt:e.GITHUB_RUN_ATTEMPT,sha:e.GITHUB_SHA,approvedSha:e.APPROVED_COMMIT,checkedOutSha,baseline:e.APPROVED_BASELINE,operation:e.OPERATION});
  console.log('OFFLINE_DISPATCH_CONTRACT_PASS');
} catch { console.error('OFFLINE_DISPATCH_CONTRACT_FAILED'); process.exitCode=1; }
