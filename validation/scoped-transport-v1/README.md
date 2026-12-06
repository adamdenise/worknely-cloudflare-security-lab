# Worknely — Cloudflare Scoped API Transport Security Implementation V1.0.0

Stage 06.10.5.7.3.2.4. OFFLINE ONLY. No deployment, no Cloudflare/Supabase access, no credentials. Security Lock ACTIVE IN SOURCE; WAS DEFERRED; Safari and Native Share Settlement Visibility OPEN. Live HTTP 403 and Access are unverified.

## Layout and use
`baseline/` contains the exact nine files from the approved ZIP (SHA-256 `9fcc24f052785a41c557fe36d2df92686e2948323bec6f8d946465367f932655`). Git commit `c4641af10893080ba9521d8ef1787c5d7b659f5b`, tree `6329a01e54f965159bf97f1c92d8f9e2a3a74b43`. The upstream security branch is pinned to `04e19540259e8b51cb9832c2e01fc4a852bc952a`. GitHub Actions run 47697236934, job 146232896976: historical independent 31/31 PASS. This package's new tests have only been executed locally. Preserve the baseline directory separately: its original verifier rejects additional files. Do not copy the extension into the root of the current GitHub repository without a separately approved integration design.

`transport/scoped-transport.mjs` builds real Fetch API Request objects, serializes and parses multipart and JSON request bodies in memory, and consumes scripted response strings. It never calls fetch, opens a socket, starts a subprocess, accepts a network adapter, or accepts credentials. Account and Worker IDs are reserved synthetic test values, not the live IDs. `executeLive()` always throws. There is no deploy command or new GitHub workflow. The only payload is the original HTTP 403 module with independent pinned SHA-256. No fixture files are included.

Run from the extracted package root, using Node.js 22+:
```
node verify-package.mjs
(cd baseline && node security/verify-integrity.mjs && node --test tests/cf-security.test.mjs)
node --test transport/scoped-transport.test.mjs
```
No package install or network is needed. Compare the archive digest to an independently retained trusted value. Manifest hashes verify consistency, not a signature.

## Protocol
1. Exact synthetic account, Worker ID/name, source digest, repository commit; all other targets rejected.
2. Separate simulated upload authorization with session, nonce, operation, exact target, commit, SHA-256 and expiry. `UPLOAD_LOCK` creates a request for POST `/accounts/{account_id}/workers/scripts/{script_name}/versions`, with metadata and one module. No bindings, assets or force option. Upload receipt must contain a complete version UUID; upload is not activation.
3. Read back the exact version using GET `/accounts/{account_id}/workers/workers/{worker_id}/versions/{version_id}?include=modules%2Csourcemaps` (documented beta Worker version API). Strictly decode canonical base64 and hash the one expected module. Require explicitly empty bindings and compatibility flags, matching metadata, no additional modules, no assets or listed external resources, and no reported version URLs. ETag is not accepted as a digest. Strict response shape is intentional: any difference from the modeled shape fails closed. It has not been tested against a real response. Empty reported URLs do not establish that aliases, preview routes or Access are secure.
4. Obtain a separate `ACTIVATE_LOCK` approval for that exact verified version. Re-read it before constructing POST `/accounts/{account_id}/workers/scripts/{script_name}/deployments`; one version, 100 percent, no force. Match the deployment receipt. No automatic retry. The in-memory session enters HOLD_RECONCILIATION after uncertain/malformed replies; it has no rollback or recovery path. Never assume that a failed request had no effect.
5. Simulated evidence reports only fixed counters and states; no credentials, response bodies, nonce or session ID. All live acceptance gates remain OPEN.

## Important limitations and future gates
This is a wire-format simulation, not an installed API client or a live deployment mechanism. Local approval tuples can be constructed by the calling test harness; they are not signatures, identity attestations, or human approval. One-shot admission and timeout behavior are modeled per in-memory session, not a durable exactly-once protocol across runs or crashes. No real network timeout, response streaming, TLS, redirects, authorization headers, token scope, Cloudflare account identity, independent Worker ID/name mapping, or API reconciliation is tested. Response checks cover the explicitly modeled fields; unknown API properties and JSON duplicate keys are not an exhaustive security validation. A future adapter must bind the live immutable identity, constrain outbound origin and redirects, bound response streaming and deadlines, validate the actual API response schema and complete resource inventory, independently review Access and preview/alias configuration, and use durable operation records with explicit reconciliation before another POST. Version creation and activation need separate approvals on exact reviewed commits. Readback and activation are not atomic; verify current deployment and routing after activation. GitHub administrative settings cannot be fully audited through the current integration. No independent reviewer exists yet. Do not provision a write token until the reviewed live implementation and all preconditions have separate authorization.

## Official API reference consulted
- https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/versions/methods/create/
- https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/deployments/methods/create/
- https://developers.cloudflare.com/api/resources/workers/subresources/beta/subresources/workers/subresources/versions/methods/get/
- https://developers.cloudflare.com/workers/configuration/multipart-upload-metadata/
