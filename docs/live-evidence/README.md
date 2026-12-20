# Live AWS Evidence

Live evidence is not present yet. This directory is the reserved evidence
location for separately approved real-account tests.

## Approval boundary

Do not create or change AWS resources without explicit approval. Resource
approval must state the exact resource, current/potential cost, and destroy
steps. The Terraform fixtures use no compute and are not intended to incur
ongoing usage charges. Buckets, IAM objects, security groups, and the optional
weak account password policy still require explicit approval before apply.

The weak IAM password policy is account-wide. The operator must capture and
restore the original password-policy state; live fixture approval must cover
that account-wide change.

## Required evidence for every live check

Save one redacted folder per check containing:

1. Command used, UTC timestamp, and environment label.
2. Redacted AegisForge finding JSON.
3. Matching raw AWS CLI `get/list/describe` output.
4. A statement showing that the output proves the finding.
5. No raw account IDs or account-bearing ARNs. Mask as `1234****9012`.

## Required evidence for every live fix

Capture, in order:

1. Dry-run command and result.
2. Pre-change rollback file.
3. Exact confirmation text.
4. Apply command and audit JSONL line.
5. Matching `get/list/describe` before/after output.
6. Rollback command and audit JSONL line.
7. Matching `get/list/describe` after-rollback output.

Never store access-key values, session tokens, secret values, or raw API
responses containing credentials.

## Honeypot exposure exceptions

TCP 22, 80, 3389, and 445 findings on `honeypot-soc-dev-*` security groups
are intentionally exposed decoy listeners. The policy records them as
`ACCEPTED_EXCEPTION`, not as suppression or as proof that the workload is secure.
