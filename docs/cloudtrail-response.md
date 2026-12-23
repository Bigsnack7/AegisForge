# CloudTrail risky-change response

The optional response path uses the existing management CloudTrail trail, the
existing `${name_prefix}-alerts` SNS topic, and the existing audit S3 bucket.
Response outcome objects are written to:

`s3://<audit-bucket>/aegisforge/remediation/YYYY/MM/DD/<event-id>.json`

This path is disabled by default. It has no dependency on GuardDuty, Security
Hub, or AWS Config.

## Safe lab test procedure

1. Configure `enable_cloudtrail_response=true`,
   `cloudtrail_response_dry_run=true`, and a confirmed `alert_email`.
   Keep S3 and account allowlists empty unless intentionally testing
   allowlisting. Apply in `us-east-1`.
2. Confirm SNS email subscription confirmation and verify both the
   `cloudtrail-risky-change` EventBridge rule and
   `${name_prefix}-cloudtrail-response` Lambda exist.
3. In a throwaway lab S3 bucket, change or remove Block Public Access while
   preserving full account ownership. The dry-run response should alert and
   write an outcome; it must not call `PutPublicAccessBlock`.
4. In a throwaway security group, add `0.0.0.0/0` on one configured port
   (default `22` or `3389`) and verify dry-run alert/outcome data. Remove the
   test rule after the check.
5. Test CloudTrail alert-only events such as `UpdateTrail` or
   `PutEventSelectors` only with a throwaway/non-authoritative trail setting
   and operator approval. `StopLogging` can be tested in dry-run mode, but
   intentionally stopping logging should be avoided in the lab.
6. For apply mode, change `cloudtrail_response_dry_run=false`, re-plan/review,
   and repeat with the throwaway resources above. Confirm only the configured
   public ingress ranges/rules are revoked, and S3 Public Access Block is
   restored.

## Known gaps and operating constraints

- EventBridge delivery and CloudTrail event propagation are asynchronous;
  near-real-time means minutes rather than a guaranteed immediate boundary.
- EventBridge management-event delivery depends on CloudTrail logging.
  If logging is off or delivery is impaired, neither this rule nor the Lambda
  can observe the change; the SNS/EventBridge immediate alert cannot arrive
  for an event CloudTrail never emits.
- The repository currently approves only `us-east-1`.
- A response to `StopLogging` cannot reliably be observed or corrected if
  CloudTrail logging is already disabled and the trail/region/delivery path
  is unavailable.
- `DeleteTrail`, `UpdateTrail`, and `PutEventSelectors` are alert-only.
  Restoring those settings safely requires operator policy and trail
  configuration knowledge.
- CloudTrail session/self-trigger loop prevention depends on the recorded
  `sessionIssuer.arn` matching `EXECUTION_ROLE_ARN`. Events without
  `sessionContext` are not matched as self-triggered.
- State checks and idempotent API calls reduce duplicates, but this
  implementation has no persistent dedupe ledger. EventBridge at-least-once
  delivery can therefore produce repeated outcome records or alerts.
- Cross-resource and broader S3 policy analysis is intentionally limited.
  Public ACL/policy checks are additional safeguards, not a complete
  account-wide policy analyzer.
- Revoking a broad security-group CIDR/range can remove the entire matching
  permission; AWS requires the exact/relevant permission shape and cannot
  partially rewrite arbitrary ranges with this API call.
- SNS email delivery and EventBridge/SNS/Lambda targets require subscription
  confirmation and deployed topic policies.
- This is an opt-in lab control, not a replacement for preventive
  guardrails, SCPs, AWS Organizations policies, or emergency incident
  procedures.
