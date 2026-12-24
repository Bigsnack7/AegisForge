# AegisForge for AWS — Technical Guide

This document describes the repository's implemented surfaces, boundaries,
operating model, and known gaps. It complements the concise [README](README.md)
and is subordinate to code and deployed configuration.

## Contents

- [Scope and evidence model](#scope-and-evidence-model)
- [System architecture](#system-architecture)
- [Python package](#python-package)
- [Scanner and reporting](#scanner-and-reporting)
- [Policy, severity, and exceptions](#policy-severity-and-exceptions)
- [Scheduled cloud scanner](#scheduled-cloud-scanner)
- [CloudTrail response Lambda](#cloudtrail-response-lambda)
- [Alerting](#alerting)
- [Manual remediation](#manual-remediation)
- [Terraform architecture](#terraform-architecture)
- [CI/CD and OIDC](#cicd-and-oidc)
- [Dashboard](#dashboard)
- [Cost model](#cost-model)
- [Safe operating procedure](#safe-operating-procedure)
- [Teardown](#teardown)
- [Known gaps](#known-gaps)
- [Repository layout](#repository-layout)

## Scope and evidence model

AegisForge is a bounded AWS security assessment and lab automation project,
not a production-certified CSPM. “Implemented” means present in repository
code/Terraform contracts or offline-tested. It does not mean deployed or
live-validated.

Evidence categories:

- **Offline unit/mock evidence:** tests exercise Python/Terraform contracts
  without proving AWS service behavior.
- **Static/Terraform evidence:** formatting, validation, lint/security tools,
  and policy contracts may pass without live identity or delivery.
- **Historical screenshots/artifacts:** point-in-time evidence, not continuous
  proof.
- **Live AWS evidence:** only meaningful after a reviewed deployment and
  observed account, permission, API, and delivery results.

## System architecture

```text
┌──────────────────────────────────────────────┐
│ Operators / GitHub Actions / local CLI       │
└───────────────┬──────────────────────────────┘
                │ read-only scan
                v
┌──────────────────────────────────────────────┐
│ AegisForge scanner                           │
│ IAM, S3, EC2/EBS, VPC, CloudTrail, KMS      │
└───────┬──────────────────────┬───────────────┘
        │ JSON/JSONL            │ private S3
        v                       v
  policy/reporting          scheduled Lambda report

CloudTrail trail --> EventBridge rule --> response Lambda
                                     ├--> state checks
                                     ├--> SNS outcome
                                     └--> audit S3 object

GitHub OIDC / manual operator --> remediator --> audited reversible mutation
```

No single role or Lambda is assumed to have both scanner and response
mutation capability. Architecture and IAM should remain reviewed
separately.

## Python package

The `aws-aegisforge` package is Python 3.12+, with boto3 and PyYAML as runtime
dependencies. Optional dashboard dependencies add FastAPI and Uvicorn.

Principal modules include:

- `scanner.py`: orchestration and AWS check execution.
- `cli.py`: scan, policy, investigation, dashboard, and remediation commands.
- `models.py`: finding model.
- `scoring.py` and `policy.py`: severity and gate policy.
- `exceptions.py`: exception loading, validation, and matching.
- `reporting.py`: JSON/JSONL and masking/report helpers.
- `investigation.py`: CloudTrail/honeypot investigation.
- `dashboard.py`: local dashboard and SQLite import.
- `remediator.py`: manual reversible remediator.
- `lambda_handler.py`: scheduled scanner dispatch and CloudTrail response
  dispatch.

## Scanner and reporting

The scanner invokes bounded AWS APIs and should not mutate assessed resources.
Check failures are represented separately from findings so a clean score cannot
automatically be inferred from an incomplete or permission-denied scan.

Typical report objects include scan metadata, risk summary, findings,
check results/coverage, gate result, exceptions, and framework mappings.
Published reports mask account identifiers where supported; private local or
S3 reports may contain full IDs and must be treated as sensitive.

The CLI and Lambda should not be conflated:

- CLI/GitHub scan: operator or workflow credentials.
- Dashboard live scan: explicitly enabled local credential chain.
- Scheduled Lambda: dedicated role and private report bucket.
- CloudTrail response Lambda: separate role and response/audit permissions.

Keep report storage private and review bucket policy, lifecycle, KMS,
object ownership, and access logging according to lab requirements.

## Policy, severity, and exceptions

`config/severity-policy.yaml` defines weights and gates:

| Severity | Weight | Gate |
|---|---:|---|
| CRITICAL | 25 | FAIL |
| HIGH | 15 | FAIL |
| MEDIUM | 7 | WARN |
| LOW | 2 | REPORT |
| INFORMATIONAL | 0 | REPORT |

Exceptions are in `config/exceptions.yaml`. The repository includes four
time-limited listener exceptions for TCP 22, 80, 3389, and 445. Matching
depends on check ID, resource/group evidence, port, dates, and ownership
metadata; broad or expired exceptions must not be trusted silently.

The repository's exception engine intentionally treats CRITICAL findings
with special rules. Alerting or response code must apply exception policy
consistently with the scanner rather than independently inventing suppression.

## Scheduled cloud scanner

The optional AegisForge Terraform module can create:

- private, versioned reports S3 bucket;
- scheduled scanner Lambda;
- dedicated scanner IAM role;
- EventBridge schedule;
- Lambda CloudWatch log group.

Cloud scheduling is disabled by default.

The scanner Lambda reuses `aegisforge.lambda_handler.lambda_handler`. Scheduled
event dispatch must remain distinct from CloudTrail EventBridge dispatch.

Current gap:

- no complete unified scheduled-findings SNS pipeline is implemented;
- no persistent unchanged-finding dedupe state is implemented;
- no separate complete scanner error/incomplete-check SNS notice is
  implemented;
- no final normalized account-masked scanner/remediation outcome format is
  implemented.

Do not claim these alerting features merely because SNS or the response Lambda
exists.

## CloudTrail response Lambda

The optional `terraform/modules/security` response plane uses the existing
management trail and an EventBridge rule for selected management events. It
does not add a trail.

The rule can route:

- selected S3 public-access and bucket-policy/ACL events;
- selected EC2 security-group ingress events;
- selected CloudTrail control-plane events.

The response Lambda should:

- ignore failed API calls;
- check current state before mutation;
- avoid remediating protected decoy security groups;
- respect S3 allowlists;
- keep apply behavior behind `DRY_RUN`;
- publish outcome/SNS alerts and write audit objects;
- avoid execution-role loops.

The response Lambda has retries, a DLQ, and an error alarm. EventBridge and
SNS immediate targets are separate: EventBridge delivery failure of the Lambda
must not be assumed to prevent SNS's independent immediate target.

Live concerns requiring validation:

- CloudTrail EventBridge delivery latency and missing events;
- S3 Control API/account PAB behavior;
- exact security-group permission representation;
- protected IDs/names propagated by Terraform;
- SNS topic policy and email subscription;
- SQS queue policy and DLQ target delivery;
- Lambda retries, duplicate EventBridge delivery, and outcome dedupe;
- role ARN/session issuer loop prevention;
- region and trail logging state.

StopLogging cannot be reliably corrected if logging/delivery is unavailable.
DeleteTrail, UpdateTrail, and PutEventSelectors should be treated as alert-only
unless a specifically reviewed restoration policy exists.

## Alerting

The existing SNS topic can be used by:

- CloudWatch alarms;
- EventBridge GuardDuty/Security Hub/Config rules when separately enabled;
- budget notifications;
- CloudTrail response outcomes.

Health heartbeat and EC2 status alarms use existing metric/log resources.
The repository does not yet have a proven set of three threshold-based
honeypot log metric filters/alarms for Cowrie, web access, and Windows
4625 events.

Alert text should avoid secrets and raw logs. Account IDs should be masked in
the normalized format when full IDs are not required. Full IDs may remain in
private reports/audit objects only.

## Manual remediation

Manual remediations are in `aegisforge/remediator.py` and CLI workflows.
The repository has action contracts for reversible S3, security-group,
CloudTrail, IAM, EBS, and account-policy changes. Exact supported actions
should be checked in CLI/remediator code rather than inferred from README
tables.

Typical apply requirements include:

1. exact account confirmation;
2. exact resource/action confirmation;
3. reason/change reference;
4. protected-resource check;
5. rollback capture;
6. apply;
7. post-change verification;
8. JSONL audit record.

DRY_RUN is a response-plane default; manual CLI apply must still follow the
explicit workflow and exact confirmations.

The protected-resource policy in `remediator.py` and the CloudTrail response
Lambda's protection must not be assumed to be identical. Decoy SGs and
ports 22/80/3389/445 require explicit, tested parity.

## Terraform architecture

Root `terraform/`:

- `main.tf`: environment module composition and moved module address.
- `environments/dev`: honeypot and shared lab composition.
- `modules/networking`: VPC, subnets, IGW/routes, decoy SGs, flow logs.
- `modules/monitoring`: honeypot log groups and query definitions.
- `modules/iam`: EC2/SSM and lab roles.
- `modules/security`: audit trail/bucket, SNS, budgets, optional services,
  alarms, response Lambda, DLQ.
- `modules/aegisforge`: optional scheduled scanner.

The environment currently constrains AWS region to `us-east-1`.

Provider validation and live apply require valid AWS credentials, initialized
providers/modules, private variable values, backend configuration, and review
of account-specific prerequisites.

No Terraform apply should be run from a README-only review.

## CI/CD and OIDC

Workflows cover:

- Terraform/Python/IaC/security checks;
- AegisForge policy enforcement;
- secret detection;
- scheduled/manual posture scan;
- manual S3 remediation;
- Terraform plan/apply/destroy.

GitHub OIDC trust, repository variables/secrets, environments, branch
protections, and workflow permissions must be reviewed. Pull requests should
not receive mutation permissions merely because a workflow file exists.

## Dashboard

The dashboard is loopback-oriented FastAPI/SQLite software for importing
reports, optional S3 import, and optionally enabled local live scans.
It should not be exposed to untrusted networks by default.

S3 dashboard import reads an object at startup; it is not a continuous
report refresh or alert pipeline.

## Cost model

Lab-volume AWS costs may include:

| Area | Cost/charge concern |
|---|---|
| EC2 and logs | instance/runtime and CloudWatch agent/log ingestion/storage |
| Lambda | invocations and duration |
| EventBridge | event delivery/rules and any replay/archive features |
| SNS | notification and delivery charges depending on protocol/region/free-tier |
| S3 | objects, requests, lifecycle, replication if enabled |
| SQS | requests/storage, typically low for small DLQs |
| CloudWatch Logs/alarms | ingestion, storage/retention, alarm periods |
| Budgets | alerting configuration; budget alerts do not cap spend |
| Optional AWS services | GuardDuty, Security Hub, Config, NAT/VPC or other features if enabled |

Current AWS pricing and account free-tier conditions must be reviewed. No
README estimate should substitute for a bill, AWS Pricing, or account
forecast.

## Safe operating procedure

Before deployment:

1. Confirm account and approved region.
2. Review the backend and private variable file.
3. Run formatting and static validation.
4. Review `terraform plan` line by line.
5. Confirm GuardDuty, Security Hub, Config, and optional scanner/response
   settings.
6. Confirm SNS email subscription and topic policy.
7. Confirm expected CloudTrail logging/delivery.
8. Start in disabled/dry-run state.

For response testing:

1. Use throwaway resources and exact allowlists.
2. Verify immediate SNS and outcome/audit behavior.
3. Exercise failed events, dry-run, duplicate/retry, and execution-role
   loop cases.
4. Verify protected decoy SG IDs/names and listener ports.
5. Only then consider apply mode, with reviewed change control.

## Teardown

Teardown should be planned, not assumed:

1. Set optional features to disabled and run plan.
2. Review targeted destroy plans.
3. Remove only resources intentionally created by this lab.
4. Review external subscriptions, state/audit/report buckets, CloudTrail,
   OIDC roles/providers, and retained objects.
5. Confirm S3 lifecycle/force-destroy behavior.
6. Do not recursively delete repository/session/workspace roots.

Destructive `terraform destroy` or targeted destroy commands require separate
operator approval and should not be embedded in routine documentation steps.

## Known gaps

- Live AWS validation is pending.
- Unified scheduled-scan alert/dedupe pipeline is not complete.
- Three verified honeypot log metric filters/alarms are not complete.
- Response and manual protected-resource policies require continued parity
  testing.
- EventBridge/EventHistory latency and logging-off behavior require live tests.
- The response Lambda and Terraform should be provider-validated in a real
  initialized environment.
- A persistent cross-invocation dedupe mechanism would require additional
  state infrastructure and is not currently implemented.
- CloudTrail alert-only changes require operator-specific restoration policy.
- Broad security-group ranges/permission structures require exact AWS API
  shape verification.
- No claim should be made for organization-wide, multi-account, or complete
  AWS service coverage.

## Repository layout

```text
aegisforge/                 Scanner, policy, reporting, remediator, dashboard
config/                     Policy, exceptions, mappings
terraform/
  environments/dev/         Environment composition
  modules/
    aegisforge/             Optional scheduled scanner
    iam/
    monitoring/
    networking/
    security/
tests/                      Python tests
terraform/tests/            Terraform contract tests
.github/workflows/          CI, scan, remediation, Terraform plans/applies
detections/
  cloudwatch-logs-insights/
docs/
```
