# AegisForge for AWS

AegisForge is a read-only AWS posture-assessment, reporting, investigation, and
guarded-remediation project built around an existing Terraform honeypot lab.
It combines bounded boto3 checks, policy/exception processing, JSON and
JSONL evidence, a local dashboard, CI gates, optional cloud scanning, and
separate operator-controlled remediation planes.

![Status](https://img.shields.io/badge/status-offline%20validated%2C%20live%20AWS%20pending-orange)
![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)

> [!IMPORTANT]
> Repository presence is not live validation. Offline tests and Terraform
> formatting do not prove AWS API behavior, IAM permissions, event delivery,
> remediation safety, or deployed-resource behavior. No live account
> validation or Terraform apply was performed as part of the documentation
> update.

## Executive summary

AegisForge answers three operational questions:

1. **What AWS posture weaknesses were observed?**
   A documented set of IAM, S3, EC2/EBS, VPC, CloudTrail, and KMS checks
   produces findings with evidence and severity.

2. **What is expected or accepted in this lab?**
   Expiring, owner-approved exceptions can document intentional honeypot
   listeners and other accepted risk without hiding other findings.

3. **What change or investigation workflow follows?**
   Reports can be reviewed locally or in CI, CloudTrail and selected
   honeypot logs can be investigated, and mutations are isolated behind
   manual remediation or an opt-in CloudTrail response Lambda.

The repository should not be described as a complete CSPM or compliance
platform. Coverage is bounded, some live evidence remains open, and several
alerting features are planned rather than fully deployed.

## Architecture at a glance

```text
Local operator or GitHub Actions
          |
          v
Read-only AegisForge scanner  ----  JSON/JSONL evidence
          |                              |
          v                              v
Policy + exceptions                 Private S3 / dashboard / CI artifacts

Existing CloudTrail management trail
          |
          v
CloudTrail EventBridge rule (opt-in)
          |--------------------------|
          v                          v
Response Lambda                 SNS immediate alert
          |
          v
State checks + optional dry-run/apply

Manual remediator / GitHub OIDC workflow
          |
          v
Exact, separately approved reversible action
```

The scheduled scanner and CloudTrail response Lambda are separate workloads
and roles. The response plane is not a hidden extension of the scheduled
scanner's read-only role.

## Implemented capabilities

| Area | Repository scope |
|---|---|
| IAM | Password policy, access-key age/state, attached managed/inline policy analysis, wildcard and administrator grants, selected escalation combinations, and role-trust review |
| S3 | Bucket/account Public Access Block, public ACL/policy context, insecure transport, default encryption, and versioning |
| EC2/EBS | Internet-wide ingress, public-addressed instances, unencrypted volumes, public snapshots, and regional default encryption |
| VPC | Public-addressed subnets with internet-gateway routes and active flow-log delivery |
| CloudTrail | Trail presence/logging, delivery failures, multi-region flag, log validation, KMS configuration, and event-selector review |
| Threat/investigation | CloudTrail Event History and opt-in web-honeypot CloudWatch Logs correlation/timeline |
| KMS | Eligible customer-managed key rotation and wildcard-principal key policies |
| Severity policy | CRITICAL/HIGH fail, MEDIUM warn, LOW/INFORMATIONAL report |
| Exceptions | Expiring, owned, evidence-linked YAML exceptions for intentional risk |
| Reporting | JSON/JSONL findings, coverage, risk summary, framework mappings, and masked published artifacts |
| Dashboard | Loopback FastAPI and SQLite import/display for local reports and optional S3 import |
| Scheduled scanner | Opt-in EventBridge schedule, read-only Lambda role, private versioned S3 report bucket |
| CloudTrail response | Opt-in EventBridge rule and separate response Lambda, retries/DLQ, SNS outcomes, audit objects, and dry-run default |
| Manual remediation | Separate workflow/role, dry-run-first reversible actions, exact confirmations, rollback capture, deny-list checks, and audit records |
| CI/CD | Terraform/Python format and validate, Ruff, pytest, Checkov, TFLint, Trivy, Gitleaks, pip-audit, policy checks |

## Security boundaries

### Read-only posture plane

The scanner uses read-only AWS API operations and report publication is kept
in the handler/role boundary. The cloud scanner has a dedicated role and private
reports bucket. It must not be described as having remediation permissions.

### Manual remediation plane

The manual remediator is separate from scanning. Supported actions generally
require exact account/resource/action confirmation, a reason, rollback capture,
and post-change verification. The GitHub workflow uses an isolated role and
environment rather than treating pull requests as a remediation trigger.

### CloudTrail response plane

The opt-in response Lambda is a separate Terraform workload. It may inspect
current state and, when explicitly switched out of dry-run mode, apply limited
S3, security-group, or CloudTrail actions. It does not use GuardDuty, Security
Hub, or AWS Config, and does not create an additional trail.

Apply behavior is not equivalent to the manual GitHub approval workflow.
Operators must review the Terraform variables, IAM permissions, protected
resources, dry-run default, EventBridge delivery, DLQ behavior, and incident
procedure before enablement.

## Alerting status

The repository contains an SNS alerts topic and can route CloudWatch alarms,
selected EventBridge sources, budget notifications, and response outcomes.
It also contains Lambda and CloudTrail response error alarms and an
EventBridge/SQS DLQ design.

The following should not be represented as complete unified alerting:

- a scheduled-scanner summary that deduplicates unchanged findings;
- a separate scheduled-scan error/incomplete-check SNS notice;
- a persistent finding-state object in the report bucket;
- one fully normalized, account-masked scanner/remediation outcome format;
- verified CloudWatch metric filters and threshold alarms for three
  honeypot log sources.

The existing health heartbeat metric filter/alarm and EC2 status alarms
are different controls and should not be mistaken for the planned
honey-log analytic filters.

## Honeypot and exception model

The networking module intentionally provisions listener exposure for decoys:

| Decoy | Listener |
|---|---|
| Linux/Cowrie | TCP 22 |
| Web | TCP 80 |
| Windows | TCP 3389 and optionally TCP 445 |

`config/exceptions.yaml` contains time-limited, owner/evidence-linked exceptions
for these listener findings. Exceptions must remain current and accurately
matched. An exception is not proof that the listener or workload is secure.

The CloudTrail response handler has protected decoy security-group IDs/names
propagated from Terraform and should avoid remediating those protected ports.
This protection still requires live IAM/API validation and should be reviewed
before apply mode.

## Quick start

### Local scanner

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest tests -q
python -m aegisforge scan --region us-east-1 `
  --exceptions config/exceptions.yaml `
  --json-out aegisforge-report.json `
  --jsonl-out aegisforge-audit.jsonl
```

No AWS mutation should be required for scanning. Local credentials and exact
AWS permissions are operator-controlled.

### Dashboard

```powershell
python -m aegisforge dashboard --host 127.0.0.1 --port 8000
```

The dashboard is loopback-oriented. Live scan controls must be explicitly
enabled and should not be exposed to untrusted networks.

### Terraform

The repository requires a valid AWS provider/credentials and private required
variable values. Use normal reviewed plan/apply workflows:

```powershell
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init
terraform -chdir=terraform validate
terraform -chdir=terraform plan
```

Do not use documentation commands as permission to apply. Review costs,
credentials, backend state, drift, and destroy impact first.

Optional scheduled scanning:

```powershell
terraform -chdir=terraform plan `
  -var='enable_cloud_scanner=true' `
  -var='cloud_scanner_schedule=rate(1 hour)'
```

Optional CloudTrail response:

```hcl
enable_cloudtrail_response = true
cloudtrail_response_dry_run = true
```

Keep the response disabled or dry-run until live delivery and permissions are
validated. Switching to apply mode is an operational change, not a
documentation-only setting.

## Cost and teardown

Potential cost surfaces include Lambda requests/duration, EventBridge,
CloudWatch Logs and alarms, SNS delivery, S3 storage/requests/lifecycle,
SQS DLQ storage, EC2/CloudWatch agents, and optionally enabled AWS
security services. Costs vary by region, usage, retention, and account
free-tier status.

No budget control should be presented as spend capping. AWS Budgets alerts
notify; they do not stop resources.

Teardown planning:

- Set optional features off and review `terraform plan -destroy` or targeted
  plans before destructive action.
- Remove only resources intentionally created for the lab.
- Review state-bucket, audit-bucket, report-bucket, SNS subscription,
  CloudTrail, and external GitHub OIDC configuration before deleting.
- Do not recursively delete repository or workspace roots.
- Confirm S3 `force_destroy`, lifecycle, and retained objects before bucket
  removal.

## CI/CD

The repository includes workflows for Terraform/Python security checks,
policy enforcement, secret detection, scheduled/manual AegisForge scans,
manual remediation, Terraform plan/apply, and Terraform destroy. Workflow
names and environments are controls; repository configuration, GitHub
variables, OIDC roles, and branch protections must be reviewed.

## Evidence and limitations

- Live AWS STS identity and account findings are not verified.
- Live IAM permissions, CloudTrail EventBridge delivery, SNS delivery, Lambda
  response behavior, S3 Control API behavior, and rollback verification are
  open.
- AWS IAM and S3 are global in some contexts; the project's approved
  configuration is centered on `us-east-1`, while check behavior and
  repository scope must be read service by service.
- CloudTrail Event History has a 90-day, region-oriented investigation
  boundary; it is not CloudTrail Lake or S3 data-event analysis.
- Honeypot telemetry depends on agent delivery and exact log groups.
- Historical screenshots/evidence are point-in-time, not continuous proof.
- GuardDuty, Security Hub, and Config are not required for the core
  CloudTrail response path and should remain off unless separately approved.

## Repository guide

- `aegisforge/`: scanner, policy, reporting, investigation, dashboard,
  remediator, and Lambda handler.
- `terraform/modules/`: honeypot, monitoring, security, networking, IAM,
  and optional scheduled scanner modules.
- `terraform/environments/dev/`: environment composition.
- `config/`: severity policy, exceptions, mappings, and remediator policy.
- `tests/`: Python unit/mock tests.
- `terraform/tests/`: Terraform contract tests.
- `.github/workflows/`: CI and operator workflows.
- `detections/cloudwatch-logs-insights/`: detection query definitions.
- `docs/`: evidence and operating notes.

For implementation, operating, validation, and evidence detail, see
[README-DETAILS.md](README-DETAILS.md).
