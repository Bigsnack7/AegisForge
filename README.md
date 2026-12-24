# AegisForge for AWS

[![Status](https://img.shields.io/badge/status-offline%20validated%2C%20live%20AWS%20pending-orange)]()
[![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)]()
[![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)]()
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)]()

**AegisForge is an AWS security engineering lab that combines deployable
honeypots, read-only posture assessment, evidence-grade reporting,
CloudTrail/EventBridge response automation, guarded remediation, CI/CD
gates, and an operator-focused dashboard.**

> [!IMPORTANT]
> “Implemented” means present in this repository or covered by offline/mock
> tests. It does not mean deployed or live-validated. Live AWS permissions,
> event delivery, and resource behavior remain to be verified in an account.

## What this project does

| Challenge | AegisForge response |
|---|---|
| AWS posture data is fragmented across services | A bounded boto3 scanner assesses IAM, S3, EC2/EBS, VPC, CloudTrail, and KMS |
| Security tools can become unsafe change engines | Scanner APIs are wrapped with a read-only allowlist and mutations are isolated |
| Honeypot exposure looks like ordinary misconfiguration | Expiring, owned, evidence-linked exceptions document intentional listener exposure |
| Findings need usable evidence | JSON/JSONL reports, per-check coverage, framework mappings, risk policy, and a local dashboard |
| Operators need to investigate activity | CloudTrail Event History and opt-in honeypot CloudWatch Logs can be correlated locally |
| Changes need controls | Manual remediator: exact confirmations, protected-resource checks, rollback capture, and audit JSONL |
| Risky CloudTrail changes need near-real-time handling | Opt-in EventBridge rule + separate response Lambda + SNS/DLQ/error alarm |
| Infrastructure changes need shift-left assurance | GitHub Actions run Python/Terraform tests and IaC, secret, dependency, and policy checks |

## 30-second architecture

```mermaid
flowchart LR
  Ops[Operator / GitHub Actions] --> C[CLI / CI]
  C --> S[Read-only AegisForge scanner]
  S --> P[Policy engine + exceptions]
  P --> R[JSON / JSONL + private S3 reports]
  R --> D[Loopback dashboard]

  TF[Terraform lab] --> HP[Linux Cowrie / Web / Windows honeypots]
  TF --> CW[CloudWatch telemetry + saved Logs Insights queries]
  TF --> CT[Management CloudTrail + audit S3]

  CT --> EB[CloudTrail EventBridge rule - opt-in]
  EB --> RL[Separate response Lambda]
  EB --> SNS[SNS immediate alert]
  RL --> RC[State check]
  RC --> DR{Dry-run?}
  DR -->|Yes| AO[Outcome audit + SNS]
  DR -->|No| MUT[Limited guarded mutation]
  MUT --> AO

  OPS[Authorized operator] --> MR[Separate manual remediator]
  MR --> VER[Rollback + verification + audit]

  GHA[GitHub Actions security gate] --> SC[Terraform/Python/IaC/secret checks]

  classDef plane fill:#0b1f33,stroke:#5ac8fa,color:#fff;
  classDef control fill:#182b3a,stroke:#70d6ff,color:#fff;
  classDef safe fill:#153d35,stroke:#66d9b3,color:#fff;
  classDef alert fill:#3d2a17,stroke:#ffc857,color:#fff;
  classDef ext fill:#2a2a2a,stroke:#aaa,color:#fff;
  class S,P,R,D plane;
  class TF,HP,CW,CT control;
  class RL,RC,MUT,AO safe;
  class EB,SNS alert;
  class OPS,MR,VER,GHA,SC ext;
```

The two mutation boundaries are intentionally separate: scheduled posture
scanning is read-only, manual remediation is a separately approved workflow,
and CloudTrail response is an opt-in Terraform-deployed Lambda. A scanner role
does not automatically gain remediation capability.

## Core capabilities

- **AWS posture scanner:** IAM, S3, EC2/EBS, VPC, CloudTrail, and KMS with
  per-check status, evidence, severity, and coverage.
- **Severity and exceptions:** CRITICAL/HIGH FAIL, MEDIUM WARN,
  LOW/INFORMATIONAL report; documented, expiring exceptions for expected risk.
- **Read-only enforcement:** Python wrapper blocks mutation and unsupported
  AWS operations in scanner code.
- **Reporting:** JSON/JSONL, private S3 reports, CIS mappings, masking support,
  and a SQLite/FastAPI dashboard.
- **Investigation:** regional CloudTrail Event History plus opt-in
  web-honeypot CloudWatch Logs correlation.
- **Honeypot platform:** Linux/Cowrie, Flask web, and Windows decoys with
  CloudWatch agent telemetry and saved Logs Insights queries.
- **Cloud-native scheduled scan:** optional EventBridge/Lambda/private S3
  scanner, disabled by default.
- **CloudTrail response:** opt-in selected management-event handling,
  state checks, dry-run/apply controls, SNS, audit S3 objects, retries/DLQ,
  and error alarm.
- **Manual remediation:** separate OIDC/workflow plane with exact
  confirmations, rollback capture, protected-resource deny-list, and audit
  records.
- **DevSecOps gate:** Ruff, pytest, Terraform contract tests, Checkov, TFLint,
  Trivy, Gitleaks, pip-audit, Terraform format/validate, and policy checks.

## Repository architecture

| Component | Purpose |
|---|---|
| `aegisforge/` | Scanner, CLI, policy, scoring, reporting, dashboard, investigation, remediator, Lambda handler |
| `terraform/modules/networking/` | Isolated VPCs, decoy subnets/routes/security groups and optional flow logs |
| `terraform/modules/monitoring/` | Honeypot CloudWatch log groups and saved Logs Insights queries |
| `terraform/modules/linux-honeypot/` | Optional Cowrie EC2 decoy |
| `terraform/modules/web-honeypot/` | Optional Flask decoy |
| `terraform/modules/windows-honeypot/` | Optional Windows decoy telemetry |
| `terraform/modules/security/` | Audit trail/bucket, SNS, budgets/alarms, optional services and response plane |
| `terraform/modules/aegisforge/` | Optional scheduled posture scanner |
| `terraform/github-oidc/` | Separate OIDC roles and permissions boundaries |
| `config/` | Severity policy, exceptions, mappings and IAM policy fixtures |
| `detections/cloudwatch-logs-insights/` | Saved detection-query definitions |
| `.github/workflows/` | Shift-left gates and operator workflows |
| `tests/`, `terraform/tests/` | Python and Terraform/offline contract tests |

## Alerting status

The repository contains SNS, CloudWatch alarms, selected EventBridge/SNS
targets, response Lambda/DLQ/error alarms, and budget alerts. A complete
unified scheduled-scan finding pipeline is **not** implemented:

- no persistent deduplicated finding-state publication from the scheduled
  scanner;
- no separate complete scan-error/incomplete-check SNS notice;
- no one fully normalized scanner/remediation SNS format;
- no verified three-filter/three-alarm honeypot analytical suite.

Current health-heartbeat and EC2 status alarms are separate from behavior
queries and should not be described as the missing detection suite.

## Honeypot exposure model

The lab intentionally exposes selected decoy listeners:

| Decoy | Listener |
|---|---|
| Linux/Cowrie | TCP 22 |
| Web decoy | TCP 80 |
| Windows decoy | TCP 3389; TCP 445 optionally |

`config/exceptions.yaml` documents those intended exposures. Exceptions are
time-limited and ownership/evidence-linked; they are not blanket suppression
and are not proof that exposure is safe.

## Quick start

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest tests -q
python -m aegisforge policy-check --exceptions config/exceptions.yaml
python -m aegisforge scan --region us-east-1 `
  --exceptions config/exceptions.yaml `
  --json-out aegisforge-report.json `
  --jsonl-out aegisforge-audit.jsonl
```

Dashboard:

```powershell
python -m aegisforge dashboard --host 127.0.0.1 --port 8000
```

Live dashboard scan controls must be explicitly enabled and should remain
loopback-only. Terraform:

```powershell
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init
terraform -chdir=terraform validate
terraform -chdir=terraform plan
```

Optional features are disabled by default; never interpret a documented
Terraform variable as permission to apply.

## Evidence and known limitations

- Live AWS identity, account findings, IAM permissions, CloudTrail delivery,
  SNS/Lambda/DLQ behavior, S3 Control APIs, and rollback are not verified.
- The project is approved/restricted to `us-east-1` in repository controls.
- CloudTrail investigation is Event History, not CloudTrail Lake or S3
  data-event analysis.
- Honeypot telemetry depends on agent delivery and exact log formats.
- Historical screenshots and live-evidence files are point-in-time artifacts.
- GuardDuty, Security Hub, and Config are optional and not required for the
  core response design.
- Unified scheduled scan alerts and verified honeypot metric alarms remain
  planned work.

## Cost and teardown

Cost surfaces include EC2, CloudWatch agents/logs/alarms, Lambda, EventBridge,
SNS, S3, SQS, and optional AWS services. AWS Budgets alerts do not cap spend.
Review current pricing and account controls before enabling resources.

Teardown should be planned explicitly: disable optional features, review
`terraform plan -destroy` or targeted plans, preserve or separately authorize
state/audit/report cleanup, review external SNS/OIDC resources, and never
recursively delete repository or session roots.

## Documentation

- **README:** recruiter/operator overview and 30-second architecture.
- [README-DETAILS.md](README-DETAILS.md): implementation guide, component
  contracts, operating procedures, evidence status, and known gaps.
