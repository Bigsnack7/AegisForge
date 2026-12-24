# AegisForge for AWS — Technical Implementation Guide

This guide documents the repository's architecture, component contracts,
security boundaries, operating model, evidence status, costs, and known gaps.
Code and deployed configuration are authoritative; historical documentation,
screenshots, and point-in-time evidence are not live proof.

## Contents

- [Project purpose](#project-purpose)
- [Evidence standard](#evidence-standard)
- [End-to-end architecture](#end-to-end-architecture)
- [Honeypot and telemetry platform](#honeypot-and-telemetry-platform)
- [Python package and scanner](#python-package-and-scanner)
- [Policy, severity, and exceptions](#policy-severity-and-exceptions)
- [Reporting and dashboard](#reporting-and-dashboard)
- [Cloud-native scheduled scanner](#cloud-native-scheduled-scanner)
- [CloudTrail response plane](#cloudtrail-response-plane)
- [Alerting and reliability](#alerting-and-reliability)
- [Manual remediation](#manual-remediation)
- [Terraform architecture](#terraform-architecture)
- [CI/CD and GitHub OIDC](#cicd-and-github-oidc)
- [Threat detection and investigation](#threat-detection-and-investigation)
- [Security boundaries](#security-boundaries)
- [Identity and least privilege](#identity-and-least-privilege)
- [Cost model](#cost-model)
- [Operations and safe testing](#operations-and-safe-testing)
- [Teardown](#teardown)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Repository map](#repository-map)

## Project purpose

AegisForge is a bounded AWS security engineering portfolio/lab project, not
a commercial CSPM, SIEM, incident-response platform, or compliance
certification. It demonstrates how an assessment system can combine:

- infrastructure deployment;
- repeatable read-only AWS posture checks;
- accepted-risk handling;
- evidence-oriented output;
- local investigation/dashboard workflows;
- CI/CD policy gates;
- separate remediation and response planes;
- CloudTrail, SNS, EventBridge, Lambda, SQS, S3, and CloudWatch controls.

The repository's first audited workload is the existing Terraform honeypot
lab: Linux/Cowrie, web, and Windows decoys. Their intentional listener
exposure is an important design constraint, not a reason to suppress every
EC2 finding without context.

## Evidence standard

Four evidence levels are used in this guide:

| Level | Meaning |
|---|---|
| Present | File/resource/control exists in repository code |
| Offline-tested | Unit/mock/contract test exercises code, not real AWS |
| Static-validated | Formatting/lint/validate configuration can pass locally or in CI |
| Live-validated | Observed in a real account with permissions, delivery, and postconditions |

The repository has offline/static evidence, historical artifacts, and
redacted screenshots. It should not be represented as live-validated until
STS identity, permissions, API behavior, event delivery, alarms, SNS, Lambda,
S3, and remediation postconditions have been observed.

## End-to-end architecture

```mermaid
flowchart TB
  subgraph UX["Operator and delivery surfaces"]
    OP["Operator / reviewer"]
    GHA["GitHub Actions"]
    CLI["AegisForge CLI"]
    DASH["Loopback FastAPI dashboard"]
  end

  subgraph ASSESS["Read-only posture assessment"]
    SCAN["AegisForge boto3 scanner"]
    RW["ReadOnlyAWSClient allowlist"]
    CHECKS["IAM / S3 / EC2 / EBS / VPC / CloudTrail / KMS checks"]
    POLICY["Severity policy + gate"]
    EXC["Exceptions engine"]
    REPORT["JSON / JSONL / SQLite report model"]
  end

  subgraph AWSLAB["Terraform honeypot and telemetry platform"]
    NET["Isolated VPCs, public subnets, routes, decoy SGs"]
    HP["Cowrie / web / Windows decoys"]
    MON["CloudWatch log groups"]
    INS["Saved Logs Insights query definitions"]
    CT["Existing management CloudTrail"]
    AUD["Protected audit S3 bucket"]
  end

  subgraph CLOUDSCAN["Optional scheduled cloud scan"]
    SCHED["EventBridge schedule"]
    SL["Dedicated scheduled scanner Lambda"]
    SR["Private versioned report S3 bucket"]
  end

  subgraph RESPONSE["Optional CloudTrail response plane"]
    RULE["Selected CloudTrail EventBridge rule"]
    RT["SNS immediate target"]
    RL["Separate response Lambda"]
    STATE["Current-state checks"]
    ACT["Limited S3 / SG / CloudTrail actions"]
    OUT["Outcome SNS + audit S3"]
    DLQ["SQS DLQ"]
    ALARM["Lambda error alarm"]
  end

  subgraph CHANGE["Manual remediation plane"]
    WF["GitHub environment/OIDC workflow"]
    REM["Manual remediator"]
    CONF["Exact account/resource/action confirmations"]
    RB["Rollback capture"]
    VERIFY["Post-change verification"]
    AUDIT["Remediation JSONL"]
  end

  subgraph GOV["Shift-left governance"]
    CI["Ruff / pytest / Terraform contract tests"]
    IAC["Checkov / TFLint / Trivy / terraform fmt + validate"]
    SEC["Gitleaks / pip-audit / policy check"]
  end

  OP --> CLI
  OP --> DASH
  GHA --> CLI
  CLI --> SCAN
  SCAN --> RW
  RW --> CHECKS
  CHECKS --> POLICY
  POLICY --> EXC
  EXC --> REPORT
  REPORT --> DASH
  REPORT --> GHA

  NET --> HP
  HP --> MON
  MON --> INS
  CT --> AUD
  CT --> RULE

  GHA --> SCHED
  SCHED --> SL
  SL --> SCAN
  SL --> SR

  RULE --> RT
  RULE --> RL
  RL --> STATE
  STATE --> ACT
  ACT --> OUT
  RL --> OUT
  RL -. retry/failure .-> DLQ
  RL -. invocation errors .-> ALARM

  OP --> WF
  WF --> REM
  REM --> CONF
  CONF --> RB
  RB --> VERIFY
  VERIFY --> AUDIT

  GHA --> GOV

  classDef surface fill:#10263b,stroke:#62d4ff,color:#fff;
  classDef assess fill:#15372f,stroke:#67d8b2,color:#fff;
  classDef aws fill:#3a2a16,stroke:#ffc857,color:#fff;
  classDef response fill:#2a1839,stroke:#c792ea,color:#fff;
  classDef change fill:#3b1d27,stroke:#f78fb3,color:#fff;
  classDef gov fill:#1d2d40,stroke:#93c5fd,color:#fff;
  class OP,GHA,CLI,DASH surface;
  class SCAN,RW,CHECKS,POLICY,EXC,REPORT assess;
  class NET,HP,MON,INS,CT,AUD aws;
  class SCHED,SL,SR,RULE,RT,RL,STATE,ACT,OUT,DLQ,ALARM response;
  class WF,REM,CONF,RB,VERIFY,AUDIT change;
  class CI,IAC,SEC gov;
```

## Honeypot and telemetry platform

The Terraform lab deploys isolated networks and decoys:

| Component | Repository behavior |
|---|---|
| Linux/Cowrie | Optional EC2 Cowrie decoy; TCP 22 listener; Cowrie/system/health log groups |
| Web decoy | Optional Flask decoy; TCP 80 listener; access/system/health telemetry |
| Windows decoy | Optional Windows listener(s), TCP 3389 and optionally TCP 445; security/system/Sysmon/PowerShell/health telemetry |
| Networking | One isolated VPC per enabled decoy design, public listener subnets, routes, decoy security groups and unrouted private subnets |
| Monitoring | CloudWatch log groups and saved Logs Insights query definitions |
| Security | Management CloudTrail, audit S3 destination, SNS, budgets/alarms and optional services |

Listener exposure is intentional where configured. An EC2 public-ingress
finding must be interpreted using its port, security-group name, CIDR, and
exception record.

### CloudWatch Logs

Saved detection queries cover Cowrie failed login, command execution,
post-exploitation patterns, web path scanning, and Windows security/Sysmon/
PowerShell scenarios. These are Logs Insights definitions, not a
claim that every query runs continuously or that every metric-filter alarm
is deployed.

Windows XML parsing and the actual CloudWatch Agent output from the target AMI
must be validated before relying on field extraction.

Credential-related Cowrie records may contain sensitive attacker-submitted
material. Logs and access should be restricted and retention short.

## Python package and scanner

The `aws-aegisforge` package requires Python 3.12+, boto3, and PyYAML.
Optional dashboard dependencies add FastAPI and Uvicorn.

### Scanner dispatch

`scan_account()`:

1. rejects regions other than `us-east-1`;
2. obtains STS caller identity;
3. creates boto3 service clients;
4. wraps clients in `ReadOnlyAWSClient`;
5. executes registered checks;
6. records findings and per-check status;
7. calculates risk;
8. builds the internal posture summary;
9. returns report data for CLI/report handlers.

### Read-only wrapper

`ReadOnlyAWSClient` allowlists read prefixes (`Get`, `List`, `Describe`)
and explicitly allows CloudTrail `LookupEvents` and Logs
`FilterLogEvents`. Mutation/unsupported operations raise
`ReadOnlyAWSError`. It is a code boundary and can block accidental mutation;
it does not replace IAM deny controls or organization/service policy.

### Check domains

| Domain | Representative checks |
|---|---|
| IAM | password policy, access-key age/state, attached and inline policy patterns, trust-policy and privilege-escalation review |
| S3 | public access block, ACL/policy context, transport policy, encryption, and versioning |
| EC2/EBS | public ingress, public-addressed instances, volume/public snapshot encryption, regional default EBS encryption |
| VPC | public-addressed subnets with internet routes and active flow-log delivery |
| CloudTrail | trail/status/delivery/multi-region/log validation/KMS/event-selector review |
| KMS | eligible key rotation and wildcard-principal policy review |

The scanner's bounded checks are not a complete AWS configuration or
effective-permissions model.

## Policy, severity, and exceptions

`config/severity-policy.yaml`:

| Severity | Weight | Gate |
|---|---:|---|
| CRITICAL | 25 | FAIL |
| HIGH | 15 | FAIL |
| MEDIUM | 7 | WARN |
| LOW | 2 | REPORT |
| INFORMATIONAL | 0 | REPORT |

Gate and report behavior should be read together with check API/permission
errors. An incomplete scan must not become a false “clean” result.

`config/exceptions.yaml` contains owner/evidence-linked listener exceptions:

| Port | Reason |
|---|---|
| 22 | Cowrie SSH decoy |
| 80 | Web decoy |
| 3389 | Windows RDP decoy |
| 445 | Optional Windows SMB decoy |

Matching is based on check ID, resource pattern, group name/evidence, port,
and validity metadata. Exceptions can expire or become invalid; alerting and
response code must not invent independent suppression rules.

CRITICAL exception handling follows repository exception-engine rules and
must be verified if alert dedupe is added.

## Reporting and dashboard

Reports should preserve:

- scan identity/time/region/account;
- findings and evidence;
- check status and coverage;
- exceptions applied/violations;
- risk score and gate;
- framework mappings;
- remediation audit context where relevant.

Private reports may contain full account IDs for accurate joins. Published
artifacts and dashboard display should mask IDs where full identity is not
required. Private S3 reports and audit objects remain sensitive even if
JSON is not secret-bearing.

The dashboard is loopback-oriented FastAPI/SQLite software. It can import
local reports/investigation/remediation records and optionally import one S3
object at startup. Local live scan is separate and must be explicitly enabled.
S3 import is not continuous refresh or alerting.

## Cloud-native scheduled scanner

The optional `terraform/modules/aegisforge` module creates:

- private, versioned reports S3 bucket;
- dedicated read-only/report-writing Lambda role;
- scheduled scanner Lambda;
- CloudWatch log group;
- EventBridge schedule;
- Lambda invoke permission.

The feature is disabled by default. The reports bucket has public-access
blocking and lifecycle/versioning controls in Terraform.

The scheduled Lambda is separate from the CloudTrail response Lambda. The
same Python source file can contain dispatch branches, but IAM and Terraform
deployment should remain separate.

Current alerting gaps:

- no complete deduplicated CRITICAL/HIGH finding summary;
- no separate complete scan-error/incomplete-check notice;
- no persistent finding fingerprint state;
- no final normalized scanner/remediation SNS format.

## CloudTrail response plane

The optional response plane in `terraform/modules/security` uses the existing
management trail and EventBridge rather than creating a second trail.
An opt-in rule routes selected management events:

- S3 ACL/policy/PAB account/bucket events;
- EC2 ingress/security-group rule events;
- StopLogging/DeleteTrail/UpdateTrail/PutEventSelectors.

### Handler principles

- failed API calls are ignored for remediation;
- current state is checked before change;
- CloudTrail alert-only events are not guessed into a restoration policy;
- S3 allowlists are respected;
- security-group remediation targets only configured ports/ranges and public
  CIDRs;
- protected decoy security-group IDs/names are supplied to the Lambda;
- apply mode is opt-in and DRY_RUN defaults to true;
- retries/duplicates require state and outcome handling;
- execution-role sessionIssuer loop prevention is handled when ARN metadata is
  available.

StopLogging should call or propose StartLogging only according to current
state and dry-run policy. If logging/delivery is unavailable, no handler
can prove or restore the trail from an event it never receives.

DeleteTrail, UpdateTrail, and PutEventSelectors should remain alert/operator
review unless a separately designed and tested restoration policy exists.

### Live concerns

- CloudTrail/EventBridge propagation latency;
- events missing when logging/delivery is disabled;
- account-level S3 PAB through S3 Control;
- exact EC2 permission/range representation;
- duplicate at-least-once delivery;
- protected SG parity and tags/names;
- role ARN/sessionIssuer behavior;
- SNS topic policy and subscriptions;
- SQS EventBridge DLQ policy;
- Lambda retry and error alarm semantics.

## Alerting and reliability

The existing SNS topic can receive CloudWatch alarms and selected EventBridge
targets. The response plane includes Lambda/SNS/DLQ/error-alarm resources.
GuardDuty, Security Hub, and Config are optional and not required for the core
response rule.

SNS alert text must not contain raw logs or secrets. Where account masking is
required, private report/audit objects can retain full IDs for joins.

Reliability components:

- EventBridge retry policy and target age;
- Lambda asynchronous/DLQ configuration;
- SQS DLQ;
- SNS immediate target;
- Lambda errors alarm;
- state checks for idempotency.

An SNS target is independent from Lambda success. It improves immediate
visibility but is not an incident-management or guaranteed delivery system.
Email subscriptions require confirmation and protocol/provider limitations
should be reviewed.

## Manual remediation

Manual remediations are in `aegisforge/remediator.py` and dispatched from CLI/
GitHub workflows. Supported actions should be read from the code/CLI rather
than an approximate README table.

Typical controls:

1. reason/change reference;
2. exact account confirmation;
3. exact resource and action confirmation;
4. protected-resource deny-list;
5. rollback state capture;
6. apply;
7. post-change verification;
8. JSONL actor/time/result audit.

Manual remediation is separate from the CloudTrail response Lambda and should
not be described as the same approval plane.

The manual remediator's protected-resource policy and response-handler
allow/deny logic require explicit parity tests, especially for decoy
security groups and listeners.

## Terraform architecture

### Root and environment

The root `terraform/` composes `terraform/environments/dev`, which composes
repository-local modules. The lab is constrained to `us-east-1`.

### Modules

| Module | Responsibility |
|---|---|
| `networking` | VPCs, subnets, routes, decoy SGs and optional flow logs |
| `monitoring` | Honeypot CloudWatch log groups and saved query definitions |
| `iam` | Honeypot instance profile/roles and log/SSM permissions |
| `linux-honeypot` | Optional Cowrie EC2 |
| `web-honeypot` | Optional Flask decoy |
| `windows-honeypot` | Optional Windows decoy |
| `security` | Trail/bucket/SNS/budgets/alarms/optional services/response plane |
| `aegisforge` | Optional scheduled scanner |
| `iam/oidc-role` | Reusable bounded OIDC role |

Separate roots exist for:

- bootstrap state bucket;
- GitHub OIDC;
- the main lab;
- live fixtures.

Each has different state/credentials and should not be destroyed or migrated
casually.

## CI/CD and GitHub OIDC

The security gate workflow runs:

- pip-audit;
- Checkov;
- Ruff;
- Python pytest;
- Terraform security-contract pytest;
- TFLint;
- Trivy;
- Gitleaks;
- Terraform format/validate;
- bootstrap/OIDC/static validation;
- policy check.

Separate workflows cover scheduled/manual posture scan, S3 remediation,
Terraform plan/apply, and destroy.

GitHub repository variables, OIDC trust subjects, environments, branch
protection, and workflow permissions are operational controls. A workflow
file alone does not prove credentials or trust relationships are configured.

Pull request mutation workflows should remain prohibited or tightly isolated;
workflow permissions and `pull_request_target` behavior require review.

## Threat detection and investigation

The detections directory contains CloudWatch Logs Insights SQL-like
definitions. They are not continuously executed by this repository unless
additional scheduling/query-processing infrastructure is deployed.

The investigation command reads regional CloudTrail Event History and, when
requested, a matching web-honeypot access log group. It correlates events,
reports coverage/gaps, and does not claim CloudTrail Lake, organization-wide,
S3 data-event, or multi-region continuous coverage.

## Security boundaries

```mermaid
flowchart LR
  Scanner[Read-only scanner role] -->|read APIs| AWS[Assessed AWS]
  Scanner -. no mutation .-> AWS
  Manual[Manual remediator role] -->|exact approved actions| AWS
  Response[Response Lambda role] -->|limited state/read/mutation| AWS
  Cloud[Scheduled scanner role] -->|posture reads/report writes| S3R[Report S3]

  classDef read fill:#15372f,stroke:#67d8b2,color:#fff;
  classDef mut fill:#3b1d27,stroke:#f78fb3,color:#fff;
  class Scanner,Cloud,AWS,S3R read;
  class Manual,Response mut;
```

The response Lambda and manual remediator are separate from the posture
scanner. This separation is organizational/permission control, not a guarantee
that every resource pattern is correctly protected.

## Identity and least privilege

The manual and response planes require separate roles and narrowly scoped
actions. Example controls:

- scanner: read-only APIs plus report writes if scheduled;
- response: describe/get and specific Put/Revoke/Start actions;
- response SNS: Publish to one existing alert topic;
- response audit: PutObject in one remediation prefix;
- response DLQ: SendMessage from Lambda/EventBridge as applicable;
- manual: exact action allowlists and separate environment/OIDC trust.

IAM resource scoping must be reviewed. EC2 revoke, CloudTrail, account PAB,
and other APIs may require wildcard or account-resource constraints that
need AWS-specific validation.

## Cost model

| Area | Cost consideration |
|---|---|
| EC2/honeypots | instance runtime, EBS, public IPv4/network as applicable |
| CloudWatch Logs | ingestion, storage/retention, CloudWatch agent/log volume |
| CloudWatch alarms | alarm periods/resources and notification behavior |
| Lambda | requests and duration |
| EventBridge | rule/event delivery and optional archive/replay features |
| SNS | delivery/protocol and regional pricing/free-tier |
| S3 | objects, requests, lifecycle, and optional replication |
| SQS | DLQ requests/storage |
| AWS optional services | GuardDuty/Security Hub/Config/Flow Logs and usage-based features |
| Budgets | alert configuration, not spending cap |

No fixed estimate in a README should replace current AWS pricing or a
cost-forecast/billing review.

## Operations and safe testing

Before deployment:

1. Confirm account and `us-east-1`.
2. Review backend/state and required variables.
3. Run static tests and format/validate.
4. Review `terraform plan`.
5. Confirm SNS, CloudTrail, and optional feature settings.
6. Keep response disabled/dry-run.
7. Use throwaway resources for live tests.

Safe response tests:

- failed CloudTrail event;
- safe S3 state;
- risky S3 state in dry-run;
- protected decoy SG;
- non-protected SG public ingress;
- duplicate/retry event;
- execution-role loop event;
- logging-off behavior;
- SNS and DLQ behavior;
- apply mode only with operator-approved throwaway resources.

Never use production honeypot listener ports for automated apply testing
unless the exact change and exposure impact are formally approved.

## Teardown

Teardown should be planned and reviewed:

1. disable optional features and plan;
2. review targeted destroy impact;
3. separately review state/audit/report buckets;
4. review external SNS/OIDC resources;
5. confirm S3 force-destroy/lifecycle behavior;
6. remove lab resources only after approval;
7. do not recursively delete repository/workspace/session roots.

Use non-destructive plan review before any destroy workflow. State and audit
cleanup may be outside Terraform's ordinary behavior.

## Known limitations

- Live AWS validation remains pending.
- Unified scheduled scan SNS/dedupe pipeline is incomplete.
- Three verified threshold honeypot metric filters/alarms are incomplete.
- Manual and response protected-resource policies need parity tests.
- CloudTrail logging-off behavior cannot be corrected from a missing event.
- Account PAB, SG revoke, DLQ, and SNS behavior need live AWS verification.
- Broad SG ranges and permission structures require exact API-shape testing.
- No complete organization/multi-account or every-AWS-service coverage claim.
- No persistent cross-invocation dedupe state is implemented.
- Alert quality and latency require live event samples.

## Validation status

| Area | Status |
|---|---|
| Python unit/mock tests | Offline evidence |
| Terraform/Python formatting | Offline/static evidence |
| Terraform contract tests | Offline/static evidence |
| CI IaC/policy tools | Workflow-defined; live account/runner results require review |
| Scanner API behavior | Mock/offline and live AWS pending |
| Manual remediation | Mock/offline and live AWS/rollback pending |
| CloudTrail response | Code/offline tests and live AWS delivery pending |
| SNS/DLQ alarms | Terraform/static and live delivery pending |
| Honeypot telemetry/detections | Historical evidence/live query validation pending |
| Live STS identity | Not verified |

## Repository map

```text
aegisforge/
  aws_readonly.py          Scanner AWS operation allowlist
  checks/                  IAM/S3/EC2/VPC/CloudTrail/KMS checks
  scanner.py               Scanner orchestration
  policy.py/scoring.py     Policy/gates/risk
  exceptions.py            Accepted-risk matching
  reporting.py             Report/evidence output
  investigation.py         CloudTrail/honeypot investigation
  dashboard.py             FastAPI/SQLite dashboard
  remediator.py            Manual remediator
  lambda_handler.py        Scanner/response Lambda dispatch

terraform/
  environments/dev/        Environment composition
  modules/
    networking/
    monitoring/
    iam/
    linux-honeypot/
    web-honeypot/
    windows-honeypot/
    security/
    aegisforge/
  bootstrap-state/
  github-oidc/
  live-fixtures/

config/                    Severity policy, exceptions, mappings
detections/                CloudWatch Logs Insights detections
tests/                     Python tests
terraform/tests/           Terraform contracts
.github/workflows/         CI and operator workflows
docs/                      Evidence and operating notes
```
