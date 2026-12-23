# AegisForge for AWS

**A Cloud Security Posture Management and DevSecOps platform for AWS — with the existing Linux, web, and Windows honeypots as the first audited workload.**

> **At a glance:** read-only AWS posture scanning · optional local scan button or scheduled Lambda scans · private S3 reports · transparent risk scoring · guarded remediation planes · explicit live-evidence labels.

![Status](https://img.shields.io/badge/status-offline%20validated%2C%20live%20AWS%20pending-orange)
![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)

## Problem solved and why it matters

AWS security settings are spread across services such as IAM, S3, EC2, VPC,
CloudTrail, and KMS. Reviewing them manually makes it easy to miss risky
permissions, public exposure, or logging and encryption gaps. In this repository,
there is an extra challenge: the honeypots intentionally expose selected ports,
so a finding needs context rather than being silently ignored or treated as a
failed deployment.

AegisForge makes that review repeatable. It checks a defined set of AWS
configurations, explains findings with evidence and risk levels, records
approved exceptions for intentional honeypot exposure, and provides reports
that can be reviewed locally or used in CI. Optional guarded remediation keeps
changes separate from discovery.

This matters because operators get a clearer, auditable view of what was
checked, what needs attention, and what was intentionally accepted. Scheduled
posture findings are not, in the implemented scan path, sent to remediation
automatically. The posture scanner is read-only. A separate opt-in CloudTrail
response Lambda is present in the Terraform code and can be configured for
dry-run or apply behavior; it is not an extension of the scheduled scanner's
read-only role. Do not interpret repository presence or Terraform plans as live
proof. The project is offline-tested, but live AWS behavior is not yet verified.

## Challenges encountered and how they were addressed

- **Expected honeypot exposure looked like a security defect.** The scanner
  reports exposed listeners, while expiring, owner-approved exceptions record
  which exposures are intentional. Other findings remain visible.
- **A scanner must not become an accidental change tool.** Scheduled posture
  scanning is read-only. The manual remediator remains a separate, guarded
  workflow. The opt-in CloudTrail response plane is a separate Terraform Lambda
  role and is not granted to the scheduled scanner.
- **CloudTrail response and scan findings are different control planes.**
  Scan findings should not silently become AWS changes. CloudTrail EventBridge
  response is opt-in, defaults to dry-run in the Terraform variables, and has
  separate state checks and audit/SNS outputs. Live behavior remains
  unverified.
- **Reports need to be useful without leaking account identity.** Local reports
  retain full account IDs for accurate joins; published reports mask them, and
  the dashboard masks IDs in its UI. Private S3 reports are treated as sensitive.
- **Different scan workflows have different operational needs.** The dashboard
  can import existing reports, optionally scan locally, or load a scheduled
  Lambda report from S3; cloud scheduling is opt-in and disabled by default.
- **Live AWS validation could not be completed.** The available AWS token was
  rejected (`InvalidClientTokenId`), and Terraform provider initialization was
  also blocked locally. Offline tests and formatting pass, but live identity,
  deployment, permissions, and scan results remain open—not claimed as solved.

## Why AegisForge

AegisForge separates posture discovery from change:

1. A read-only boto3 scanner detects configuration weaknesses.
2. A transparent policy engine scores and gates findings.
3. JSON and JSONL reports preserve account, resource, disposition, and scan evidence.
4. A separate, explicitly guarded remediator performs one reversible AWS action at a time.
5. Existing Terraform, OIDC, plan guards, and CloudWatch honeypot telemetry remain the audited implementation baseline.

The implementation package and CLI are named `aegisforge`; the project is
branded **AegisForge for AWS**.

## Platform capabilities

| Area | Implemented scope |
|---|---|
| IAM | Password baseline, inactive and long-lived access keys, attached user/group/role policy analysis, scoped wildcard and administrator grants, selected privilege-escalation combinations, and cross-account or wildcard role trust |
| S3 | Account/bucket Public Access Block, public ACLs/policies, insecure-transport policy, default encryption, and versioning |
| EC2/EBS | Internet-wide security-group ingress, public-addressed instances, unencrypted volumes, public snapshots, and regional default encryption |
| VPC | Publicly addressed subnets with internet-gateway routes and active flow-log delivery |
| CloudTrail | Trail presence/logging, delivery errors, multi-region coverage, log validation, KMS encryption, and management-event selectors |
| Threat detection | Read-only CloudTrail detections plus opt-in web-honeypot CloudWatch Logs detections, coverage reporting, and a correlated timeline |
| KMS | Eligible customer-managed key rotation and wildcard-principal key policies |
| Risk | CRITICAL/HIGH fail, MEDIUM warn, LOW/INFORMATIONAL report, with finding deduplication |
| Reporting | Scan JSON/JSONL and investigation JSON, internal posture summary, coverage gaps, framework-mapping status, and masked CI artifacts |
| Dashboard | Loopback-only FastAPI + SQLite dashboard for imported reports, optional confirmed local scans, and optional S3 report imports |
| Scheduled scanning | Optional Terraform-managed EventBridge schedule, read-only Lambda scanner, and private versioned S3 report bucket; disabled by default |
| Alerting | Existing SNS alert topic and CloudWatch/Lambda/CloudTrail response alarms are Terraform code paths; a unified scheduled-scan finding summary and account-masking format are not yet implemented |
| Remediation | Manual dry-run-first reversible fixes with rollback capture, protected-resource deny-list, exact confirmations, and audit JSONL; separate opt-in CloudTrail response plane is Terraform code and defaults to dry-run |
| IaC/CI | Checkov, TFLint, Trivy config scan, Gitleaks, pip-audit, Terraform fmt/validate, Ruff, pytest, and AegisForge policy enforcement |

## Two-tool security boundary

| Component | Credentials | AWS mutation |
|---|---|---|
| Scanner | Dedicated read-only OIDC role or short-lived boto3-chain credentials | Never |
| Remediator | Separate `terraform-remediate` role | Only the explicitly named, reversible action |

The posture scanner is wrapped by an operation allowlist. It and the
investigation command use read-only APIs only; investigation adds CloudTrail
`LookupEvents` and, when explicitly requested, CloudWatch Logs
`FilterLogEvents`. Neither generates credential reports or invokes AWS
mutation APIs.

Run a regional CloudTrail investigation, optionally including web-honeypot
access telemetry, over the previous day:

```powershell
python -m aegisforge investigate `
  --region us-east-1 `
  --lookback-hours 24 `
  --honeypot-web-log-group /honeypot/dev/web/access `
  --json-out aegisforge-investigation.json
```

Event History is limited to 90 days per Region and does not include CloudTrail
Lake queries or S3 data events. CloudWatch honeypot ingestion is opt-in and
requires the exact access log-group name; requested-source errors and parsing
gaps are reported rather than treated as an empty result.

## The first audited workload

The three existing Terraform decoys remain the first posture-audit target:

- Cowrie SSH decoy on TCP 22
- Flask web decoy on TCP 80
- Windows RDP/optional SMB decoy on TCP 3389/445

Public honeypot listeners are intentionally reported by the scanner. `config/exceptions.yaml` records each accepted TCP 22/80/3389/445 exposure as an expiring, owned, evidence-linked accepted risk — never as a false claim that the workload is secure.

## Evidence policy

Every feature must use exactly one evidence label:

| Label | Meaning |
|---|---|
| **Live-verified** | Proven with real AWS API calls and redacted evidence |
| **Unit-tested** | Proven for pure logic only |
| **Mock-tested** | Offline regression only; not live-AWS proof |
| **Not yet tested** | No claim is made until live or unit evidence exists |

Live AWS evidence is currently absent. The existing credentials used in local validation produced `InvalidClientTokenId`, and no AWS resource was created or modified.

Mock/unit tests prove code paths and error handling only. They do not prove AWS support or live posture.

## Validation status

- `python -m pytest -q`: 107 passed, 58 subtests passed.
- `python -m ruff check aegisforge tests`: passed.
- `terraform fmt -recursive`: passed. Terraform validation is pending: local
  provider initialization could not complete because AWS credentials were
  invalid and the archive provider was unavailable.
- The opt-in live-fixture Terraform root was not applied.
- Live STS identity, permission-denial, fixture scan/remediation/rollback, post-teardown residue, and redacted AWS CLI evidence remain open.
- Gitleaks pre-commit environment setup remains incomplete locally; its CI action is configured.
- Checkov, TFLint, Trivy, and Gitleaks were not fully available in the local PATH and have not all been run locally.

The scan report includes a security summary. It distinguishes
`NO_FINDINGS_IN_ASSESSED_CHECKS` from compliance, labels incomplete checks,
and reports framework mapping limitations. The existing CIS control references
are legacy and versionless; the current CIS page lists Benchmark 7.1.0, but its
control text has not been verified here, so no CIS control is asserted as
mapped. AWS Well-Architected grouping is a thematic crosswalk, not a compliance
attestation. NIST CSF 2.0 is reported as unmapped until an exact, reviewed
crosswalk is available.

Pass `--remediation-audit <path>` to include JSONL action counts for records
whose full account ID exactly matches the scanned account:

```powershell
python -m aegisforge scan --remediation-audit aegisforge-remediation.jsonl
```

See [the technical guide](README-DETAILS.md#validation-status) for the feature matrix and current limitations.

## Severity and exception policy

The single source of truth is [`config/severity-policy.yaml`](config/severity-policy.yaml):

- CRITICAL: fail
- HIGH: fail
- MEDIUM: warn
- LOW: report only
- INFORMATIONAL: report only

Exceptions live in [`config/exceptions.yaml`](config/exceptions.yaml). Each entry requires:

- check ID
- resource
- owner
- reason
- created date
- expiry no more than 90 days later
- evidence or design-document link
- named approver and a GitHub pull-request approval reference

Malformed, expired, or unapproved exceptions fail the gate. Critical findings
cannot be excepted; approved exceptions for other severities appear explicitly
in reports as accepted risk. The offline policy validation command is
`python -m aegisforge policy-check`.

## Quick start

No AWS credentials are required for the offline suite.

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest tests/test_phase1_baseline.py -v
python -m ruff check aegisforge tests
python -m unittest discover -s tests -v
python -m unittest discover -s terraform/tests -v
terraform fmt -check -recursive
```

Use the Python 3.12 environment that provides boto3 and the pinned dev dependencies.

### Local security dashboard

By default, the dashboard reads imported local report files and its SQLite
database without contacting AWS. Start it with imported JSON/JSONL reports
(repeat an import option to add multiple reports):

```powershell
python -m aegisforge dashboard `
  --scan-report aegisforge-report.json `
  --investigation-report aegisforge-investigation.json `
  --remediation-audit aegisforge-remediation.jsonl
```

It binds to `127.0.0.1` by default, masks AWS account IDs in the UI, and serves
the dashboard at `http://127.0.0.1:8000`. Only loopback binding is supported;
do not expose this unauthenticated dashboard to a network.
The dashboard also provides latest-report exports in JSON, JSONL, CSV (findings),
and self-contained HTML. CSV formula-leading cells are escaped.
To show the **Run AWS scan** button, explicitly enable local live scanning:

```powershell
python -m aegisforge dashboard --enable-live-scan
```

Clicking the button uses the process's normal boto3 credential chain and invokes
the read-only scanner for `us-east-1`; the report is imported into the dashboard
SQLite database, then the page refreshes. The button is hidden unless explicitly
enabled, and the scan endpoint rejects non-loopback and cross-origin requests.
No credentials are sent to the browser and no remediation is performed.

For dashboard imports, create scan and investigation reports locally without
`--published`; those reports contain full account IDs and must remain private.
The CI workflow continues to upload masked artifacts, which the dashboard
intentionally rejects. The dashboard shows the latest scan and matching
investigation for that account, including timeline entries and
CloudWatch/CloudTrail coverage status and errors.

To include the Terraform web honeypot's access telemetry in an investigation:

```powershell
python -m aegisforge investigate --honeypot-web-log-group /honeypot/dev/web/access
```

This performs read-only CloudTrail and CloudWatch Logs queries. The GitHub OIDC
scan role grants `logs:FilterLogEvents` only for matching honeypot web access
log groups; the scheduled GitHub scan workflow runs posture scanning, not this
investigation command. The investigation report can be imported into the local
dashboard with `--investigation-report aegisforge-investigation.json`.

### Local CLI

The scanner requires short-lived MFA-protected or OIDC credentials obtained
through boto3's default credential chain. Omit `--published` for private local
reports intended for the dashboard; the GitHub scan workflow sets it for
masked artifacts:

```powershell
python -m aegisforge scan `
  --region us-east-1 `
  --exceptions config/exceptions.yaml `
  --json-out aegisforge-report.json
```

The remediator is dry-run by default:

```powershell
$env:AEGISFORGE_REMEDIATION_BUCKETS = "approved-fixture-bucket"
python -m aegisforge apply-action enable-s3-versioning `
  --resource approved-fixture-bucket `
  --expected-account 123456789012 `
  --confirm-account 123456789012 `
  --reason "Approved change request" `
  --confirm-action ENABLE_S3_VERSIONING:approved-fixture-bucket
```

For live verification, use `--apply` only after exact resource/action approval. Rollback commands and pre-change rollback files are required; no live AWS mutation is performed by this repository in an offline run.

## Architecture

```mermaid
flowchart LR
  Operator["Operator"]
  Repository["GitHub repository"]

  subgraph Actions["GitHub Actions"]
    Static["Static security gate<br/>Terraform fmt/validate · Checkov · TFLint<br/>Trivy · Gitleaks · pip-audit · Ruff/pytest · policy"]
    ScanWorkflow["Scheduled / manual posture scan<br/>publishes masked report"]
    TerraformWorkflow["Reviewed Terraform plan/apply/destroy"]
    RemediationWorkflow["Manually approved remediation"]
  end

  subgraph Trust["Separate execution and OIDC roles"]
    OIDC["GitHub IAM OIDC"]
    ScannerRole["Read-only scanner role"]
    LambdaRole["Scheduled scanner Lambda role<br/>read-only + report write"]
    TerraformRole["Terraform deployment role(s)"]
    RemediatorRole["Restricted remediator role"]
  end

  subgraph Platform["AegisForge Python package: aegisforge"]
    Session["Boto3 credential providers<br/>OIDC · Lambda role · local chain"]
    Scanner["Posture scanner<br/>read-only wrapper + check registry"]
    Investigator["Local investigation CLI<br/>boto3 default credential chain"]
    Policy["Severity / exception / reporting policy"]
    Reports["Scan JSON/JSONL<br/>Investigation JSON"]
    LocalReports["Local full-account-ID reports"]
    MaskedReports["Masked CI artifacts"]
    Remediator["Plan / explicitly approved apply<br/>rollback capture + verification"]
    Dashboard["Local dashboard<br/>FastAPI + SQLite · optional live scan / S3 import"]
  end

  subgraph AWS["AWS account / configured region"]
    Identity["STS / IAM"]
    PostureResources["S3 / EC2 / EBS / VPC / CloudTrail / KMS"]
    TrailEvents["CloudTrail Event History<br/>management events"]
    WebLogs["CloudWatch Logs<br/>honeypot web access group"]
    EventSchedule["Optional EventBridge schedule"]
    ScannerLambda["Optional scheduled scanner Lambda"]
    ReportBucket["Private versioned report bucket"]
    subgraph HoneypotLab["FIRST AUDITED WORKLOAD · Terraform Honeypot Lab"]
      direction LR
      CowrieSG["Cowrie security group<br/>TCP 22 accepted risk"]
      Cowrie["Linux EC2 · Cowrie SSH"]
      WebSG["Web security group<br/>TCP 80 accepted risk"]
      Web["Linux EC2 · Flask web decoy"]
      WindowsSG["Windows security group<br/>TCP 3389 / optional 445 accepted risk"]
      Windows["Windows EC2 · RDP / optional SMB"]
      WebAgent["CloudWatch agent<br/>ships JSON access logs"]
      CowrieSG -->|"attached to"| Cowrie
      WebSG -->|"attached to"| Web
      WindowsSG -->|"attached to"| Windows
      Web -->|"writes access events"| WebAgent
    end
  end

  Repository --> Static
  Repository --> ScanWorkflow
  Repository --> TerraformWorkflow
  Repository --> RemediationWorkflow
  ScanWorkflow -->|"id-token: write"| OIDC
  TerraformWorkflow -->|"id-token: write"| OIDC
  RemediationWorkflow -->|"id-token: write"| OIDC
  OIDC --> ScannerRole
  LambdaRole --> ScannerLambda
  OIDC --> TerraformRole
  OIDC --> RemediatorRole
  ScannerRole -->|"short-lived credentials"| Session
  Session --> Scanner
  Dashboard -->|"same-origin POST /api/scan when enabled"| Scanner
  EventSchedule --> ScannerLambda
  ScannerLambda -->|"role credentials"| Session
  Scanner --> Identity
  Scanner -->|"read-only posture checks"| PostureResources
  Scanner -->|"checks exposure configuration"| CowrieSG
  Scanner -->|"checks exposure configuration"| WebSG
  Scanner -->|"checks exposure configuration"| WindowsSG
  Operator -->|"local CLI + short-lived credentials"| Investigator
  Investigator -->|"LookupEvents"| TrailEvents
  Investigator -.->|"FilterLogEvents only when requested"| WebLogs
  WebAgent --> WebLogs
  Scanner --> Policy
  Investigator --> Policy
  Policy --> Reports
  Reports -->|"local default"| LocalReports
  Reports -->|"CI uses --published"| MaskedReports
  LocalReports -->|"explicit local import"| Dashboard
  ScannerLambda -->|"dated + latest reports"| ReportBucket
  ReportBucket -->|"optional S3 report import"| Dashboard
  Dashboard -->|"SQLite + JSON/JSONL/CSV/HTML exports"| Operator
  TerraformRole -->|"approved infrastructure changes"| PostureResources
  TerraformRole --> WebLogs
  RemediationWorkflow --> Remediator
  RemediatorRole -->|"short-lived credentials"| Remediator
  Operator -->|"exact resource/action approval"| Remediator
  Remediator -->|"allowlisted mutations only"| PostureResources
  Remediator --> Reports
```

The posture scanner and investigator use read-only APIs; web-log ingestion is
opt-in. The dashboard's local scan button is hidden unless explicitly enabled;
when used, it makes read-only calls from the local Python process. The optional
scheduled scanner uses a separate Lambda role and private S3 reports.
Remediation and Terraform deployment use separate roles and require their
respective approvals. Dashboard file imports are local, while S3 import makes
one read request when the dashboard starts. The scheduled scanner workflow does
not automatically run investigations.
The diagram shows intended Terraform-defined paths, not proof that resources,
OIDC trust, permissions, or log delivery are currently live. Honeypot listener
exposures are recorded as accepted risks, not proof that the workload is secure.

### Cloud-native scheduled scanner

Set `enable_cloud_scanner=true` to plan the optional cloud-native scan path:

```powershell
terraform plan -var='enable_cloud_scanner=true' -var='cloud_scanner_schedule=rate(1 hour)'
```

Use the existing private tfvars for other required Terraform inputs. Review the
plan and account-specific costs before applying it.

Terraform creates a private, versioned, TLS-only S3 report bucket, a Lambda
scanner with a dedicated read-only role, and an EventBridge schedule. The Lambda
uses the existing `aegisforge.scanner` implementation, writes dated reports
and `aegisforge/latest.json`, and cannot call remediation APIs.
This optional path has not been applied or live-verified; the local Terraform
provider validation is also pending.

The reports contain full AWS account IDs, so keep the bucket private and handle
downloads as sensitive local files. Read the latest report into the loopback-only
dashboard with:

```powershell
python -m aegisforge dashboard `
  --s3-bucket <bucket-from-terraform-output> `
  --s3-key aegisforge/latest.json
```

The dashboard downloads the object once at startup; this import option does not
schedule or start the cloud scanner, and the dashboard does not perform
remediation. The optional local **Run AWS scan** button is separate; enable it
with `--enable-live-scan` as described above. Keep the report bucket private
because reports contain full account IDs. Lambda, EventBridge, CloudWatch Logs,
and S3 usage may incur charges; review current pricing before enabling the
feature.

### Alerting and CloudTrail response status

The security Terraform module has an existing SNS alerts topic. GuardDuty,
Security Hub, and Config resources remain optional and are separate from the
core CloudTrail response path. The repository also contains an opt-in
CloudTrail EventBridge rule and response Lambda in `terraform/modules/security/`;
the response Lambda currently uses a separate execution role and an existing
management trail rather than requiring a new trail.

The following should not yet be described as implemented:

- A scheduled-scan handler summary that deduplicates unchanged findings and
  publishes one SNS summary for new, non-excepted CRITICAL/HIGH findings.
- A separate SNS notice for scan errors/incomplete checks.
- One shared account-masked scanner/remediation SNS message format.
- Persistent scheduled-scan finding state in the reports bucket.
- Up to three verified CloudWatch metric filters and alarms for existing
  honeypot log groups.
- Explicit response-handler protection of the decoy security groups and ports
  22/80/3389/445 equivalent to the manual remediator's protected-resource
  policy.

These are planned control improvements, not live-validated features. Until
they are implemented and tested, operators should review raw reports and
CloudWatch/SNS behavior directly.

## Live fixture and teardown policy

The opt-in [`terraform/live-fixtures/`](terraform/live-fixtures/) root is designed for separately approved true-positive proof:

- unattached TCP 22 security group
- unattached wildcard IAM policy
- empty S3 fixture with Public Access Block and versioning off
- optional weak account password policy
- optional IAM user and access key

No live fixture may be created until the operator explicitly approves:

1. exact AWS resources;
2. account-specific cost impact;
3. Free Tier assumptions not made;
4. original password policy/key state;
5. apply and destroy commands;
6. residual-resource cleanup.

Destruction and residue verification are separate from implementation.

## Cost and Free Tier

No AWS resource was created for this repository evolution. The project expects **$0 implementation cost**.

- Never assume Free Tier eligibility; verify the account Billing console.
- No NAT gateway, load balancer, RDS, extra EC2, or extra CloudTrail trail is provisioned.
- GuardDuty, Security Hub, AWS Config, and VPC Flow Logs remain off and are not dependencies.
- Findings and remediation audit output remain local or in CI artifacts, not
  CloudWatch; optional CloudWatch access logs are an investigation input.
- Budget alerts do not cap spending.
- Existing and recommended spend controls should include the USD 5 monthly budget plus a separately approved USD 1 early-warning budget and forecasted-spend alert.

Before any billable AWS action, report resource, cost, and destroy steps and wait for explicit approval.

## Repository layout

```text
aegisforge/              # Scanner, policy, reports, remediator
tests/                      # Product pytest/unittest regression coverage
terraform/                  # Honeypot, OIDC, state, and live fixture roots
terraform/ssm/              # Systems Manager command payloads and usage notes
terraform/live-fixtures/    # Opt-in, never-applied insecure fixtures
config/                     # Severity, exceptions, CIS mapping, IAM policy
docs/                       # Progress, evidence, methodology, and Checkov review
.github/workflows/          # Pinned, minimal-permission CI and OIDC workflows
detections/                 # Existing CloudWatch Logs Insights detections
docs/deployment-evidence/   # Historical redacted honeypot evidence
```

## Repository safety

- Core honeypot code and Terraform module layout remain unchanged.
- Supporting SSM payloads are grouped under `terraform/ssm/`.
- GitHub Actions use commit-SHA action pins and OIDC, not long-lived AWS keys.
- No `pull_request_target` workflow or Terraform/remediation mutation in pull requests.
- Reports mask account IDs by default in published artifacts.
- Credentials and secrets are never accepted as CLI values or committed configuration.

## Recruiter and interview summary

AegisForge demonstrates:

- AWS identity and least-privilege engineering
- Modular boto3 security automation
- Transparent risk scoring and explicit framework-coverage limitations
- Shift-left Terraform and Python CI/CD
- Reversible remediation with protected-resource controls
- OIDC deployment boundaries and environment review gates
- Evidence discipline and honest live/offline status reporting

The repository should be described as a working implementation with offline proof and live-AWS verification pending — not as a fully live-verified production CSPM.

## Author

**Oludemi Joshua** · Cybersecurity · Cloud Security · Blue Team · Security Automation
