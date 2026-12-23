# AegisForge for AWS — Technical Guide

**AegisForge implementation package · AWS cloud posture, detection, reporting, and guarded remediation**

> Start with the [one-minute project overview](README.md). This guide contains architecture, implementation boundaries, operating procedures, evidence labels, cost rules, and current validation status.

![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/live%20AWS-not%20verified-orange)

> [!WARNING]
> AegisForge is not yet live-verified against a real account. Offline unit/mock
> tests prove implementation behavior, not AWS support or real-resource
> posture. No AWS resource was created or modified while evolving this repository.
> Do not interpret historical honeypot screenshots or redacted telemetry as live
> proof of the AegisForge scanner or remediator.

## Contents

- [Project identity](#project-identity)
- [Problem solved and value](#problem-solved-and-value)
- [Challenges encountered and responses](#challenges-encountered-and-responses)
- [Objective and scope](#objective-and-scope)
- [Architecture](#architecture)
- [Scanner design](#scanner-design)
- [Finding and severity model](#finding-and-severity-model)
- [Exceptions and accepted risk](#exceptions-and-accepted-risk)
- [Reporting and evidence](#reporting-and-evidence)
- [Security dashboard](#security-dashboard)
- [Threat detection and investigation](#threat-detection-and-investigation)
- [Remediation design](#remediation-design)
- [Live fixture method](#live-fixture-method)
- [OIDC and CI/CD](#oidc-and-cicd)
- [Shift-left pipeline](#shift-left-pipeline)
- [Cost and Free Tier rules](#cost-and-free-tier-rules)
- [Quick start](#quick-start)
- [Honeypot workload](#honeypot-workload)
- [Repository layout](#repository-layout)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Definition of Done status](#definition-of-done-status)
- [Progress and decisions](#progress-and-decisions)
- [Skills demonstrated](#skills-demonstrated)

## Project identity

**AegisForge for AWS** is the project and recruiter-facing platform name.

- `aegisforge` is the current Python implementation package.
- `Terraform-Honeypot_Lab` is the existing repository and GitHub name.
- The existing Linux, web, and Windows honeypot Terraform remains the first audited workload.
- The Python package and module CLI are named `aegisforge`; the existing
  honeypot Terraform directories remain unchanged.

The name was selected to communicate:

- defense and posture management through “Aegis”;
- repeatable infrastructure and DevSecOps through “Forge”;
- AWS scope without claiming an official AWS product or certification.

## Problem solved and value

### The problem

AWS posture is distributed across identity, storage, compute, networking,
logging, and encryption services. A team may need to inspect IAM policies and
trust relationships, S3 access controls, security-group exposure, CloudTrail
coverage, KMS configuration, and more. Console-by-console reviews and
one-off scripts tend to produce inconsistent results, weak evidence trails,
and unclear prioritization.

This repository's honeypots make that problem concrete. Public listeners on
selected ports are part of the decoy design, but other weaknesses—such as
overly broad permissions or missing protective settings—still need attention.
Treating every finding as a failure would make the intended workload difficult
to assess; ignoring all expected exposure would hide real risk.

### What AegisForge adds

- **Repeatable posture checks:** a boto3 scanner checks a documented, bounded
  set of AWS services and reports per-check status and evidence.
- **Risk and accepted-risk context:** findings are prioritized by policy, while
  expiring, owned, evidence-linked exceptions document approved honeypot
  exposure rather than suppressing findings invisibly.
- **Usable evidence:** JSON/JSONL output, a local SQLite dashboard, optional
  CloudTrail and honeypot-log investigation, and optional scheduled Lambda/S3
  reporting help operators inspect findings over time.
- **Safer change control:** scheduled posture discovery is read-only. Manual
  remediations are separate, dry-run-first, explicitly confirmed, reversible,
  and audited. A separate opt-in CloudTrail response Lambda is Terraform code
  and has a dry-run default, but it is not yet a substitute for the manual
  approval workflow or live-validated control.
- **Earlier feedback:** policy and infrastructure checks can run in CI before
  Terraform changes are applied.

### Why this design

The read-only default reduces the chance that an assessment itself changes a
workload. Splitting remediation into a separate permission boundary means a
scanner credential cannot silently fix or alter the resources it inspects.
Explicit findings, coverage gaps, exceptions, and evidence also help reviewers
decide what to do instead of presenting a single unexplained “secure” score.

This is a focused security-assessment and workflow project, not a complete
commercial CSPM, a guarantee against compromise, or a compliance
certification. Its checks cover a limited service set and approved region.
Offline tests validate code paths; live AWS identity, findings, permissions,
and deployment remain unverified.

## Challenges encountered and responses

| Challenge | Response | Status |
|---|---|---|
| The honeypots intentionally expose SSH, HTTP, RDP, and optionally SMB, so a generic exposure finding can confuse expected decoy behavior with an unreviewed risk. | Keep exposure findings visible and use time-limited, owned, evidence-linked exceptions for approved resources; never blanket-ignore the listener checks. | Implemented and covered by offline tests; live workload behavior is unverified. |
| A posture scanner with broad AWS visibility should not also have permission to change what it assesses. | Restrict scanner API operations to read-only calls, and isolate supported changes behind a separate remediator with dry-run defaults, exact resource/action confirmations, rollback capture, and audit records. | Implemented and mock-tested; live IAM boundaries and rollback are unverified. |
| Reports need full account IDs for correct account-scoped joins, but publishing those IDs can expose account metadata. | Keep full IDs in private local reports and S3 objects; mask published artifacts and the dashboard display, and reject masked reports where full IDs are required for safe joins. | Implemented and tested offline; report storage/access controls still need live verification. |
| A local dashboard, a manual CI scan, and scheduled cloud scans need different runtime and credential models. | Keep local live scanning explicitly opt-in, use the local boto3 credential chain for that path, and use a separate Lambda role plus private S3 storage for the optional scheduled path. Terraform leaves cloud scheduling disabled by default. | Implemented in code and Terraform; the cloud deployment has not been applied. |
| Renaming the implementation from SentinelForge to AegisForge spans Python imports, CLI commands, packaging, workflows, Terraform state/resource names, and report paths. | Update those references together, add a Terraform `moved` declaration for the scanner module address, preserve explicit import options for older report/database paths, and document that external GitHub settings and existing bucket contents require operator review. | Code rename and offline contracts verified; no AWS migration was performed. |
| Live account validation was needed to confirm real AWS permissions and behavior. | Keep the validation gate explicit, run local tests and formatting, and distinguish mocked/code evidence from live proof rather than reporting successful AWS validation. | Still open: the available credentials failed with `InvalidClientTokenId`; local Terraform provider initialization also could not finish because credentials were rejected and the archive provider was unavailable. |

These responses improve repeatability and reduce operational risk, but they do
not prove live AWS correctness. The live scan, deployment, permissions, and
post-teardown checks remain outstanding.

### Package rename and upgrade

The Python import package, module CLI, distribution, Terraform module, Lambda
handler path, workflows, and user-facing references use the AegisForge name.
Update existing invocations and imports:

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m aegisforge --help
```

Python imports now start with `aegisforge`; remediation environment variables
use the `AEGISFORGE_` prefix. The default local dashboard database and new
report/S3 object names also use `aegisforge`. Existing report files can still
be supplied explicitly, and existing databases can be selected with
`--database <path>`.

The Terraform module state address has a `moved` declaration. Resource names,
including the report bucket name, have changed, so review the Terraform plan
before applying. If an earlier scanner bucket contains reports, migrate or
preserve its objects before accepting any bucket replacement. Update GitHub
Actions environment names, repository variables, and IAM role configuration
to match the new workflow and Terraform output names. No AWS migration or
deployment is performed by this rename.

## Objective and scope

The complete objective is to:

1. scan selected AWS services with a read-only boto3 client;
2. map findings to a transparent risk and gate policy, while explicitly
   disclosing framework coverage and unverified mappings;
3. emit JSON and JSONL evidence;
4. perform only explicitly allowlisted, reversible remediation;
5. preserve keyless GitHub Actions deployment and separate role boundaries;
6. provide optional local live scans and scheduled Lambda scans with private S3 reports;
7. maintain Terraform, Python, container-safe, and repository security gates;
8. produce live evidence in `docs/live-evidence/` once AWS approval and credentials are available.

Current implementation scope is intentionally bounded:

| Domain | Implemented checks |
|---|---|
| IAM | Password baseline; inactive console passwords and access keys; long-lived active keys; attached managed/inline user, group, and role policy analysis; wildcard action/resource risk; selected privilege-escalation combinations; cross-account and wildcard role trust |
| S3 | Account/bucket Public Access Block; public ACLs and bucket policies; explicit insecure-transport deny review; default encryption; versioning |
| EC2/EBS | Internet-wide security-group ingress; public-addressed running instances; unencrypted volumes; public snapshots; regional default encryption |
| VPC | Public IP assignment with an effective internet-gateway route; active VPC Flow Log delivery |
| CloudTrail | Regional trail presence/logging; delivery errors; multi-region flag; log validation; KMS encryption; management-event selectors |
| KMS | Eligible customer-managed symmetric-key rotation; wildcard-principal key-policy grants |
| Infrastructure | Terraform fmt/validate, Checkov, TFLint, Trivy config scan, Gitleaks, pip-audit |

The platform does not claim complete AWS coverage, CIS certification, real-time
continuous monitoring, or proof that a workload is secure.

## Architecture

```mermaid
flowchart TB
  Operator["Operator / Security Reviewer"]
  Repo["GitHub Repository"]

  subgraph CI["GitHub Actions - Delivery Boundary"]
    direction LR
    Static["Static security gate<br/>fmt/validate · Checkov · TFLint · Trivy<br/>Gitleaks · pip-audit · Ruff/pytest · policy"]
    ScanJob["Scheduled / manual posture scan<br/>masked report; no investigation"]
    TerraformJob["Protected Terraform plan/apply/destroy"]
    RemediateJob["terraform-remediate Workflow<br/>manual · main · reviewed"]
  end

  subgraph Trust["Execution and OIDC Trust Boundary"]
    direction LR
    GitHubOIDC["GitHub IAM OIDC Provider"]
    ScanRole["Scan Role<br/>read-only"]
    LambdaRole["Scheduled scanner role<br/>posture reads + report writes"]
    TerraformRole["Separate Terraform plan/apply/destroy roles"]
    RemediateRole["Remediation Role<br/>single-action allowlist"]
  end

  subgraph Platform["AegisForge Platform"]
    direction TB

    subgraph Discovery["Discovery Plane - no mutation"]
      direction LR
      Session["Boto3 credential providers<br/>OIDC · Lambda role · local profile"]
      Wrapper["Read-only Operation Wrapper<br/>Get · List · Describe"]
      LocalScan["Optional local scan<br/>same-process scanner call"]
      Registry["Modular Check Registry"]
      Checks["IAM · S3 · EC2/EBS · VPC · CloudTrail · KMS"]
    end

    subgraph Investigation["Threat investigation plane - read-only"]
      direction LR
      Investigator["investigate CLI<br/>CloudTrail + opt-in web access logs"]
      Rules["Threat rules + source coverage"]
      Timeline["Correlated timeline<br/>identity · IP · resources"]
    end

    subgraph Decision["Policy and Evidence Plane"]
      direction LR
      Severity["Severity Policy"]
      Exceptions["Exception Policy<br/>expiry · owner · evidence"]
      Risk["Deduplication + Risk Engine"]
      Framework["Framework summary<br/>CIS unverified · WA thematic · NIST unmapped"]
      Reports["Scan JSON/JSONL<br/>Investigation JSON"]
      LocalReports["Local reports<br/>full account ID"]
      PublishedReports["--published CI reports<br/>masked account ID"]
      Dashboard["Local FastAPI + SQLite dashboard<br/>report imports · optional local scan · S3"]
    end

    subgraph Change["Guarded Remediation Plane"]
      direction LR
      Validate["Exact Resource + Action Confirmation"]
      Rollback["Pre-change Rollback Capture"]
      Fix["One Reversible Fix"]
      Verify["Before / After Recheck"]
    end
  end

  subgraph AWS["AWS Account - us-east-1"]
    direction LR
    STS["STS Identity"]
    IAM["IAM"]
    S3["S3"]
    EC2["EC2 · EBS"]
    VPC["VPC"]
    Trail["CloudTrail"]
    KMS["KMS"]
    WebLogs["CloudWatch Logs<br/>honeypot web access group"]
    EventSchedule["Optional EventBridge schedule"]
    Lambda["Optional AegisForge Lambda"]
    ReportBucket["Private versioned report bucket"]

    subgraph Workload["FIRST AUDITED WORKLOAD · Terraform Honeypot Lab"]
      direction LR
      CowrieSG["Cowrie security group<br/>TCP 22 accepted risk"]
      Cowrie["Linux EC2<br/>Cowrie SSH decoy"]
      WebSG["Web security group<br/>TCP 80 accepted risk"]
      Web["Linux EC2<br/>Flask web decoy"]
      WindowsSG["Windows security group<br/>TCP 3389 / optional 445 accepted risk"]
      Windows["Windows EC2<br/>RDP / optional SMB decoy"]
      WebAgent["CloudWatch agent<br/>ships JSON access events"]
      CowrieSG -->|"attached to"| Cowrie
      WebSG -->|"attached to"| Web
      WindowsSG -->|"attached to"| Windows
      Web -->|"writes access events"| WebAgent
    end
  end

  Operator -->|"review and dispatch"| Repo
  Repo --> Static
  Repo --> ScanJob
  Repo --> TerraformJob
  Repo --> RemediateJob

  ScanJob -->|"id-token: write"| GitHubOIDC
  GitHubOIDC --> ScanRole
  ScanRole -->|"short-lived credentials"| Session
  TerraformJob -->|"id-token: write"| GitHubOIDC
  GitHubOIDC --> TerraformRole

  Session --> Wrapper
  LambdaRole --> Lambda
  Dashboard -->|"same-origin POST /api/scan when explicitly enabled"| LocalScan
  LocalScan --> Session
  EventSchedule --> Lambda
  Lambda -->|"Lambda execution role credentials"| Session
  Wrapper --> Registry
  Registry --> Checks
  Checks --> STS
  Checks --> IAM
  Checks --> S3
  Checks --> EC2
  Checks --> VPC
  Checks --> CowrieSG
  Checks --> WebSG
  Checks --> WindowsSG
  Checks --> Trail
  Checks --> KMS

  Operator -->|"local CLI + short-lived credentials"| Investigator
  Investigator -->|"LookupEvents"| Trail
  Investigator -.->|"FilterLogEvents when explicitly requested"| WebLogs
  WebAgent --> WebLogs
  Investigator --> Rules
  Rules --> Timeline

  Checks --> Risk
  Severity --> Risk
  Exceptions --> Risk
  Risk --> Framework
  Framework --> Reports
  Timeline --> Reports
  Reports --> LocalReports
  Reports -->|"CI workflow uses --published"| PublishedReports
  LocalReports -->|"explicit local import"| Dashboard
  Dashboard -->|"SQLite + JSON/JSONL/CSV/HTML"| Operator
  Lambda -->|"dated + latest JSON reports"| ReportBucket
  ReportBucket -->|"optional --s3-bucket import at startup"| Dashboard

  Operator -->|"approve exact resource and action"| RemediateJob
  RemediateJob -->|"id-token: write"| GitHubOIDC
  GitHubOIDC --> RemediateRole
  RemediateRole --> Validate
  Validate --> Rollback
  Rollback --> Fix
  Fix --> Verify
  Verify --> S3
  Verify --> EC2
  Verify --> IAM
  Verify --> Trail
  Verify --> Reports

  TerraformRole -->|"approved infrastructure changes"| CowrieSG
  TerraformRole --> WebSG
  TerraformRole --> WindowsSG
  TerraformRole --> WebLogs

  classDef boundary fill:#f8fafc,stroke:#64748b,stroke-width:2px,color:#0f172a
  classDef delivery fill:#eff6ff,stroke:#2563eb,stroke-width:2px,color:#172554
  classDef trust fill:#f5f3ff,stroke:#7c3aed,stroke-width:2px,color:#2e1065
  classDef discovery fill:#ecfdf5,stroke:#059669,stroke-width:2px,color:#064e3b
  classDef policy fill:#fefce8,stroke:#ca8a04,stroke-width:2px,color:#422006
  classDef change fill:#fff7ed,stroke:#ea580c,stroke-width:2px,color:#431407
  classDef aws fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#0f172a
  classDef workload fill:#fff1f2,stroke:#e11d48,stroke-width:2px,color:#881337

  class Operator,Repo boundary
  class Static,ScanJob,TerraformJob,RemediateJob delivery
  class GitHubOIDC,ScanRole,LambdaRole,TerraformRole,RemediateRole trust
  class Session,Wrapper,LocalScan,Registry,Checks,Investigator,Rules,Timeline discovery
  class Severity,Exceptions,Risk,Framework,Reports,LocalReports,PublishedReports,Dashboard policy
  class Validate,Rollback,Fix,Verify change
  class STS,IAM,S3,EC2,Trail,KMS,WebLogs,EventSchedule,Lambda,ReportBucket aws
  class CowrieSG,Cowrie,WebSG,Web,WindowsSG,Windows workload

  style CI fill:#f8fafc,stroke:#94a3b8,stroke-width:1px
  style Trust fill:#faf5ff,stroke:#a78bfa,stroke-width:1px
  style Discovery fill:#f0fdf4,stroke:#86efac,stroke-width:1px
  style Decision fill:#fefce8,stroke:#fde047,stroke-width:1px
  style Change fill:#fffaf5,stroke:#fdba74,stroke-width:1px
  style AWS fill:#f8fafc,stroke:#64748b,stroke-width:2px
  style Workload fill:#fff1f2,stroke:#fecdd3,stroke-width:2px
```

The honeypot decoys are the first audited workload, not separate products or
scanner code. Terraform deploys the decoys and CloudWatch agent configuration;
the scanner evaluates AWS posture, including their security groups, but does
not inspect application source or runtime internals. Investigation reads
CloudTrail and, only when requested, the web access log group. The scheduled
posture workflow does not invoke investigation. Dashboard imports are local and
do not make AWS calls. The diagram is an intended architecture, not proof that
the workload, role trust, IAM permissions, or log delivery is live.

### Design boundaries

- One service session is never promoted from read-only use to mutation.
- Scanner IAM permissions are separate from remediation IAM permissions.
- Remediation is never triggered by pull requests.
- All mutation actions require exact resource/action confirmation.
- Protected resources are denied rather than silently ignored.
- Findings and remediation audit output stay in local files or CI artifacts,
  not CloudWatch; optional CloudWatch web access logs are an investigation input.
- Account IDs are full in local reports and masked in published artifacts.

## Scanner design

The implementation uses a check registry. Each check is intended to expose:

- `check_id`;
- `service`;
- `required_permissions`;
- `run(context) -> list[Finding]`.

The implemented check groups are:

| Check ID | Required permissions or API family |
|---|---|
| `S3-POSTURE` | bucket listing, account/bucket public-access, ACL, policy, encryption, and versioning reads |
| `EC2-EBS-POSTURE` | security groups, instances, volumes, snapshots, snapshot attributes, and EBS encryption default |
| `VPC-POSTURE` | VPCs, flow logs, subnets, and route tables |
| `CLOUDTRAIL-POSTURE` | trail listing, trail status/configuration, and event selectors |
| `IAM-POSTURE` | password policy, user keys and console use, attached and group-inherited managed/inline policies, role trust, and selected escalation combinations |
| `KMS-POSTURE` | key listing/metadata, rotation status, and key policies |

The posture-scanner wrapper blocks AWS methods unless they begin with `Get*`,
`List*`, or `Describe*`. The separate investigation path additionally permits
CloudTrail `LookupEvents` and the explicitly requested CloudWatch Logs
`FilterLogEvents` operation; both are read-only. Credential reports are not
generated; the scanner uses read-only IAM user, key, policy, and role APIs
instead.

Every service-level API failure is represented as `ERROR` or `SKIPPED` in the
check results. It does not silently pass, and it does not stop unrelated checks
unless the CLI gate is configured to fail on permission/API errors.

## Finding and severity model

Every finding includes:

- finding ID
- check ID
- service
- resource ID
- title
- description
- severity
- evidence
- business impact
- remediation
- scan timestamp
- account ID
- region
- status
- optional CIS AWS Foundations mapping

Severity values are a single enum: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and
`INFORMATIONAL`.
The posture checks emit `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` findings; the
legacy `INFORMATIONAL` policy level remains available to other integrations.

The single policy source is [`config/severity-policy.yaml`](config/severity-policy.yaml):

| Severity | Weight | Gate |
|---|---:|---|
| CRITICAL | 25 | FAIL |
| HIGH | 15 | FAIL |
| MEDIUM | 7 | WARN |
| LOW | 2 | Report only |
| INFORMATIONAL | 0 | Report only |

The score starts at 100 and subtracts weights for deduplicated findings:

```text
score = max(0, 100 - sum(weight per unique check_id/resource_id))
```

Deduplication prevents one root cause with repeated output from receiving
multiple independent scores. The score is a prioritization signal, not a
probability or certification.

The CIS references are in [`config/cis-mapping.yaml`](config/cis-mapping.yaml).
The official CIS page lists AWS Foundations Benchmark 7.1.0, but the control
text for that version was not verified for this implementation. Existing
versionless references are therefore retained only as unverified legacy
references; findings do not claim a CIS control mapping.

## Exceptions and accepted risk

[`config/exceptions.yaml`](config/exceptions.yaml) records accepted risk. An
entry requires:

- `id`
- `check_id`
- `resource_id`
- `owner`
- `reason`
- `created_date`
- `expires_at`
- `evidence_link`
- `approved_by`
- `approval_reference` pointing to the GitHub pull request that approved it;
  the approver must differ from the exception owner

Exceptions:

- expire no later than 90 days after creation;
- fail the gate when malformed or expired;
- do not suppress a finding unless the approver metadata is present and valid;
- never suppress `CRITICAL` findings;
- appear as `ACCEPTED_EXCEPTION`, never as silent suppression;
- must name TCP 22/80/3389/445 intentional honeypot exposures separately;
- do not assert that an intentionally exposed workload is secure.

Run `python -m aegisforge policy-check` to validate the severity policy and
exception metadata without AWS credentials. GitHub Actions runs this check as a
required stage before the aggregate security gate.

## Reporting and evidence

### JSON report

The local JSON report contains:

- schema version;
- tool;
- account, region, timing, scope, and read-only status;
- risk score and severity counts;
- service check results;
- exception violations;
- gate result;
- findings;
- a security summary with coverage gaps, critical/high counts, IAM risk,
  encryption, network exposure, logging assessment, framework mapping status,
  and optional remediation-audit progress.

The report labels the weighted risk value as an internal prioritization score,
not a compliance score. `NO_FINDINGS_IN_ASSESSED_CHECKS` means only that checks
which completed returned no findings; it does not mean compliant.

Framework scope is disclosed separately:

- **CIS AWS Foundations Benchmark 7.1.0:** no verified control mappings are
  claimed; legacy versionless references are marked unverified.
- **AWS Well-Architected Security Pillar:** service findings are grouped into
  the four documented Security Pillar areas as an AegisForge thematic
  crosswalk, not as evidence that all best practices pass.
- **NIST CSF 2.0:** no categories or subcategories are asserted until an exact,
  reviewed crosswalk is available.

The report is not a certification or a full framework assessment. Provide
`--remediation-audit <path>` to aggregate plan/apply/rollback outcomes from an
operator-supplied JSONL audit file. Only entries with an exact full account-ID
match are counted; the source file itself is not independently authenticated.

### JSONL audit report

The JSONL report contains a scan-summary record followed by one record per finding.

For published artifacts, account IDs are masked:

```text
123456789012 -> 1234****9012
```

The full account ID remains available in the local report for the operator.
Reports do not include credentials, secret values, or raw sensitive AWS API
responses.

## Security dashboard

The `dashboard` command runs a loopback-only FastAPI application backed by
SQLite. By default it imports local scan JSON, investigation JSON (CloudTrail
plus optional honeypot CloudWatch Logs), and remediation JSONL records without
calling AWS. It can also optionally:

- run the read-only scanner from a **Run AWS scan** button in the local server
  process; this requires the explicit `--enable-live-scan` flag and uses that
  process's boto3 credentials;
- download one private report from S3 at startup using `--s3-bucket` and
  `--s3-key`.

```powershell
python -m aegisforge dashboard `
  --scan-report aegisforge-report.json `
  --investigation-report aegisforge-investigation.json `
  --remediation-audit aegisforge-remediation.jsonl
```

Enable local live scans explicitly:

```powershell
python -m aegisforge dashboard --enable-live-scan
```

The button asks for confirmation, sends a same-origin `POST /api/scan`, scans
the approved `us-east-1` region, imports the result into SQLite, and refreshes
the page. The endpoint rejects requests from non-loopback clients and
cross-origin browser contexts. Scans are read-only; the dashboard never
performs remediation. No AWS credentials are sent to the browser.

To load the latest result from the optional Terraform-managed scheduled scanner:

```powershell
python -m aegisforge dashboard `
  --s3-bucket <reports-bucket-from-terraform-output> `
  --s3-key aegisforge/latest.json
```

The S3 object is fetched once at startup and imported locally; the dashboard
does not poll S3. Without either live-scan or S3-import options, dashboard
startup does not call AWS. Reports contain full account IDs and are sensitive.
Protect the bucket and local SQLite database. The live scan button remains
separate and can also be enabled when desired.

Repeat an import option to load more history, or start with no import options to
open an existing database. The default database is
`aegisforge-dashboard.sqlite3` and is ignored by Git because it contains
account and resource evidence. Import local reports with full 12-digit account
IDs; published/masked reports are rejected or excluded rather than joined to
the wrong account. The dashboard masks account IDs in its UI and displays
evidence, findings, detected events, source names, investigation coverage and
errors, a timeline of up to 50 events, compliance mapping status, and
remediation history for the most recently scanned account. Scan reports,
investigation reports, and remediation JSONL are joined by full account ID;
masked reports are not joined. It provides latest-report exports in JSON,
JSONL, CSV (findings), and self-contained HTML; CSV formula-leading cells are
escaped to reduce spreadsheet formula-injection risk.

Only loopback hosts (`127.0.0.1`, `::1`, or `localhost`) are accepted. The
optional scan endpoint is the only dashboard write path and it only stores
scanner output locally; there is no remediation endpoint or external chart
CDN. Do not expose this unauthenticated dashboard to a network. Its score is an
internal prioritization metric, and its framework summary does not claim
certification or full coverage.

## Optional cloud-native scheduled scanner

The root Terraform deployment can optionally create an EventBridge schedule, a
Lambda function running the existing scanner, and a private report bucket.
This feature is disabled by default:

```powershell
terraform plan `
  -var='enable_cloud_scanner=true' `
  -var='cloud_scanner_schedule=rate(1 hour)'
```

Supply the other required Terraform inputs from your private variable file.
Review the plan and account-specific cost impact before applying it.

The Lambda execution role is separate from Terraform and remediation roles. It
reads posture configuration and writes JSON reports; it has no remediation
permission. Reports are written to dated history keys and
`aegisforge/latest.json`. The bucket enables public-access blocking,
versioning, server-side encryption, TLS-only access, and lifecycle expiration.
The dashboard downloads a selected report only when started with the S3 import
options above. This Terraform path has not been applied or live-verified.

EventBridge, Lambda invocations, CloudWatch Logs, S3 requests, and storage can
incur AWS charges. The feature is opt-in; check current regional pricing and
the account's billing controls before deployment. An hourly schedule is not
cost-free and may be changed with `cloud_scanner_schedule`.

### Alerting status and target behavior

The existing SNS topic can receive CloudWatch alarms and EventBridge
notifications. GuardDuty, Security Hub, and Config do not need to be enabled
for the core CloudTrail response rule. The repository's desired unification,
however, is not fully implemented:

- The scheduled scanner does not yet publish one deduplicated SNS summary for
  newly introduced, non-excepted CRITICAL/HIGH findings.
- The scheduled scanner does not yet publish a separate SNS notice for scan
  errors or incomplete checks.
- Scanner, remediation, and response outcomes do not yet share a fully
  account-masked message format containing severity, check ID/action,
  resource, account, region, status, time, and report/outcome S3 key.
- Dedupe state is not yet persisted in the report bucket.
- No verified set of three CloudWatch metric filters and threshold alarms for
  existing honeypot log groups should be assumed to be deployed.

When implemented, scheduled scan state must distinguish unchanged findings,
new findings, resolved findings, exceptions, and incomplete/error check
coverage. SNS messages must not include raw logs or secrets and account IDs
should be masked in alert text. Current SNS and audit behavior should be
validated before this is described as unified alerting.

## Threat detection and investigation

The `investigate` command reads regional CloudTrail Event History through the
read-only `cloudtrail:LookupEvents` API and parses the returned CloudTrail event
records. The default query is the previous 24 hours; explicit timezone-aware
ISO-8601 start/end times are also supported. Queries are limited to the
approved `us-east-1` Region and the 90-day Event History retention window.

Implemented rules cover:

| Rule | Detection |
|---|---|
| `AF-ROOT-001` | Root identity activity |
| `AF-AUTH-001` / `AF-AUTH-002` / `AF-AUTH-003` | Denied API calls, failed console sign-ins, and failed API authentication |
| `AF-IAM-001` / `AF-IAM-002` / `AF-IAM-003` | IAM policy/role changes, access-key creation, cross-account or federated role assumptions |
| `AF-NET-001` | Security-group changes, with internet-wide ingress scored higher |
| `AF-S3-001` | Bucket policy and ACL changes |
| `AF-CT-001` | CloudTrail configuration changes, with stop/delete events scored critical |
| `AF-WEB-001` | MEDIUM: Web honeypot honeytoken route probe (opt-in CloudWatch Logs) |
| `AF-WEB-002` | HIGH: Web honeypot credential-submission flag (opt-in CloudWatch Logs) |
| `AF-WEB-003` | HIGH: Three or more honeytoken probes from one IP within ten minutes |

Detections include a stable event/rule-derived ID, severity, triage risk score,
category, sanitized source evidence, and a recommended action. CloudWatch
detections preserve access-log evidence after redaction; the honeypot logs
credential field names and a submission boolean, not submitted values. Scores
are prioritization heuristics, not probabilities. Role-assumption detection is
limited to cross-account and federated assumptions; it does not learn a normal
behavior baseline.

The timeline is sorted chronologically and links adjacent events inside the
configured time window when they share an identity, source IP, or resource.
Reports include event-limit truncation and per-record parsing errors rather
than treating incomplete analysis as a clean result. CloudTrail API errors
surface as command failures. Requested CloudWatch API errors, truncation, and
malformed records are reported as source coverage gaps and cause a nonzero CLI
result. Sensitive evidence fields such as secrets, passwords, tokens, and
authorization values are redacted.

Run a CloudTrail investigation, optionally including the web honeypot's
CloudWatch access log group:

```powershell
python -m aegisforge investigate `
  --region us-east-1 `
  --lookback-hours 24 `
  --honeypot-web-log-group /honeypot/dev/web/access `
  --max-events 5000 `
  --correlation-window-minutes 15 `
  --json-out aegisforge-investigation.json
```

CloudWatch ingestion is opt-in and accepts only a matching
`/honeypot/<environment>/web/access` group. It paginates results, reports API
denials and malformed events as coverage gaps, and joins web events to the
timeline. Rules flag honeytoken probes, credential-submission attempts, and
three or more probes from one IP within ten minutes. The scanner records
credential-submission metadata, not submitted credential values.

The GitHub OIDC scanner role grants `logs:FilterLogEvents` only for matching
honeypot web access log groups in the configured region and account. This
investigation does not query CloudTrail Lake, organization-wide multi-account
events, or S3 data events. Each account and Region must be investigated
separately.

## Remediation design

There are two distinct change-control planes:

1. **Manual/CLI remediation:** separate roles and exact confirmations,
   rollback capture, protected-resource checks, and JSONL audit records.
2. **Opt-in CloudTrail EventBridge response:** Terraform-defined for selected
   management events, with a separate Lambda role, EventBridge/SNS targets,
   retries/DLQ, and dry-run default. This plane is not triggered from scheduled
   posture findings and is not part of the scheduled scanner execution role.

Repository presence and Terraform syntax do not establish live effectiveness.
Before apply mode is enabled, account-specific permissions, SNS topic policy,
event delivery, state checks, protected resources, and rollback/incident
procedures require live validation.

Implemented reversible actions:

| Finding | Apply action | Rollback |
|---|---|---|
| S3 Public Access Block off | Enable all four settings | Restore saved state or delete the saved block configuration |
| S3 versioning off | Enable | Suspend versioning and document that it cannot be fully removed |
| S3 default encryption | Set SSE-S3 or approved KMS configuration | Restore saved configuration |
| Public SSH/RDP SG rule | Revoke only the matching public 22/3389 rule | Re-authorize the saved rule |
| Weak IAM password policy | Apply `config/iam-password-policy.json` | Restore saved policy or delete if absent |
| Active unused access key | Deactivate | Reactivate |
| Risky IAM role managed-policy attachment | Detach only the named policy from an allowlisted role | Reattach the saved policy |
| IAM role trust policy | Set an explicitly supplied JSON trust policy on an allowlisted role | Restore the saved policy only if the role has not drifted |
| EBS default encryption off | Enable account-wide in `us-east-1` | Disable |
| Stopped CloudTrail logging | Start only an explicitly approved fixture trail | Stop the fixture trail |

Every apply requires:

1. `--apply`;
2. exact account confirmation;
3. exact resource confirmation;
4. exact action confirmation;
5. rollback file generation before mutation;
6. post-change matching-check verification;
7. JSONL actor/timestamp/old-state/new-state/result audit record.

Protected resources include:

- state bucket;
- audit bucket;
- CloudTrail trails outside an explicit fixture allowlist;
- OIDC roles and provider;
- any resource matching `exceptions.yaml`;
- Terraform or provider protected resources.

The manual remediator's protected-resource policy is not identical to the
CloudTrail response Lambda's current allowlists. In particular, repository
code should be updated before any apply claim can include explicit protection
of decoy security groups and ports 22/80/3389/445. Current exceptions for
those accepted honeypot listeners are scanner exceptions in
`config/exceptions.yaml`; they are not yet sufficient protection for every
response/remediation code path.

IAM role remediations require the exact role name in
`AEGISFORGE_REMEDIATION_IAM_ROLES`; Terraform's
`aegisforge_remediation_iam_role_names` variable defaults to an empty set and
scopes the remediation role's IAM permissions to those role ARNs. The trust
policy action accepts a local JSON policy file. Both actions are plan-only by
default and require an operator reason, exact account/action confirmation, and
a rollback file before applying. Trust-policy rollback refuses to overwrite a
policy changed since the remediation. Its confirmation string includes the
SHA-256 digest shown in the plan result, binding approval to the exact proposed
trust policy; the rollback confirmation is stored with the saved original state.

Example policy-attachment plan and apply (replace the values with a reviewed
role, policy, account, and change reference):

```powershell
$env:AEGISFORGE_REMEDIATION_IAM_ROLES = "application-role"
python -m aegisforge apply-action detach-iam-role-policy `
  --mode plan `
  --resource application-role `
  --policy-arn arn:aws:iam::123456789012:policy/legacy-admin `
  --expected-account 123456789012 `
  --reason "Approved change request"

python -m aegisforge apply-action detach-iam-role-policy `
  --mode apply `
  --resource application-role `
  --policy-arn arn:aws:iam::123456789012:policy/legacy-admin `
  --expected-account 123456789012 `
  --confirm-account 123456789012 `
  --confirm-action DETACH_IAM_ROLE_POLICY:application-role:arn:aws:iam::123456789012:policy/legacy-admin `
  --reason "Approved change request"
```

Buckets with a live website configuration require stronger dependency
confirmation. No bucket, volume, key, policy, instance, or trail is deleted.

No live fix should be claimed until the exact AWS API, before/after output,
rollback, and redacted audit evidence exist.

## Live fixture method

[`terraform/live-fixtures/`](terraform/live-fixtures/) contains opt-in Terraform
for separately approved proof fixtures:

- unattached TCP 22 security group open to `0.0.0.0/0`;
- unattached IAM policy with `Action: "*"`;
- empty S3 bucket with Public Access Block off and versioning suspended;
- optional weak account-wide password policy;
- optional IAM user and active access key.

The fixture root is not in the normal composition and is never applied by CI.
It is not a substitute for explicit approval.

Before fixture creation, the operator must approve the exact resource, AWS
charges, original account state, apply command, rollback command, and destroy
command. No NAT gateway, load balancer, RDS, extra EC2, or extra CloudTrail
trail is included.

For each live proof, save under `docs/live-evidence/`:

1. UTC command timestamp;
2. AegisForge finding JSON;
3. matching raw AWS CLI `get/list/describe` output;
4. dry-run output;
5. rollback file;
6. apply output;
7. before/after output;
8. rollback output;
9. audit JSONL line.

Redact account IDs, account-bearing ARNs, access-key values, tokens, and
secrets. Save no raw credential report or secret-bearing API response.

## OIDC and CI/CD

Each OIDC role is separate:

| Role | Environment | Trust |
|---|---|---|
| Existing plan role | `terraform-plan` | Repository/environment exact subject |
| Existing apply role | `terraform-apply` | Repository/environment exact subject |
| Existing destroy role | `terraform-destroy` | Repository/environment exact subject |
| AegisForge scan role | `aegisforge-scan` | Repository/dedicated exact environment subject |
| AegisForge remediator role | `terraform-remediate` | Repository/dedicated exact environment subject |

GitHub workflows use short-lived OIDC credentials, minimum `permissions:`,
commit-SHA action pins, and no `pull_request_target`.

Deployment and remediation workflows are dispatch/environment controlled.
Pull requests run static validation only; they never apply Terraform or invoke
the remediator.

## Shift-left pipeline

Current CI adds:

- Terraform fmt
- backend-free init/validate for main, bootstrap, OIDC, and fixture roots
- Checkov
- TFLint
- Trivy configuration scan
- pip-audit dependency scan
- Gitleaks
- Ruff
- pytest
- AegisForge severity/exception policy validation
- workflow contract tests
- an aggregate required security-gate job

Dockerfile scanning is not applicable unless a Dockerfile is added. Trivy `fs`
scan scope is repository-based; a Dockerfile image scan is not run without a
Docker build artifact.

The historical repository reported 52 Checkov skips. These are not assumed
valid. Review and refresh the complete skip list with `docs/checkov-skip-review.md`.

## Cost and Free Tier rules

No AWS resources were created for repository implementation or live proof.
Expected implementation cost: **$0**.

- Do not assume Free Tier eligibility.
- EC2, EBS, public IPv4, CloudWatch, S3, CloudTrail data events, KMS,
  optional security services, and data transfer may incur charges.
- GuardDuty, Security Hub, and AWS Config stay off and are not scanner
  dependencies. The scanner reads VPC Flow Log configuration but does not enable
  or provision flow logs; existing or newly enabled flow logs may incur charges.
- NAT gateways, load balancers, RDS, extra EC2, and extra trails are not
  provisioned.
- The optional AegisForge scanner adds EventBridge, Lambda, CloudWatch Logs,
  and S3 requests/storage that may incur charges; it is disabled by default.
- Findings and remediation audit output stay local or in CI artifacts;
  optional CloudWatch web access logs are an investigation input.
- The existing USD 5 budget is not a spending cap.
- A separately approved USD 1 early-warning budget and forecasted-spend alert
  are recommended alongside the USD 5 budget.

Before AWS resource creation or mutation, state:

1. exact resource;
2. estimated account-specific cost impact;
3. dependencies;
4. apply command;
5. rollback command;
6. destroy command.

Then wait for explicit operator approval.

## Quick start

### Offline

```powershell
python -m pip install -e ".[dev,dashboard]"
python -m pytest tests/test_phase1_baseline.py -v
python -m ruff check aegisforge tests
python -m unittest discover -s tests -v
python -m unittest discover -s terraform/tests -v
terraform fmt -check -recursive
terraform -chdir=terraform/live-fixtures init -backend=false -input=false
terraform -chdir=terraform/live-fixtures validate -no-color
```

### Live scanner

Only after valid short-lived or OIDC credentials exist:

```powershell
aws sts get-caller-identity --region us-east-1 --output json
python -m aegisforge scan `
  --region us-east-1 `
  --exceptions config/exceptions.yaml `
  --published
```

Use `--published` only for shareable or CI artifacts that need the account ID
masked. For local dashboard imports, omit it so the report retains the full
account ID. The live STS call must be redacted and saved if it is used as
evidence.

The local dashboard **Run AWS scan** button can invoke the same scanner with
`python -m aegisforge dashboard --enable-live-scan`. It is hidden by default,
requires a same-origin loopback request, and stores the full report in the
local SQLite database. The dashboard can alternatively import the scheduled
scanner's latest S3 report using `--s3-bucket` and `--s3-key`.

## Honeypot workload

The existing decoys are the first audited workload:

| Decoy | Listener | Evidence scope |
|---|---|---|
| Cowrie/Linux | TCP 22 | Cowrie JSON, host and health telemetry |
| Flask/Linux | TCP 80 | Access JSON, honeytoken metadata |
| Windows | TCP 3389; optional 445 | Security, System, Sysmon, PowerShell |

Historical redacted evidence includes selected connection and telemetry samples.
Those samples confirm point-in-time event delivery only. They do not prove
ongoing health, complete event coverage, or live AegisForge posture.

## Repository layout

```text
aegisforge/                 # scanner, policy, reporting, remediation
tests/                         # pytest/unittest product regressions
terraform/
  main.tf                      # existing deployment composition entry
  modules/                     # honeypot, security, and optional scanner modules
  ssm/                         # Systems Manager command payloads and usage notes
  github-oidc/                 # existing and AegisForge OIDC roles
  live-fixtures/               # opt-in approved live-test resources
config/
  severity-policy.yaml
  exceptions.yaml
  cis-mapping.yaml
  cis-mapping.json              # packaged mapping for the Lambda runtime
  iam-password-policy.json
.github/workflows/             # CI, plan/apply/destroy, scan/remediate
docs/
  PROGRESS.md
  risk-methodology.md
  checkov-skip-review.md
  live-evidence/
detections/cloudwatch-logs-insights/
docs/deployment-evidence/
```

No honeypot directory move is recommended at this milestone. Keeping the
existing layout is the safer choice until the documented rewrite trade-offs are
reviewed and explicitly approved.

## Known limitations

- The live AWS STS and scanner identity are unverified.
- Live fixture, permission-failure, remediation, rollback, and residue tests are open.
- Historical evidence is point-in-time.
- The scanner covers the listed checks in the approved `us-east-1` region and
  does not claim complete AWS or multi-region coverage. IAM and S3 are global
  services; CloudTrail, EC2/EBS, VPC, and KMS checks are regional.
- Web-honeypot ingestion is opt-in and reads only the selected
  `/honeypot/<environment>/web/access` log group. Coverage depends on the
  CloudWatch agent shipping events and on the caller's scoped
  `logs:FilterLogEvents` permission; live delivery and permission behavior have
  not been verified.
- The investigation CLI queries CloudTrail Event History in one region at a
  time for up to 90 days. It does not query CloudTrail Lake, organization-wide
  events, or S3 data events; the dashboard is not a continuous-monitoring
  service.
- The local dashboard scan button and scheduled Lambda scanner are opt-in.
  Their AWS behavior and Terraform deployment have not been verified against a
  live account. The Lambda writes reports with full account IDs to private S3;
  protect report access and review permissions before deployment.
- Unified scanner/remediation SNS alerting, persistent scheduled-finding
  dedupe, and verified honeypot metric-filter alarms are not implemented as
  a complete pipeline. The repository should not be represented as having
  those controls until deployed and tested.
- The opt-in CloudTrail response plane is dry-run-first in variables, but
  apply behavior, protected-resource parity, account masking, and live
  EventBridge/SNS/Lambda delivery are not yet established as complete.
- The S3 dashboard import fetches one object at startup; it does not refresh
  from S3 automatically. The local scan button is a separate, optional path.
- IAM credential inactivity is heuristic and uses a 90-day threshold; live
  ownership and workload dependencies must be reviewed before deactivation.
- IAM policy analysis includes attached managed/inline user, group, and role
  policies, resource-scoped wildcard context, and selected permission-change
  combinations. It does not calculate effective permissions across SCPs,
  permission boundaries, session policies, resource policies, or every
  condition combination. Reported escalation combinations are indicators for
  review, not proof that every runtime precondition is met.
- Cross-account role trust and active access-key age are posture indicators;
  intentional vendor access and workload rotation requirements need owner
  review. The scanner does not generate IAM credential reports or rotate keys.
- Public instance addressing is a surface indicator, not proof of reachability;
  routing and security-group controls still determine effective exposure.
- VPC flow-log delivery assessment recognizes active flows and failed delivery
  status; it does not validate destination retention, access policy, or cost.
- CloudTrail KMS control review does not claim that SSE-S3 or no customer KMS
  key is necessarily insecure without account policy context.
- EBS default encryption does not retroactively encrypt existing volumes.
- S3 default encryption does not encrypt existing objects.
- S3 versioning cannot be fully removed after it is enabled.
- AWS role assumption, GitHub environment protections, and account-wide settings
  require external configuration.

## Validation status

### Evidence available

| Evidence | Status |
|---|---|
| `python -m pytest -q` | 107 passed, 58 subtests passed offline |
| `python -m ruff check aegisforge tests` | Passed offline |
| `terraform fmt -recursive` | Passed |
| `terraform -chdir=terraform validate` | Not completed: AWS credential validation failed and the archive provider was unavailable locally |
| Historical honeypot CloudWatch screenshots | Point-in-time evidence only |
| Live STS identity | Attempted; `InvalidClientTokenId`; no valid identity evidence |
| Live scanner | Not yet tested |
| Live permission-denial behavior | Not yet tested |
| Live fixture scan/fix/rollback | Not yet tested |
| Post-teardown residue check | Not yet tested |

### Feature evidence labels

Evidence labels in this guide use exactly:

- **Live-verified**
- **Unit-tested**
- **Mock-tested**
- **Not yet tested**

Current posture:

| Feature | Label | Limitation |
|---|---|---|
| Severity and gate policy | Unit-tested | Pure policy logic; no live AWS result |
| Finding schema and deduplication | Unit-tested | No live finding population |
| JSON/JSONL and masking | Unit-tested | No live published artifact verification |
| Read-only wrapper | Mock-tested | Mutation blocking tested offline; live role behavior open |
| CloudTrail threat rules and correlated timeline | Unit-tested | No live CloudTrail query or alert-quality validation |
| Honeypot CloudWatch log ingestion and timeline correlation | Unit-tested | No live log-group permission or telemetry validation |
| Local dashboard live scan endpoint | Mock-tested | Same-origin endpoint and SQLite import tested with a mocked scanner; no live AWS scan |
| Scheduled Lambda report handler | Mock-tested | S3 report writes tested with a mock; Terraform deployment and live schedule not verified |
| Check registry | Unit-tested | Registration contract only |
| IAM/S3/EC2/VPC/CloudTrail/KMS checks | Mock-tested or Not yet tested | AWS APIs implemented; live correctness and permission failures remain open |
| S3 and general remediations | Mock-tested | No real-account apply/rollback proof |
| EBS default encryption | Not yet tested | Account-wide setting requires live explicit approval |
| CloudTrail logging | Not yet tested | Only an approved fixture trail may be live-tested |
| Live honeypot exceptions | Not yet tested | Exceptions are policy only until live detection is proven |

## Definition of Done status

The final Definition of Done is not yet met:

- [ ] Live STS identity
- [ ] Live permission-failure test
- [ ] Live true-positive fixture findings
- [ ] Live false-positive/known-good checks
- [ ] Live apply and rollback for each supported fix
- [ ] Live post-teardown residue check
- [ ] Redacted evidence saved under `docs/live-evidence/`
- [ ] Fresh Checkov skip review
- [ ] Workflows parse and execute in GitHub
- [ ] README and progress documentation synchronized

Offline implementation and test milestones are complete but do not substitute
for the live evidence gate.

## Progress and decisions

Current recorded progress is in [`docs/PROGRESS.md`](docs/PROGRESS.md).

Decisions:

- Keep the existing honeypot Terraform layout.
- Do not apply live fixtures without approval.
- Keep the repository name `Terraform-Honeypot_Lab`; the product and Python
  implementation use the AegisForge name.
- Keep findings and audit output out of CloudWatch.
- Keep GuardDuty, Security Hub, and AWS Config independent and off; VPC Flow Logs are read-only scanner inputs and are not provisioned by this repo.
- Use dedicated scan/remediation OIDC trust and environments.

Open:

- live credentials;
- live AWS account and region;
- approved fixture scope;
- final Checkov skip refresh;
- live CI environment setup.

## Skills demonstrated

- AWS IAM and OIDC least privilege
- boto3 posture automation
- Terraform and infrastructure security
- DevSecOps shift-left CI/CD
- Security scoring and exception governance
- Reversible remediation and rollback evidence
- JSON/JSONL audit design
- Honest evidence labeling and known-limitations reporting

## Author

**Oludemi Joshua** · Cybersecurity · Cloud Security · Blue Team · Security Automation
