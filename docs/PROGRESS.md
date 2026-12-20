# AegisForge Progress

## 2026-12-04 — README rebrand and documentation consolidation

### Dated decisions
- Adopted the public product name **AegisForge for AWS**.
- Kept `aegisforge` as the implementation package and
  `Terraform-Honeypot_Lab` as the repository name to avoid an unapproved rename.
- Replaced the README pair with recruiter-facing overview and comprehensive
  technical documentation.
- No AWS resources, honeypot directories, or deployment workflows were changed
  in this documentation-only milestone.

### Verified
- README and technical guide link targets and repository names reviewed.
- Live-AWS sections clearly distinguish historical evidence, mock/unit proof,
  and not-yet-tested live evidence.
- No live AWS success was added or implied.

### Open
- Live STS, scanner, permission-failure, fixture, remediation, rollback,
  and residue evidence.
- Final Checkov skip refresh.
- GitHub environment setup and live workflow execution.

## 2026-12-04 — PHASE 2 live identity attempt

### Verified
- AWS CLI is available: `aws-cli/2.41.1`.
- No AWS resource was created or modified.
- A boto3 default-chain STS call was attempted against `us-east-1`.
- Real result: `InvalidClientTokenId`; live AWS identity is not verified.

### Open
- Configure short-lived MFA/OIDC credentials before restarting Phase 2.
- Live `sts:GetCallerIdentity`, region detection, permission validation,
  read-only wrapper live test, and live permission-failure test remain open.
- No live evidence was fabricated or saved as live proof.

## 2026-12-04 — PHASE 1 baseline

### Tool inventory
- Python: 3.12.10
- Terraform: 1.17.1 (upgrade notification; project target remains 1.10+)
- Git: 2.55.0.windows.3
- `pre-commit`: available
- Ruff, pytest, Checkov, TFLint, Trivy, and Gitleaks CLI availability was not
  complete in the local PATH. CI defines the complete shift-left tool versions.
- Gitleaks pre-commit environment was corrected to valid tag `v8.29.1`, but
  hook environment installation did not complete in the local Windows session.

### Dated decisions
- Keep existing honeypot Terraform layout unchanged; restructuring was not
  approved.
- No AWS resources or fixtures were created or modified.
- Repository baseline tooling uses pinned Ruff and pytest dependencies in
  `pyproject.toml`, plus `.pre-commit-config.yaml` for Ruff, Gitleaks, and
  Terraform formatting.

### Real test/lint output
- `python -m pytest tests/test_phase1_baseline.py -v`: 1 passed.
- `python -m ruff check aegisforge tests`: all checks passed.
- `terraform fmt -check -recursive`: passed.
- `git diff --check`: passed.
- Pre-commit Ruff hook: skipped because baseline files are currently
  untracked and the hook scans tracked files; direct Ruff verification passed.
- Gitleaks pre-commit: environment setup did not complete locally and remains
  open; the hook revision was corrected to `v8.29.1`.

### Open
- Live AWS deployment/STS identity evidence.
- Fresh 52-Checkov-skip review.
- Terraform provider upgrade review; 1.17.1 is newer than project minimum but
  the repository pins provider 6.73.0 in the live-fixture root.
- No live residue check.

## 2026-12-04 — Check interface and policy milestone

### Dated decisions
- Keep the existing honeypot Terraform layout unchanged; moving it is deferred
  until explicit approval.
- Live AWS fixtures remain uncreated and opt-in; no resource will be applied
  without approval of resource cost and destroy steps.
- The scanner uses a read-only client wrapper and a service check registry.
- CRITICAL/HIGH fail; MEDIUM warns; LOW/INFORMATIONAL report only.
- Exceptions require owner, reason, creation date, evidence link, and no more
  than 90 days.

### Verified
- Shared check interface and registry unit-tested.
- Finding IDs, timestamps, account/region/status, and CIS mapping fields added to report records.
- S3 public bucket-policy status, IAM wildcard/admin policy, credential-report and CloudTrail KMS methods implemented; live evidence remains open.
- 24 AegisForge unit tests passed.
- 34 repository workflow/Terraform contract tests passed.
- Ruff passed.
- Live-fixture and OIDC Terraform validation passed.
- Terraform formatting passed.
- 23 AegisForge unit tests passed.
- 34 repository workflow/Terraform contract tests passed.
- Ruff passed.
- Live-fixture and OIDC Terraform validation passed.
- Terraform formatting passed.
- Git diff whitespace checks passed.

### Open
- No live AWS scan or live permission-denial test.
- No live fixture apply, remediation, or rollback evidence.
- No live Credential Report data.
- No live bucket-policy-public check evidence.
- No live IAM wildcard/admin-policy evidence.
- No live CloudTrail KMS encryption evidence.
- The historical 52-Checkov-skip number has not been refreshed locally.
