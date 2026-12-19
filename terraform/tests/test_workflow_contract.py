import hashlib
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_plan_provenance

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIRECTORY = REPOSITORY_ROOT / ".github" / "workflows"
COMMIT = "a" * 40
PLAN_BYTES = b"reviewed terraform plan"


def valid_provenance():
    digest = hashlib.sha256(PLAN_BYTES).hexdigest()
    metadata = {
        "branch": "main",
        "commit_sha": COMMIT,
        "run_id": "12345",
        "run_attempt": 2,
        "aws_region": "us-east-1",
        "state_bucket": "terraform-state",
        "state_region": "us-east-1",
        "state_key": "honeypot-soc/dev.tfstate",
        "plan_sha256": digest,
    }
    run = {
        "id": 12345,
        "path": ".github/workflows/terraform-plan-apply.yml",
        "head_branch": "main",
        "head_sha": COMMIT,
        "run_attempt": 2,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
    }
    return metadata, run


class PlanProvenanceTests(unittest.TestCase):
    def validate(self, metadata, run, plan_path):
        verify_plan_provenance.validate_provenance(
            metadata,
            run,
            plan_path,
            ".github/workflows/terraform-plan-apply.yml",
            "12345",
            COMMIT,
            "us-east-1",
            "terraform-state",
            "us-east-1",
        )

    def test_accepts_matching_successful_plan_run_and_digest(self):
        metadata, run = valid_provenance()
        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "tfplan"
            plan_path.write_bytes(PLAN_BYTES)
            self.validate(metadata, run, plan_path)

    def test_rejects_modified_saved_plan(self):
        metadata, run = valid_provenance()
        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "tfplan"
            plan_path.write_bytes(b"modified plan")
            with self.assertRaisesRegex(ValueError, "plan digest"):
                self.validate(metadata, run, plan_path)

    def test_rejects_run_commit_or_attempt_mismatch(self):
        metadata, run = valid_provenance()
        run["head_sha"] = "b" * 40
        run["run_attempt"] = 1
        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "tfplan"
            plan_path.write_bytes(PLAN_BYTES)
            with self.assertRaisesRegex(ValueError, "plan source commit, plan source attempt"):
                self.validate(metadata, run, plan_path)


class WorkflowSecurityContractTests(unittest.TestCase):
    def read_workflow(self, name):
        return (WORKFLOW_DIRECTORY / name).read_text(encoding="utf-8")

    def test_workflows_do_not_configure_long_lived_aws_keys(self):
        for workflow in WORKFLOW_DIRECTORY.glob("*.yml"):
            contents = workflow.read_text(encoding="utf-8")
            for key_name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
                with self.subTest(workflow=workflow.name, key=key_name):
                    self.assertNotIn(key_name, contents)

    def test_plan_apply_and_destroy_use_separate_oidc_environments_and_roles(self):
        expected = {
            "terraform-plan-apply.yml": ("terraform-plan", "AWS_PLAN_ROLE_ARN"),
            "terraform-destroy.yml": ("terraform-plan", "AWS_PLAN_ROLE_ARN"),
            "terraform-apply.yml": ("terraform-apply", "AWS_APPLY_ROLE_ARN"),
            "terraform-destroy-apply.yml": ("terraform-destroy", "AWS_DESTROY_ROLE_ARN"),
        }
        for name, (environment, role) in expected.items():
            contents = self.read_workflow(name)
            role_expression = (
                "${{ env.AWS_APPLY_ROLE_ARN }}"
                if name == "terraform-apply.yml"
                else f"${{{{ vars.{role} }}}}"
            )
            with self.subTest(workflow=name):
                self.assertIn(f"environment: {environment}", contents)
                self.assertIn("id-token: write", contents)
                self.assertIn("aws-actions/configure-aws-credentials@", contents)
                self.assertIn(f"role-to-assume: {role_expression}", contents)

    def test_ci_contains_required_static_checks_and_tests(self):
        contents = self.read_workflow("terraform-ci.yml")
        for required_check in (
            "terraform fmt -check -recursive",
            "checkov --directory terraform --framework terraform",
            "terraform -chdir=terraform validate",
            "python -m pytest terraform/tests -q",
            "pip-audit --strict .",
            "python -m sentinelforge policy-check",
        ):
            with self.subTest(check=required_check):
                self.assertIn(required_check, contents)

    def test_apply_jobs_require_confirmation_and_use_saved_plan(self):
        expected = {
            "terraform-apply.yml": (
                "inputs.confirmation == 'APPROVE'",
                "Apply the exact reviewed plan",
            ),
            "terraform-destroy-apply.yml": (
                "inputs.confirmation == 'DESTROY'",
                "Apply the exact reviewed destroy plan",
            ),
        }
        for name, required in expected.items():
            contents = self.read_workflow(name)
            with self.subTest(workflow=name):
                for fragment in required:
                    self.assertIn(fragment, contents)
                self.assertIn("verify_plan_provenance.py reviewed-plan run.json", contents)

    def test_terraform_apply_validates_configuration_before_artifact_and_aws_access(self):
        contents = self.read_workflow("terraform-apply.yml")

        self.assertIn("TF_STATE_BUCKET: ${{ vars.TF_STATE_BUCKET }}", contents)
        self.assertIn("TF_STATE_REGION: ${{ vars.TF_STATE_REGION }}", contents)
        self.assertIn("AWS_APPLY_ROLE_ARN: ${{ vars.AWS_APPLY_ROLE_ARN }}", contents)
        self.assertIn('[[ ! "$PLAN_RUN_ID" =~ ^[0-9]+$ ]]', contents)
        self.assertIn('if [ -z "$TF_STATE_BUCKET" ]', contents)
        self.assertIn("AWS_APPLY_ROLE_ARN must be a valid IAM role ARN.", contents)
        self.assertLess(
            contents.index("Enforce approved deployment and state regions"),
            contents.index("actions/download-artifact@"),
        )
        self.assertLess(
            contents.index("Verify the reviewed plan provenance"),
            contents.index("aws-actions/configure-aws-credentials@"),
        )
        self.assertIn("role-to-assume: ${{ env.AWS_APPLY_ROLE_ARN }}", contents)

    def test_plan_jobs_publish_plans_without_applying_them(self):
        for name, artifact_name in (
            ("terraform-plan-apply.yml", "terraform-plan-${{ github.run_id }}"),
            ("terraform-destroy.yml", "terraform-destroy-plan-${{ github.run_id }}"),
        ):
            contents = self.read_workflow(name)
            with self.subTest(workflow=name):
                self.assertIn("terraform show -no-color tfplan", contents)
                self.assertIn(artifact_name, contents)
                self.assertNotIn("terraform -chdir=terraform apply", contents)

    def test_sentinelforge_scan_and_remediation_use_separate_roles_and_guards(self):
        scan = self.read_workflow("sentinelforge-scan.yml")
        remediation = self.read_workflow("sentinelforge-remediate.yml")
        policy = (
            REPOSITORY_ROOT / "terraform" / "github-oidc" / "sentinelforge_oidc.tf"
        ).read_text(encoding="utf-8")

        self.assertIn("environment: sentinelforge-scan", scan)
        self.assertIn("SENTINELFORGE_SCAN_ROLE_ARN", scan)
        self.assertIn("--exceptions config/exceptions.yaml", scan)
        self.assertNotIn("--fail-on critical", scan)
        self.assertIn("environment: terraform-remediate", remediation)
        self.assertIn("SENTINELFORGE_REMEDIATOR_ROLE_ARN", remediation)
        self.assertIn("APPLY S3 ENCRYPTION", remediation)
        self.assertIn("--apply", remediation)
        self.assertIn("s3:PutEncryptionConfiguration", policy)
        self.assertIn("local.sentinelforge_remediation_bucket_arns", policy)
        self.assertIn("sentinelforge_remediation_bucket_names", policy)
        self.assertIn("iam:UpdateAssumeRolePolicy", policy)
        self.assertIn("iam:DetachRolePolicy", policy)
        self.assertIn("local.sentinelforge_remediation_iam_role_arns", policy)

        variables = (REPOSITORY_ROOT / "terraform" / "github-oidc" / "github_oidc.tf").read_text(
            encoding="utf-8"
        )
        role_allowlist = variables.split(
            'variable "sentinelforge_remediation_iam_role_names"', maxsplit=1
        )[1].split("\nvariable ", maxsplit=1)[0]
        self.assertIn("default     = []", role_allowlist)
        self.assertIn(
            "SENTINELFORGE_REMEDIATION_IAM_ROLES",
            (REPOSITORY_ROOT / "sentinelforge" / "remediator.py").read_text(encoding="utf-8"),
        )

    def test_sentinelforge_scan_role_covers_read_only_check_permissions(self):
        policy = (
            REPOSITORY_ROOT / "terraform" / "github-oidc" / "sentinelforge_oidc.tf"
        ).read_text(encoding="utf-8")
        scan_policy = policy.split(
            'data "aws_iam_policy_document" "sentinelforge_remediate"',
            maxsplit=1,
        )[0]
        registry = (REPOSITORY_ROOT / "sentinelforge" / "checks" / "registry.py").read_text(
            encoding="utf-8"
        )
        required_actions = set(
            re.findall(
                r'"((?:s3|ec2|cloudtrail|iam|kms|sts|logs):[A-Za-z0-9]+)"',
                registry,
            )
        )
        scanner_actions = set(
            re.findall(
                r'"((?:s3|ec2|cloudtrail|iam|kms|sts|logs):[A-Za-z0-9]+)"',
                scan_policy,
            )
        )
        self.assertTrue(required_actions)
        self.assertTrue(required_actions.issubset(scanner_actions))
        self.assertIn("cloudtrail:LookupEvents", scanner_actions)
        self.assertTrue(
            all(
                action.split(":", maxsplit=1)[1].startswith(("Get", "List", "Describe"))
                or action == "cloudtrail:LookupEvents"
                or action == "logs:FilterLogEvents"
                for action in scanner_actions
            )
        )
        self.assertIn("logs:FilterLogEvents", scanner_actions)
        self.assertRegex(
            scan_policy,
            r'arn:\$\{local\.partition\}:logs:\$\{local\.region\}:\$\{local\.acct\}:'
            r'log-group:/honeypot/\*/web/access',
        )

    def test_ci_includes_shift_left_security_tools(self):
        contents = self.read_workflow("terraform-ci.yml")
        for required_check in (
            "ruff check sentinelforge tests",
            "tflint --recursive",
            "aquasecurity/trivy-action",
            "gitleaks/gitleaks-action",
            "pip-audit --strict .",
            "python -m sentinelforge policy-check",
            "terraform fmt -check -recursive",
            "needs: [validate, policy, secrets]",
        ):
            with self.subTest(check=required_check):
                self.assertIn(required_check, contents)

    def test_static_security_gate_does_not_request_aws_oidc(self):
        contents = self.read_workflow("terraform-ci.yml")
        self.assertNotIn("id-token: write", contents)
        scan = self.read_workflow("sentinelforge-scan.yml")
        self.assertIn("id-token: write", scan)
        self.assertIn("aws-actions/configure-aws-credentials@", scan)

    def test_sentinelforge_workflows_use_dedicated_environments_and_pinned_actions(self):
        scan = self.read_workflow("sentinelforge-scan.yml")
        remediation = self.read_workflow("sentinelforge-remediate.yml")
        ci = self.read_workflow("terraform-ci.yml")

        self.assertIn("environment: sentinelforge-scan", scan)
        self.assertIn("--published", scan)
        self.assertIn("environment: terraform-remediate", remediation)
        self.assertIn("--published", remediation)

        for workflow in (scan, remediation, ci):
            for line in workflow.splitlines():
                if "uses:" in line:
                    action = line.split("uses:", 1)[1].strip()
                    if "/" in action:
                        self.assertRegex(action, r"@[0-9a-f]{40}$", action)

    def test_workflows_never_use_pull_request_target_or_run_mutations_in_pull_requests(self):
        for workflow in WORKFLOW_DIRECTORY.glob("*.yml"):
            contents = self.read_workflow(workflow.name)
            self.assertNotIn("pull_request_target:", contents, workflow.name)
        for workflow_name in (
            "sentinelforge-remediate.yml",
            "terraform-apply.yml",
            "terraform-destroy-apply.yml",
        ):
            contents = self.read_workflow(workflow_name)
            self.assertNotIn("pull_request:", contents, workflow_name)

    def test_live_fixture_configuration_is_opt_in_and_destroyable(self):
        root = REPOSITORY_ROOT / "terraform" / "live-fixtures"
        main = (root / "main.tf").read_text(encoding="utf-8")
        variables = (root / "variables.tf").read_text(encoding="utf-8")
        self.assertIn("enable_insecure_fixtures", variables)
        self.assertIn("enable_weak_password_policy", variables)
        self.assertIn("default = false", variables)
        self.assertIn("0.0.0.0/0", main)
        self.assertIn("Action", main)
        self.assertIn("aws_s3_bucket_public_access_block", main)
        self.assertIn("aws_s3_bucket_versioning", main)
        self.assertNotIn("prevent_destroy", main)


if __name__ == "__main__":
    unittest.main()
