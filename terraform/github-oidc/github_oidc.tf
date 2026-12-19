# GitHub Actions OIDC trust for Terraform-Honeypot_Lab (draft, review before applying)
# Requires AWS provider >= 5.81 (thumbprint_list is optional there; AWS validates GitHub's cert itself).

# Jobs that declare `environment: NAME` get sub = repo:OWNER@<repo-id>/REPO@<environment-id>:environment:NAME
# (no branch in the claim), so branch protection must be enforced on the GitHub
# environment itself (deployment branches + required reviewers).
variable "plan_subs" {
  description = "OIDC sub claims allowed to assume the plan role (terraform-destroy.yml and terraform-plan-apply.yml)"
  type        = list(string)
  default = [
    "repo:Bigsnack7@287245995/Terraform-Honeypot_Lab@1463093635:environment:terraform-plan",
  ]
}

variable "apply_subs" {
  description = "Exact OIDC subject claims allowed to assume the apply role."
  type        = list(string)
  default = [
    "repo:Bigsnack7@287245995/Terraform-Honeypot_Lab@1463093635:environment:terraform-apply",
  ]
}

variable "destroy_subs" {
  description = "Exact OIDC subject claims allowed to assume the destroy role."
  type        = list(string)
  default = [
    "repo:Bigsnack7@287245995/Terraform-Honeypot_Lab@1463093635:environment:terraform-destroy",
  ]
}

variable "sentinelforge_scan_subs" {
  description = "Exact OIDC subject claims allowed to assume the SentinelForge scan role."
  type        = list(string)
  default = [
    "repo:Bigsnack7@287245995/Terraform-Honeypot_Lab@1463093635:environment:sentinelforge-scan",
  ]
}

variable "sentinelforge_remediate_subs" {
  description = "Exact OIDC subject claims allowed to assume the SentinelForge remediation role."
  type        = list(string)
  default = [
    "repo:Bigsnack7@287245995/Terraform-Honeypot_Lab@1463093635:environment:terraform-remediate",
  ]
}

variable "sentinelforge_remediation_iam_role_names" {
  description = "Exact IAM role names eligible for SentinelForge policy-attachment and trust-policy remediation."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for name in var.sentinelforge_remediation_iam_role_names :
      can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", name)) &&
      !can(regex("^sentinelforge-", name)) &&
      !can(regex("^honeypot-soc-dev-github-", name))
    ])
    error_message = "IAM remediation role names must be valid, non-platform role names."
  }
}

variable "aws_region" {
  description = "AWS region used by the Terraform deployment workflows."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "Only us-east-1 is currently approved for this deployment."
  }
}

locals {
  security_tags = {
    Project            = "Honeypot-SOC-Lab"
    Environment        = "dev"
    ManagedBy          = "Terraform"
    DataClassification = "SecurityConfiguration"
  }
}

variable "state_bucket_name" {
  description = "S3 bucket holding Terraform state (the TF_STATE_BUCKET value)"
  type        = string
}

variable "state_key" {
  type    = string
  default = "honeypot-soc/dev.tfstate"
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  tags           = local.security_tags
}

module "github_plan" {
  source = "../modules/iam/oidc-role"

  role_name                        = "honeypot-soc-dev-github-plan"
  role_description                 = "Read-only Terraform planning and remote state locking."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.plan_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.plan_permissions.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

module "github_apply" {
  source = "../modules/iam/oidc-role"

  role_name                        = "honeypot-soc-dev-github-apply"
  role_description                 = "Creates and updates the reviewed honeypot infrastructure plan."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.apply_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.apply_boundary.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

module "github_destroy" {
  source = "../modules/iam/oidc-role"

  role_name                        = "honeypot-soc-dev-github-destroy"
  role_description                 = "Applies only the separately reviewed Terraform destroy plan."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.destroy_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.destroy_boundary.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

# Preserve the existing IAM role resources when migrating them into the reusable module.
moved {
  from = aws_iam_role.github_plan
  to   = module.github_plan.aws_iam_role.this
}

moved {
  from = aws_iam_role.github_apply
  to   = module.github_apply.aws_iam_role.this
}

# Plan reads state and, with use_lockfile=true, must create/delete only the .tflock object.
resource "aws_iam_role_policy" "github_plan_state" {
  name   = "terraform-plan-read-lock"
  role   = module.github_plan.role_name
  policy = data.aws_iam_policy_document.plan_permissions.json
}

output "github_plan_role_arn" {
  value = module.github_plan.role_arn
}

output "github_apply_role_arn" {
  value = module.github_apply.role_arn
}

output "github_destroy_role_arn" {
  value = module.github_destroy.role_arn
}

output "github_plan_permissions_boundary_arn" {
  value = module.github_plan.permissions_boundary_arn
}

output "github_apply_permissions_boundary_arn" {
  value = module.github_apply.permissions_boundary_arn
}

output "github_destroy_permissions_boundary_arn" {
  value = module.github_destroy.permissions_boundary_arn
}
