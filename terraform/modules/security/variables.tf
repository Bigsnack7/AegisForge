variable "name_prefix" { type = string }
variable "aws_region" { type = string }
variable "enable_guardduty" { type = bool }
variable "enable_security_hub" { type = bool }
variable "enable_vpc_flow_logs" { type = bool }
variable "enable_aws_config" { type = bool }
variable "enable_budget" { type = bool }
variable "budget_alert_email" { type = string }
variable "budget_limit_usd" { type = number }
variable "alert_email" { type = string }
variable "audit_log_retention_days" {
  type = number

  validation {
    condition     = var.audit_log_retention_days >= 30 && var.audit_log_retention_days <= 3650
    error_message = "audit_log_retention_days must be between 30 and 3650."
  }
}
variable "health_log_groups" { type = map(string) }
variable "instance_ids" { type = map(string) }
variable "protected_security_group_ids" {
  type    = map(string)
  default = {}
}
variable "enable_cloudtrail_response" {
  type    = bool
  default = false
}
variable "cloudtrail_response_dry_run" {
  type    = bool
  default = true
}
variable "cloudtrail_response_s3_allowlist_buckets" {
  type    = list(string)
  default = []
}
variable "cloudtrail_response_s3_allowlist_accounts" {
  type    = list(string)
  default = []
}
variable "cloudtrail_response_security_group_ports" {
  type    = list(string)
  default = ["22", "3389"]

  validation {
    condition = alltrue([
      for spec in var.cloudtrail_response_security_group_ports :
      can(regex("^([0-9]+(-[0-9]+)?|all|all traffic|-1)$", lower(spec)))
    ])
    error_message = "Security-group ports must be integers, ranges such as 8000-8010, or all traffic."
  }
}
