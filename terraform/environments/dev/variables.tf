variable "aws_region" {
  type = string

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "Only us-east-1 is currently approved for this deployment."
  }
}
variable "environment" {
  type = string

  validation {
    condition     = can(regex("^[a-z0-9-]{1,16}$", var.environment))
    error_message = "environment must be 1-16 lowercase letters, digits, or hyphens."
  }
}
variable "vpc_cidr" { type = string }
variable "availability_zone" { type = string }
variable "honeypot_ingress_cidrs" { type = list(string) }
variable "enable_windows_honeypot" { type = bool }
variable "enable_linux_honeypot" { type = bool }
variable "enable_web_honeypot" { type = bool }
variable "enable_smb_listener" { type = bool }
variable "enable_guardduty" { type = bool }
variable "enable_security_hub" { type = bool }
variable "enable_vpc_flow_logs" { type = bool }
variable "enable_aws_config" { type = bool }
variable "enable_budget" { type = bool }
variable "budget_alert_email" { type = string }
variable "budget_limit_usd" { type = number }
variable "alert_email" { type = string }
variable "log_retention_days" { type = number }
variable "audit_log_retention_days" { type = number }
variable "linux_instance_type" { type = string }
variable "web_instance_type" { type = string }
variable "windows_instance_type" { type = string }
variable "cloudwatch_agent_version" { type = string }
variable "cloudwatch_agent_msi_sha256" { type = string }
variable "cowrie_version" { type = string }
variable "flask_version" { type = string }
variable "enable_ssm_management" { type = bool }

variable "enable_cloud_scanner" {
  type    = bool
  default = false
}

variable "cloud_scanner_schedule" {
  type    = string
  default = "rate(1 hour)"
}

variable "cloud_scanner_report_retention_days" {
  type    = number
  default = 90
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
}

variable "query_definitions" {
  description = "Version-controlled CloudWatch Logs Insights queries."
  type = map(object({
    query_string    = string
    log_group_names = list(string)
  }))
}
