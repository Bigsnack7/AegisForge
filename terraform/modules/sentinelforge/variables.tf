variable "name_prefix" {
  type = string
}

variable "aws_region" {
  type = string
}

variable "enabled" {
  type = bool
}

variable "schedule_expression" {
  type = string
}

variable "report_retention_days" {
  type = number

  validation {
    condition     = var.report_retention_days >= 1 && var.report_retention_days <= 3653
    error_message = "report_retention_days must be between 1 and 3653."
  }
}
