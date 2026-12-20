output "vpc_ids" {
  value = module.networking.vpc_ids
}

output "public_subnet_ids" {
  description = "Public honeypot listener subnet IDs, one per isolated VPC."
  value       = module.networking.subnet_ids
}

output "private_subnet_ids" {
  description = "Isolated private subnet IDs, one per honeypot VPC."
  value       = module.networking.private_subnet_ids
}

output "vpc_flow_log_group_names" {
  description = "CloudWatch log groups receiving VPC Flow Logs when enabled."
  value       = module.networking.flow_log_group_names
}

output "instance_ids" {
  value = local.instance_ids
}

output "public_ips" {
  value = local.public_ips
}

output "cloudtrail_bucket_name" {
  value = module.security.cloudtrail_bucket_name
}

output "sentinelforge_reports_bucket_name" {
  value = module.sentinelforge.reports_bucket_name
}

output "sentinelforge_scanner_function_name" {
  value = module.sentinelforge.scanner_function_name
}

output "sentinelforge_latest_report_key" {
  value = module.sentinelforge.latest_report_key
}
