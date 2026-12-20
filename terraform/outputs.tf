output "vpc_ids" {
  description = "Independent VPC IDs; decoys have no peering or shared network."
  value       = module.dev.vpc_ids
}

output "public_subnet_ids" {
  description = "Public honeypot listener subnet IDs, one per isolated VPC."
  value       = module.dev.public_subnet_ids
}

output "private_subnet_ids" {
  description = "Isolated private subnet IDs with no internet-gateway, NAT, or peering route."
  value       = module.dev.private_subnet_ids
}

output "vpc_flow_log_group_names" {
  description = "CloudWatch log groups receiving VPC Flow Logs when enabled."
  value       = module.dev.vpc_flow_log_group_names
}

output "enabled_instance_ids" {
  description = "Instance IDs for enabled honeypots."
  value       = module.dev.instance_ids
}

output "public_ips" {
  description = "Public IPv4 addresses for enabled decoys. These are billable resources."
  value       = module.dev.public_ips
}

output "cloudtrail_bucket_name" {
  description = "Private S3 bucket receiving CloudTrail management events."
  value       = module.dev.cloudtrail_bucket_name
}

output "sentinelforge_reports_bucket_name" {
  description = "Private S3 bucket containing scheduled SentinelForge scan reports."
  value       = module.dev.sentinelforge_reports_bucket_name
}

output "sentinelforge_scanner_function_name" {
  description = "Read-only Lambda function running scheduled posture scans."
  value       = module.dev.sentinelforge_scanner_function_name
}

output "sentinelforge_latest_report_key" {
  description = "S3 key containing the latest full-account-ID scan report."
  value       = module.dev.sentinelforge_latest_report_key
}
