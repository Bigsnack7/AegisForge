output "reports_bucket_name" {
  value = var.enabled ? aws_s3_bucket.reports[0].id : null
}

output "scanner_function_name" {
  value = var.enabled ? aws_lambda_function.scanner[0].function_name : null
}

output "latest_report_key" {
  value = var.enabled ? "sentinelforge/latest.json" : null
}
