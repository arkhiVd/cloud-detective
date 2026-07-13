output "scanner_function_name" {
  value = aws_lambda_function.scanner.function_name
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "report_topic_arn" {
  value = aws_sns_topic.reports.arn
}

output "manual_run_command" {
  value = "aws lambda invoke --function-name ${aws_lambda_function.scanner.function_name} --region ${var.aws_region} /dev/stdout"
}

# Home-side role ARNs a member account's readonly role must trust
# (also shown in the dashboard Accounts panel via TRUSTED_ROLE_ARNS)
output "trusted_role_arns" {
  value = [
    aws_iam_role.scanner.arn,
    aws_iam_role.chat.arn,
    aws_iam_role.arch.arn,
    aws_iam_role.api.arn,
  ]
}
