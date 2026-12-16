output "role_arn" {
  value = module.connector.role_arn
}

output "role_name" {
  value = module.connector.role_name
}

output "region" {
  value = module.connector.region
}

output "probe_role_arn" {
  value = aws_iam_role.probe.arn
}
