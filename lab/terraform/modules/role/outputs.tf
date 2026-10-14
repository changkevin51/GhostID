output "bundle" { value = module.model.bundle }
output "role_arn" { value = aws_iam_role.this.arn }
output "role_name" { value = aws_iam_role.this.name }
output "role_path" { value = aws_iam_role.this.path }
output "provider_count" { value = length(aws_iam_openid_connect_provider.github) }
output "trust_policy" { value = aws_iam_role.this.assume_role_policy }
