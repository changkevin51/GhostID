output "bundle" { value = local.bundle }
output "parameters" { value = local.parameters }
output "policy" { value = local.policies[var.trust_mode] }
output "provider_arn" { value = local.provider_arn }
output "tags" { value = local.tags }
