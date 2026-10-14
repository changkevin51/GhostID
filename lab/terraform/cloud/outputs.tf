output "bundle_json" { value = jsonencode(module.lab.bundle) }
output "role_arn" { value = module.lab.role_arn }
output "role_name" { value = module.lab.role_name }
output "role_path" { value = module.lab.role_path }
output "provider_count" { value = module.lab.provider_count }
output "trust_policy" { value = module.lab.trust_policy }
