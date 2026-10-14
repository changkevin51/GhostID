output "bundle_json" { value = jsonencode(module.lab.bundle) }
output "role_arn" { value = module.lab.role_arn }
