variables {
  lab = jsondecode(file("../../examples/immutable.tfvars.json")).lab
}
run "valid_immutable" {
  command = plan
  assert {
    condition     = output.bundle.resource_address == "module.lab.aws_iam_role.this" && length(jsondecode(output.bundle.inventory).repositories) == 2 && jsondecode(output.bundle.contract).approvedIdentities[0].sub == "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main"
    error_message = "The model must preserve the six-context immutable intent."
  }
}
run "reject_numeric_id" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { owner_id = 123456 }) }
  expect_failures = [var.lab]
}

run "reject_zero_id" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { owner_id = "0" }) }
  expect_failures = [var.lab]
}

run "reject_leading_zero_id" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { approved_repo_id = "0456789" }) }
  expect_failures = [var.lab]
}

run "reject_duplicate_ids" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { experimental_repo_id = "456789" }) }
  expect_failures = [var.lab]
}

run "reject_account" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { account_id = "123" }) }
  expect_failures = [var.lab]
}

run "reject_numeric_account" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { account_id = 123456789012 }) }
  expect_failures = [var.lab]
}

run "reject_region" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { region = "us-gov-west-1" }) }
  expect_failures = [var.lab]
}

run "reject_china" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { region = "cn-north-1" }) }
  expect_failures = [var.lab]
}
run "reject_unknown_region" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { region = "zz-test-1" }) }
  expect_failures = [var.lab]
}

run "reject_name" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { role_name = "unmanaged" }) }
  expect_failures = [var.lab]
}

run "reject_long_name" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { role_name = "ghostid-lab-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzZ" }) }
  expect_failures = [var.lab]
}

run "reject_path" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { role_path = "/other/" }) }
  expect_failures = [var.lab]
}

run "reject_parent_path" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { role_path = "/ghostid-lab/../" }) }
  expect_failures = [var.lab]
}

run "reject_owner" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { github_owner = "a/b" }) }
  expect_failures = [var.lab]
}

run "reject_duplicate_repo" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { experimental_repo = "PRODUCTION-DEPLOY" }) }
  expect_failures = [var.lab]
}

run "reject_ref" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { main_branch = "feature/demo" }) }
  expect_failures = [var.lab]
}

run "reject_wildcard_ref" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { main_branch = "m*" }) }
  expect_failures = [var.lab]
}

run "reject_full_ref" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { main_branch = "refs/heads/main" }) }
  expect_failures = [var.lab]
}

run "reject_custom_format" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { subject_format = "custom" }) }
  expect_failures = [var.lab]
}

run "reject_legacy_ids" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { subject_format = "legacy" }) }
  expect_failures = [var.lab]
}

run "reject_mode" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { provider_mode = "automatic" }) }
  expect_failures = [var.lab]
}

run "reject_create_arn" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { provider_mode = "create" }) }
  expect_failures = [var.lab]
}

run "reject_provider" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { existing_provider_arn = "arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com" }) }
  expect_failures = [var.lab]
}

run "reject_unknown" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { custom_template = "repo:{name}" }) }
  expect_failures = [var.lab]
}

run "reject_null" {
  command = plan
  variables { lab = merge(jsondecode(file("../../examples/immutable.tfvars.json")).lab, { owner_id = null }) }
  expect_failures = [var.lab]
}
run "missing_id" {
  command = plan
  variables { lab = { for k, v in jsondecode(file("../../examples/immutable.tfvars.json")).lab : k => v if k != "owner_id" } }
  expect_failures = [var.lab]
}
run "missing_format" {
  command = plan
  variables { lab = { for k, v in jsondecode(file("../../examples/immutable.tfvars.json")).lab : k => v if k != "subject_format" } }
  expect_failures = [var.lab]
}
run "bad_trust_mode" {
  command = plan
  variables { trust_mode = "unknown" }
  expect_failures = [var.trust_mode]
}
