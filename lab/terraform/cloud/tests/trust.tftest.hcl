# Every run is a plan with an explicit mock mapping. No real provider is configured.
mock_provider "aws" {
  alias           = "mock"
  override_during = plan
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust"
    }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }
}
variables {
  aws_profile = "explicit-mock-only"
  lab = {
    account_id            = "123456789012"
    region                = "us-east-1"
    github_owner          = "ghostid-lab"
    approved_repo         = "production-deploy"
    experimental_repo     = "experimental"
    subject_format        = "immutable"
    owner_id              = "123456"
    approved_repo_id      = "456789"
    experimental_repo_id  = "987654"
    existing_provider_arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
  }
}
run "immutable_narrow" {
  command   = plan
  providers = { aws = aws.mock }
  assert {
    condition = (
      output.provider_count == 0 &&
      output.role_name == "ghostid-lab-trust" && output.role_path == "/ghostid-lab/" &&
      output.role_arn == "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust" &&
      jsondecode(output.bundle_json).resource_address == "module.lab.aws_iam_role.this" &&
      jsondecode(output.trust_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main" &&
      length(jsondecode(output.trust_policy).Statement) == 1 &&
      jsondecode(output.trust_policy).Statement[0].Effect == "Allow" &&
      jsondecode(output.trust_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity" &&
      jsondecode(output.trust_policy).Statement[0].Principal.Federated == "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" &&
      jsondecode(output.trust_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    )
    error_message = "Narrow immutable trust, provider reuse and stable role must remain exact."
  }
}
run "immutable_broad" {
  command   = plan
  providers = { aws = aws.mock }
  variables { trust_mode = "broad" }
  assert {
    condition = (
      length(jsondecode(output.trust_policy).Statement) == 1 &&
      jsondecode(output.trust_policy).Statement[0].Condition.StringLike["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab@123456/*:ref:refs/heads/main" &&
      output.role_name == "ghostid-lab-trust" && output.role_path == "/ghostid-lab/" &&
      jsondecode(output.bundle_json).contract == jsondecode(run.immutable_narrow.bundle_json).contract &&
      jsondecode(output.bundle_json).inventory == jsondecode(run.immutable_narrow.bundle_json).inventory
    )
    error_message = "Broad trust changes applicability without changing intent or role."
  }
}
run "immutable_corrected_create" {
  command   = plan
  providers = { aws = aws.mock }
  variables {
    trust_mode = "corrected"
    lab = {
      account_id           = "123456789012"
      region               = "us-east-1"
      github_owner         = "ghostid-lab"
      approved_repo        = "production-deploy"
      experimental_repo    = "experimental"
      subject_format       = "immutable"
      owner_id             = "123456"
      approved_repo_id     = "456789"
      experimental_repo_id = "987654"
      provider_mode        = "create"
    }
  }
  assert {
    condition = (
      output.provider_count == 1 &&
      length(jsondecode(output.trust_policy).Statement) == 2 &&
      jsondecode(output.trust_policy).Statement[0].Effect == "Allow" &&
      jsondecode(output.trust_policy).Statement[1].Effect == "Deny" &&
      jsondecode(output.trust_policy).Statement[1].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com" &&
      jsondecode(output.trust_policy).Statement[1].Condition.StringEquals["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab@123456/experimental@987654:ref:refs/heads/main" &&
      jsondecode(jsondecode(output.bundle_json).contract).approvedIdentities[0].sub ==
      "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main" &&
      length(jsondecode(jsondecode(output.bundle_json).inventory).repositories[0].contexts) == 5
    )
    error_message = "Creation and correction must preserve known trust and fixed approval."
  }
}
run "legacy_narrow" {
  command   = plan
  providers = { aws = aws.mock }
  variables {
    lab = {
      account_id            = "123456789012"
      region                = "us-east-1"
      github_owner          = "ghostid-lab"
      approved_repo         = "production-deploy"
      experimental_repo     = "experimental"
      subject_format        = "legacy"
      existing_provider_arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }
  assert {
    condition = (
      jsondecode(output.trust_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab/production-deploy:ref:refs/heads/main" &&
      !contains(keys(jsondecode(jsondecode(output.bundle_json).inventory).repositories[0]), "ownerId") &&
      !contains(keys(jsondecode(jsondecode(output.bundle_json).inventory).repositories[1]), "repositoryId")
    )
    error_message = "Legacy subjects must not contain immutable IDs."
  }
}
run "legacy_broad" {
  command   = plan
  providers = { aws = aws.mock }
  variables {
    trust_mode = "broad"
    lab        = jsondecode(run.legacy_narrow.bundle_json).parameters
  }
  assert {
    condition = (
      jsondecode(output.trust_policy).Statement[0].Condition.StringLike["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab/*:ref:refs/heads/main" &&
      jsondecode(output.bundle_json).contract == jsondecode(run.legacy_narrow.bundle_json).contract
    )
    error_message = "Legacy broad policy must preserve approval."
  }
}
run "legacy_corrected" {
  command   = plan
  providers = { aws = aws.mock }
  variables {
    trust_mode = "corrected"
    lab        = jsondecode(run.legacy_narrow.bundle_json).parameters
  }
  assert {
    condition = (
      jsondecode(output.trust_policy).Statement[1].Effect == "Deny" &&
      jsondecode(output.trust_policy).Statement[1].Condition.StringEquals["token.actions.githubusercontent.com:sub"] ==
      "repo:ghostid-lab/experimental:ref:refs/heads/main" &&
      output.role_name == "ghostid-lab-trust" && output.role_path == "/ghostid-lab/"
    )
    error_message = "Legacy correction must remain a positive exact Deny."
  }
}
