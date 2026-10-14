locals {
  parameters = merge({
    role_name     = "ghostid-lab-trust"
    role_path     = "/ghostid-lab/"
    main_branch   = "main"
    provider_mode = "reuse"
  }, try(var.lab, {}))
  issuer         = "token.actions.githubusercontent.com"
  audience       = "sts.amazonaws.com"
  provider_arn   = "arn:aws:iam::${try(var.lab.account_id, "")}:oidc-provider/${local.issuer}"
  role_arn       = "arn:aws:iam::${try(var.lab.account_id, "")}:role${local.parameters.role_path}${local.parameters.role_name}"
  owner          = try(var.lab.subject_format, "") == "immutable" ? "${try(var.lab.github_owner, "")}@${try(var.lab.owner_id, "")}" : try(var.lab.github_owner, "")
  approved       = try(var.lab.subject_format, "") == "immutable" ? "${try(var.lab.approved_repo, "")}@${try(var.lab.approved_repo_id, "")}" : try(var.lab.approved_repo, "")
  experimental   = try(var.lab.subject_format, "") == "immutable" ? "${try(var.lab.experimental_repo, "")}@${try(var.lab.experimental_repo_id, "")}" : try(var.lab.experimental_repo, "")
  approved_sub   = "repo:${local.owner}/${local.approved}:ref:refs/heads/${local.parameters.main_branch}"
  experiment_sub = "repo:${local.owner}/${local.experimental}:ref:refs/heads/${local.parameters.main_branch}"
  broad_sub      = "repo:${local.owner}/*:ref:refs/heads/${local.parameters.main_branch}"
  common = {
    Action    = "sts:AssumeRoleWithWebIdentity"
    Principal = { Federated = local.provider_arn }
  }
  exact_allow = merge(local.common, {
    Effect = "Allow"
    Condition = { StringEquals = {
      "${local.issuer}:aud" = local.audience
      "${local.issuer}:sub" = local.approved_sub
    } }
  })
  broad_allow = merge(local.common, {
    Effect = "Allow"
    Condition = {
      StringEquals = { "${local.issuer}:aud" = local.audience }
      StringLike   = { "${local.issuer}:sub" = local.broad_sub }
    }
  })
  exact_deny = merge(local.common, {
    Effect = "Deny"
    Condition = { StringEquals = {
      "${local.issuer}:aud" = local.audience
      "${local.issuer}:sub" = local.experiment_sub
    } }
  })
  policies = {
    narrow    = jsonencode({ Version = "2012-10-17", Statement = [local.exact_allow] })
    broad     = jsonencode({ Version = "2012-10-17", Statement = [local.broad_allow] })
    corrected = jsonencode({ Version = "2012-10-17", Statement = [local.broad_allow, local.exact_deny] })
  }
  contract = jsonencode({
    version = 1
    roleArn = local.role_arn
    approvedIdentities = [{
      providerArn = local.provider_arn
      aud         = local.audience
      sub         = local.approved_sub
    }]
  })
  repository_common = {
    owner         = try(var.lab.github_owner, "")
    subjectFormat = try(var.lab.subject_format, "")
  }
  inventory = jsonencode({
    version     = 1
    providerArn = local.provider_arn
    audiences   = [local.audience]
    repositories = [
      merge(local.repository_common, {
        name = try(var.lab.approved_repo, "")
        contexts = [
          { kind = "branch", name = local.parameters.main_branch },
          { kind = "branch", name = "feature/demo" },
          { kind = "tag", name = "v1" },
          { kind = "environment", name = "production" },
          { kind = "pull_request" }
        ]
        }, try(var.lab.subject_format, "") == "immutable" ? {
        ownerId      = try(var.lab.owner_id, "")
        repositoryId = try(var.lab.approved_repo_id, "")
      } : {}),
      merge(local.repository_common, {
        name     = try(var.lab.experimental_repo, "")
        contexts = [{ kind = "branch", name = local.parameters.main_branch }]
        }, try(var.lab.subject_format, "") == "immutable" ? {
        ownerId      = try(var.lab.owner_id, "")
        repositoryId = try(var.lab.experimental_repo_id, "")
      } : {})
    ]
  })
  tags = {
    Project     = "GhostID"
    ManagedBy   = "Terraform"
    Purpose     = "oidc-trust-lab"
    GitHubOwner = try(var.lab.github_owner, "")
  }
  bundle = {
    version          = 1
    parameters       = local.parameters
    role_arn         = local.role_arn
    resource_address = "module.lab.aws_iam_role.this"
    policies         = local.policies
    contract         = local.contract
    inventory        = local.inventory
  }
}
