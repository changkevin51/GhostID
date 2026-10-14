# Deliberately untyped: object/string constraints would convert numeric IDs.
variable "lab" {
  type     = any
  nullable = false
  validation {
    condition = try(
      length(setsubtract(keys(var.lab), [
        "account_id", "region", "role_name", "role_path", "github_owner",
        "approved_repo", "experimental_repo", "main_branch", "subject_format",
        "owner_id", "approved_repo_id", "experimental_repo_id",
        "provider_mode", "existing_provider_arn"
      ])) == 0 &&
      alltrue([for value in values(var.lab) : can(regex("^\"", jsonencode(value)))]),
      false
    )
    error_message = "lab must be an object of strings with only the documented fields; numeric IDs and nulls are rejected."
  }
  validation {
    condition     = can(regex("^[0-9]{12}$", try(var.lab.account_id, "")))
    error_message = "account_id must contain exactly 12 ASCII digits."
  }
  validation {
    condition = try(
      can(regex("^[a-z]{2}(-[a-z]+)+-[1-9][0-9]*$", var.lab.region)) &&
      !can(regex("^(cn-|us-gov-|us-iso|eu-iso|eusc-)", var.lab.region)) &&
      contains([
        "af-south-1", "ap-east-1", "ap-east-2",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
        "ap-south-1", "ap-south-2", "ap-southeast-1", "ap-southeast-2",
        "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
        "ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2", "eu-north-1",
        "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2", "eu-west-3",
        "il-central-1", "me-central-1", "me-south-1", "mx-central-1", "sa-east-1",
        "us-east-1", "us-east-2", "us-west-1", "us-west-2"
      ], var.lab.region),
      false
    )
    error_message = "region must be a commercial AWS region."
  }
  validation {
    condition     = can(regex("^ghostid-lab-[A-Za-z0-9_+=,.@-]{1,52}$", try(var.lab.role_name, "ghostid-lab-trust")))
    error_message = "role_name must be an IAM name of at most 64 characters with prefix ghostid-lab-."
  }
  validation {
    condition = try(
      length(try(var.lab.role_path, "/ghostid-lab/")) <= 512 &&
      can(regex("^/ghostid-lab/([A-Za-z0-9_+=,.@-]+/)*$", try(var.lab.role_path, "/ghostid-lab/"))) &&
      alltrue([for part in split("/", try(var.lab.role_path, "/ghostid-lab/")) : !contains([".", ".."], part)]),
      false
    )
    error_message = "role_path must be /ghostid-lab/ or an ASCII subpath beneath it."
  }
  validation {
    condition = try(
      alltrue([for key in ["github_owner", "approved_repo", "experimental_repo"] :
        can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$", var.lab[key])) &&
        !contains([".", ".."], var.lab[key])
      ]) &&
      lower(var.lab.approved_repo) != lower(var.lab.experimental_repo),
      false
    )
    error_message = "owner and repositories must be ordinary ASCII names; repositories must differ case-insensitively."
  }
  validation {
    condition = try(
      can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$", try(var.lab.main_branch, "main"))) &&
      !startswith(try(var.lab.main_branch, "main"), "refs/") &&
      try(var.lab.main_branch, "main") != "feature/demo" &&
      !strcontains(try(var.lab.main_branch, "main"), "..") &&
      !strcontains(try(var.lab.main_branch, "main"), "//") &&
      !endswith(try(var.lab.main_branch, "main"), "/") &&
      !endswith(try(var.lab.main_branch, "main"), ".") &&
      alltrue([for part in split("/", try(var.lab.main_branch, "main")) :
        !startswith(part, ".") && !endswith(part, ".lock")
      ]),
      false
    )
    error_message = "main_branch must be a short ASCII ref without wildcards, controls, refs/, invalid ref components or feature/demo."
  }
  validation {
    condition     = try(contains(["legacy", "immutable"], var.lab.subject_format), false)
    error_message = "subject_format must explicitly be legacy or immutable; custom templates are outside this lab."
  }
  validation {
    condition = try(var.lab.subject_format == "immutable" ? (
      alltrue([for key in ["owner_id", "approved_repo_id", "experimental_repo_id"] :
        can(regex("^[1-9][0-9]*$", var.lab[key]))
      ]) && var.lab.approved_repo_id != var.lab.experimental_repo_id
      ) : (
      !contains(keys(var.lab), "owner_id") &&
      !contains(keys(var.lab), "approved_repo_id") &&
      !contains(keys(var.lab), "experimental_repo_id")
    ), false)
    error_message = "immutable mode requires distinct canonical positive decimal string IDs; legacy mode must omit all IDs."
  }
  validation {
    condition = try(
      contains(["reuse", "create"], try(var.lab.provider_mode, "reuse")) &&
      (try(var.lab.provider_mode, "reuse") == "reuse" ?
        var.lab.existing_provider_arn == "arn:aws:iam::${var.lab.account_id}:oidc-provider/token.actions.githubusercontent.com" :
      !contains(keys(var.lab), "existing_provider_arn")),
      false
    )
    error_message = "provider_mode is reuse or create; reuse requires the canonical declared provider ARN, create must omit it."
  }
}
variable "trust_mode" {
  type    = string
  default = "narrow"
  validation {
    condition     = contains(["narrow", "broad", "corrected"], var.trust_mode)
    error_message = "trust_mode must be narrow, broad or corrected."
  }
}
