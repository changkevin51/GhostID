# This root is strictly for fresh-state, account-free samples.
provider "aws" {
  region                      = var.lab.region
  access_key                  = "GHOSTID_NONFUNCTIONAL"
  secret_key                  = "GHOSTID_NONFUNCTIONAL"
  shared_config_files         = ["${path.module}/empty-config"]
  shared_credentials_files    = ["${path.module}/empty-config"]
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  max_retries                 = 0
  endpoints {
    iam = var.guard_endpoint
    sts = var.guard_endpoint
  }
}
module "lab" {
  source     = "../modules/role"
  lab        = var.lab
  trust_mode = var.trust_mode
}
