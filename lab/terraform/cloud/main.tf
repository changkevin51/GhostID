provider "aws" {
  profile             = var.aws_profile
  region              = var.lab.region
  allowed_account_ids = [var.lab.account_id]
}
module "lab" {
  source     = "../modules/role"
  lab        = var.lab
  trust_mode = var.trust_mode
}
