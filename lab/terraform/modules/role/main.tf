module "model" {
  source     = "../model"
  lab        = var.lab
  trust_mode = var.trust_mode
}
resource "aws_iam_openid_connect_provider" "github" {
  count          = module.model.parameters.provider_mode == "create" ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  tags           = module.model.tags
}
resource "aws_iam_role" "this" {
  name                  = module.model.parameters.role_name
  path                  = module.model.parameters.role_path
  max_session_duration  = 3600
  force_detach_policies = false
  assume_role_policy    = module.model.policy
  tags                  = module.model.tags
  depends_on            = [aws_iam_openid_connect_provider.github]
}
