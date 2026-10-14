module "model" {
  source     = "../modules/model"
  lab        = var.lab
  trust_mode = var.trust_mode
}
