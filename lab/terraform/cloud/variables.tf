variable "lab" { type = any }
variable "trust_mode" {
  type    = string
  default = "narrow"
}
variable "aws_profile" {
  type     = string
  nullable = false
  validation {
    condition     = length(var.aws_profile) > 0 && trimspace(var.aws_profile) == var.aws_profile
    error_message = "An explicit AWS CLI profile is required."
  }
}
