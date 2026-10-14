variable "lab" { type = any }
variable "trust_mode" {
  type    = string
  default = "narrow"
}
variable "guard_endpoint" {
  type = string
  validation {
    condition     = can(regex("^http://127\\.0\\.0\\.1:[0-9]+$", var.guard_endpoint))
    error_message = "guard_endpoint must be the helper's loopback rejecting endpoint."
  }
}
