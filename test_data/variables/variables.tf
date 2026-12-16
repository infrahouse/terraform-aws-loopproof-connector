variable "region" {
  type = string
}

variable "role_arn" {
  type    = string
  default = null
}

variable "control_plane_region" {
  type    = string
  default = "us-west-1"
}

variable "environment" {
  type = string
}

variable "registration_url" {
  type = string
}

# The two values, declared as the README tells a tenant to, and never in terraform.tfvars.json: the tests set them
# as TF_VAR_loopproof_external_ids and TF_VAR_loopproof_registration_token.
variable "loopproof_external_ids" {
  type      = list(string)
  sensitive = true
}

variable "loopproof_registration_token" {
  type      = string
  sensitive = true
  ephemeral = true
}
