variable "region" {
  type        = string
  description = "Security Hub's home Region."
}

variable "environment" {
  type        = string
  description = "LoopProof's environment, from the generated module call."
}

variable "control_plane_account_id" {
  type        = string
  description = "LoopProof's control-plane account ID, from the generated module call."
}

variable "event_bus_arn" {
  type        = string
  description = "LoopProof's event bus ARN, from the generated module call."
}

variable "registration_url" {
  type        = string
  description = "LoopProof's registration endpoint, from the generated module call."
}

# The two values. The runner sets them from its own secrets, as TF_VAR_loopproof_external_ids and
# TF_VAR_loopproof_registration_token, for the plan and again for the apply. Never give either a default, or a value
# in code or a tfvars file. Without a default, Terraform names the one that isn't set.
variable "loopproof_external_ids" {
  type        = list(string)
  description = "ExternalIds that LoopProof presents to the connector role: one, or two during a rotation."
  sensitive   = true
}

# Ephemeral, so that Terraform saves the token in no plan. Keep it set after the connector registers: a replaced
# connector role registers again with it.
variable "loopproof_registration_token" {
  type        = string
  description = "Registration token from LoopProof's onboarding."
  sensitive   = true
  ephemeral   = true
}
