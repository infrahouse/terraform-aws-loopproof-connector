# The connector for a tenant whose Terraform may not decrypt SSM parameters: no Part 1, and both values from
# variables, which the machine that runs Terraform, your runner, sets from its own secrets. Apply it in the account
# where Security Hub collects your findings (the delegated administrator, or your single account), in Security Hub's
# home Region.

terraform {
  # 1.10.0 refuses to apply a saved plan while TF_VAR_loopproof_external_ids is set, and its error shows the value.
  required_version = ">= 1.10.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

module "loopproof_connector" {
  source = "../../"

  environment              = var.environment
  control_plane_account_id = var.control_plane_account_id
  external_ids             = var.loopproof_external_ids
  registration_token       = var.loopproof_registration_token
  event_bus_arn            = var.event_bus_arn
  registration_url         = var.registration_url
}
