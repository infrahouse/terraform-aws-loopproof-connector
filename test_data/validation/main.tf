# Passes every input straight to the module, so the tests can plan it with invalid values. The
# parameters' ARNs name parameters the tests create, so the module's reads find them at plan. The tests set
# external_ids and registration_token as TF_VAR_ environment variables, as a runner does.
module "connector" {
  source = "../../"

  environment                      = var.environment
  control_plane_account_id         = var.control_plane_account_id
  external_ids_parameter_arn       = var.external_ids_parameter_arn
  external_ids                     = var.external_ids
  registration_token_parameter_arn = var.registration_token_parameter_arn
  registration_token               = var.registration_token
  event_bus_arn                    = var.event_bus_arn
  registration_url                 = var.registration_url
  severities                       = var.severities
  excluded_accounts                = var.excluded_accounts
  threat_accept_rules              = var.threat_accept_rules
  vulnerability_accept_rules       = var.vulnerability_accept_rules
  tenant_settings                  = var.tenant_settings
}
