# A tenant's root without SSM, as the README tells one to write it: no Part 1, and both values from variables,
# which the tests set as TF_VAR_ environment variables, as a runner does. In the tests, the "control plane" is the
# test account itself.

data "aws_caller_identity" "current" {}

# The role Terraform runs as; the tests assume the probe role from it.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

resource "aws_cloudwatch_event_bus" "control_plane" {
  provider = aws.control_plane
  name     = "loopproof-${var.environment}-findings"
}

module "connector" {
  source = "../../"

  environment              = var.environment
  control_plane_account_id = data.aws_caller_identity.current.account_id
  external_ids             = var.loopproof_external_ids
  registration_token       = var.loopproof_registration_token
  event_bus_arn            = aws_cloudwatch_event_bus.control_plane.arn
  registration_url         = var.registration_url
}

# Stands in for one of the control plane's roles: its name matches loopproof-<environment>-*.
data "aws_iam_policy_document" "probe_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [data.aws_iam_session_context.current.issuer_arn]
    }
  }
}

data "aws_iam_policy_document" "probe_permissions" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = [module.connector.role_arn]
  }
}

resource "aws_iam_role" "probe" {
  name               = "loopproof-${var.environment}-probe"
  assume_role_policy = data.aws_iam_policy_document.probe_trust.json
}

resource "aws_iam_role_policy" "probe" {
  name   = "assume-connector"
  role   = aws_iam_role.probe.id
  policy = data.aws_iam_policy_document.probe_permissions.json
}
