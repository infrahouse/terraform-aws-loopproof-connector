# The connector role: LoopProof's control plane assumes it to read findings and update their
# status and comment, to read the tags of the resources the findings relate to, from ECR and from
# AWS Config aggregators, whose queries return any configuration an aggregator holds, not only tags,
# and to read GuardDuty's own copy of its findings.

data "aws_iam_policy_document" "connector_trust" {
  statement {
    sid     = "LoopProofControlPlane"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [local.control_plane_root]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [local.control_plane_role_pattern]
    }

    # Two values during a rotation, so the old ExternalId keeps working until LoopProof switches.
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = local.external_ids
    }
  }
}

# The V2 APIs have no IAM actions of their own: GetFindingsV2 is authorized as securityhub:GetFindings
# and BatchUpdateFindingsV2 as securityhub:BatchUpdateFindings. Neither action requires a resource type
# (hub and hubv2 are optional), and neither lists dependent actions.
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_securityhub.html
# https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindingsV2.html
# https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindingsV2.html
data "aws_iam_policy_document" "connector_permissions" {
  statement {
    sid       = "ReadFindings"
    actions   = ["securityhub:GetFindings"]
    resources = ["*"]
  }

  statement {
    sid       = "UpdateFindings"
    actions   = ["securityhub:BatchUpdateFindings"]
    resources = ["*"]
  }

  # LoopProof sets a finding's status and comment, never its severity.
  statement {
    sid       = "DenySeverityUpdates"
    effect    = "Deny"
    actions   = ["securityhub:BatchUpdateFindings"]
    resources = ["*"]

    condition {
      test     = "Null"
      variable = "securityhub:OCSFSyntaxPath/SeverityId"
      values   = ["false"]
    }
  }

  # securityhub:BatchUpdateFindings also authorizes the ASFF BatchUpdateFindings API, whose requests
  # carry no OCSF fields. Requiring StatusId or Comment confines the role to BatchUpdateFindingsV2.
  statement {
    sid       = "DenyUpdatesWithoutStatusOrComment"
    effect    = "Deny"
    actions   = ["securityhub:BatchUpdateFindings"]
    resources = ["*"]

    condition {
      test     = "Null"
      variable = "securityhub:OCSFSyntaxPath/StatusId"
      values   = ["true"]
    }

    condition {
      test     = "Null"
      variable = "securityhub:OCSFSyntaxPath/Comment"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "connector" {
  name = local.connector_role_name
  description = join(" ", [
    "Lets LoopProof ${var.environment} read Security Hub findings and set their status and comment,",
    "read GuardDuty findings, read ECR repositories' tags, and query AWS Config aggregators,",
    "which return any configuration they hold.",
  ])
  # The trust policy holds the ExternalIds. Terraform doesn't carry the sensitivity of the parameter's value, or of
  # the external_ids input, into the policy document's JSON, so mark it here to keep the ExternalIds out of plan
  # output.
  assume_role_policy = sensitive(data.aws_iam_policy_document.connector_trust.json)

  tags = merge(
    local.tags,
    {
      module_version = local.module_version
    }
  )
}

resource "aws_iam_role_policy" "connector" {
  name   = "security-hub-findings"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_permissions.json
}

# LoopProof reads the excluded accounts with the connector role. KMS encrypts only SecureString
# parameters, so reading a String parameter takes no KMS permission.
# https://docs.aws.amazon.com/kms/latest/developerguide/services-parameter-store.html
data "aws_iam_policy_document" "connector_excluded_accounts" {
  statement {
    sid       = "ReadExcludedAccounts"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.excluded_accounts.arn]
  }
}

resource "aws_iam_role_policy" "connector_excluded_accounts" {
  name   = "excluded-accounts-parameter"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_excluded_accounts.json
}

# LoopProof reads the accept rules with the connector role (IH-60): all of them by path, and one or a few by
# name. The grant is there with no rule, so that LoopProof can tell a tenant without rules, whose read returns
# none, from a connector too old to have them, whose role refuses the read. Whoever may read a path may read
# every parameter under it with GetParametersByPath, so it is granted on the rules' path and nothing above.
# The rules are String parameters, whose reads need no KMS permission.
# https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-access.html
data "aws_iam_policy_document" "connector_accept_rules" {
  statement {
    sid       = "ReadAcceptRulesByPath"
    actions   = ["ssm:GetParametersByPath"]
    resources = [local.accept_rules_path_arn]
  }

  # "/*", not "*": a path that only starts like the rules', such as accept-rules-old, isn't theirs.
  statement {
    sid       = "ReadAcceptRules"
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = ["${local.accept_rules_path_arn}/*"]
  }
}

resource "aws_iam_role_policy" "connector_accept_rules" {
  name   = "accept-rules-parameters"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_accept_rules.json
}

# LoopProof reads the tenant's settings with the connector role (IH-156): the one parameter, by name, and nothing
# else. It is a String parameter, whose read needs no KMS permission.
data "aws_iam_policy_document" "connector_tenant_settings" {
  statement {
    sid       = "ReadTenantSettings"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.tenant_settings.arn]
  }
}

resource "aws_iam_role_policy" "connector_tenant_settings" {
  name   = "tenant-settings-parameter"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_tenant_settings.json
}

# Resource tags. Where a finding's resource carries no tags, LoopProof derives them from a related resource:
# an ECR image's from its repository, which neither Inspector's nor Security Hub's finding carries.

# The direct read, of this account's repositories. Every Region: Security Hub's home Region collects the
# linked Regions' findings, and a repository is in its finding's Region. tag:GetResources would serve too,
# but takes no resource ARN and reads every tagged resource; ecr:ListTagsForResource can be held to
# repositories. It has no dependent actions, and tags aren't encrypted, so it needs no KMS permission.
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerregistry.html
data "aws_iam_policy_document" "connector_repository_tags" {
  statement {
    sid       = "ReadRepositoryTags"
    actions   = ["ecr:ListTagsForResource"]
    resources = ["arn:${local.partition}:ecr:*:${local.account_id}:repository/*"]
  }
}

resource "aws_iam_role_policy" "connector_repository_tags" {
  name   = "ecr-repository-tags"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_repository_tags.json
}

# The aggregator query, for a tenant with AWS Control Tower, whose Config aggregator in the Audit account,
# aws-controltower-GuardrailsComplianceAggregator, holds the tags of the organization's resources. IAM
# names an aggregator by an ARN that ends in an ID AWS Config generates, not its name, so the grant covers
# every aggregator of the account in the module's Region (Aleks, 2026-10-27): no lookup, and for a tenant
# without one it matches nothing. LoopProof needs nothing to find it: SelectAggregateResourceConfig takes
# the aggregator's name.
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsconfig.html
data "aws_iam_policy_document" "connector_config_aggregator" {
  statement {
    sid       = "QueryConfigAggregators"
    actions   = ["config:SelectAggregateResourceConfig"]
    resources = ["arn:${local.partition}:config:${local.region}:${local.account_id}:config-aggregator/*"]
  }
}

resource "aws_iam_role_policy" "connector_config_aggregator" {
  name   = "config-aggregator-query"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_config_aggregator.json
}

# GuardDuty's own copy of a finding (IH-239). Security Hub's copy of a GuardDuty finding can leave out the
# containers GuardDuty lists under a Kubernetes workload or an ECS task, and GuardDuty's copy has them (observed
# on 2026-12-16). The role may read that copy with GetFindings, by detector ID and finding ID, in the finding's
# Region, for LoopProof to name the container. It takes ListDetectors too, because the detector in a finding's ARN
# isn't always the caller's: GuardDuty refuses its administrator account a member's detector ID, but returns the
# member's finding with the administrator account's own detector, which ListDetectors returns (observed on
# 2026-12-16). In an organization the connector is in Security Hub's delegated administrator account: where that
# account is GuardDuty's administrator account too, the role reads the members' findings, and elsewhere only its
# own.
# AWS lists no resource type and no service-specific condition key for either action, so both are on "*", and IAM
# can't hold them to a detector or to some findings. Every Region on purpose, with no aws:RequestedRegion
# condition: Security Hub's home Region collects the linked Regions' findings, and GuardDuty is regional, so a
# finding is read in its own Region. Nothing else of GuardDuty: no list of findings, no detector's or member's
# settings, and no write.
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_guardduty.html
# https://servicereference.us-east-1.amazonaws.com/v1/guardduty/guardduty.json
data "aws_iam_policy_document" "connector_guardduty_findings" {
  statement {
    sid       = "ListGuardDutyDetectors"
    actions   = ["guardduty:ListDetectors"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadGuardDutyFindings"
    actions   = ["guardduty:GetFindings"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "connector_guardduty_findings" {
  name   = "guardduty-findings"
  role   = aws_iam_role.connector.id
  policy = data.aws_iam_policy_document.connector_guardduty_findings.json
}

# The forwarder role: EventBridge assumes it to put the matching findings on the control-plane bus.

data "aws_iam_policy_document" "forwarder_trust" {
  statement {
    sid     = "EventBridgeFindingsRule"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.findings.arn]
    }
  }
}

data "aws_iam_policy_document" "forwarder_permissions" {
  statement {
    sid       = "PutEventsOnControlPlaneBus"
    actions   = ["events:PutEvents"]
    resources = [var.event_bus_arn]
  }
}

resource "aws_iam_role" "forwarder" {
  name               = local.forwarder_role_name
  description        = "Lets EventBridge forward Security Hub findings to LoopProof ${var.environment}."
  assume_role_policy = data.aws_iam_policy_document.forwarder_trust.json
  tags               = local.tags
}

resource "aws_iam_role_policy" "forwarder" {
  name   = "put-events"
  role   = aws_iam_role.forwarder.id
  policy = data.aws_iam_policy_document.forwarder_permissions.json
}
