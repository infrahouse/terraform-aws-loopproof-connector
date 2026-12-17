# LoopProof connector

The LoopProof connector gives [LoopProof](https://loopproof.ai) the access it needs in your AWS account to turn
your Security Hub findings into Linear tickets, and nothing more:

* **A cross-account IAM role**, `loopproof-<environment>-connector`. LoopProof's control plane assumes it, with an
  ExternalId, to read findings and set their status and comment.
* **Resource tags.** For the findings whose resource carries none, the role reads your ECR repositories' tags, and
  queries your Config aggregators, such as AWS Control Tower's, for the tags of your other accounts' resources. A
  query can return any configuration an aggregator holds, not only tags.
* **GuardDuty findings.** For the containers that Security Hub's copy of a GuardDuty finding can leave out (see
  [GuardDuty findings](architecture.md#guardduty-findings)), the role may list your GuardDuty detectors and read
  GuardDuty's own copy of a finding, whole, in every Region.
* **Forwarding.** An EventBridge rule sends Security Hub's "Findings Imported V2" events to LoopProof's event bus,
  GuardDuty's findings at every severity and the others of the severities you choose, through a role that may only
  put events on that bus.
* **Excluded accounts.** The findings of the accounts you exclude never leave your account, and an SSM parameter
  tells LoopProof which they are.
* **Self-registration.** On the apply that creates the role, the module reports the role's ARN and the Region to
  LoopProof, once, with a registration token.
* **Credentials kept out of your code.** The ExternalIds and the token live in SSM SecureString parameters in your
  account, which the module reads, or where your Terraform may not decrypt those, in your runner's secrets, which set
  two variables. The token is in neither the plan nor the state.

## Features

* Trust limited to the control plane's `loopproof-<environment>-*` roles and to one or two ExternalIds
* In Security Hub, `securityhub:GetFindings` and `securityhub:BatchUpdateFindings` only; updates are confined to
  status and comment
* Tags: `ecr:ListTagsForResource` on your account's repositories, and `config:SelectAggregateResourceConfig` on your
  account's aggregators in the module's Region, which returns more than tags
* In GuardDuty, `guardduty:ListDetectors` and `guardduty:GetFindings` only, in every Region
* Forwarding of new, updated and closed findings, GuardDuty's at every severity and the others' by OCSF severity,
  across accounts and Regions
* Account exclusion at the edge, with the list published for LoopProof in SSM
* Accept rules, the risks you accept, changed by pull request in your repository and published for LoopProof in SSM
* Your settings in LoopProof, such as your SLA targets, changed by pull request and published for LoopProof in SSM
* ExternalId rotation without a failed `AssumeRole`, and without a change to your Terraform
* One registration call, at apply, with `curl`; no call on a plan

## Quick Start

LoopProof's onboarding generates the Terraform for you, in two parts that go in one root. Part 1 creates two SSM
SecureString parameters with a write-only placeholder; Part 2 passes their ARNs to the module:

```hcl
resource "aws_ssm_parameter" "loopproof_external_ids" {
  name             = "/loopproof/production/external-ids"
  type             = "SecureString"
  value_wo         = "unset"
  value_wo_version = 1
}

resource "aws_ssm_parameter" "loopproof_registration_token" {
  name             = "/loopproof/production/registration-token"
  type             = "SecureString"
  value_wo         = "unset"
  value_wo_version = 1
}

module "loopproof_connector" {
  source  = "registry.infrahouse.com/infrahouse/loopproof-connector/aws"
  version = "1.6.0"

  environment                      = "production"
  control_plane_account_id         = "123456789012"
  external_ids_parameter_arn       = aws_ssm_parameter.loopproof_external_ids.arn
  registration_token_parameter_arn = aws_ssm_parameter.loopproof_registration_token.arn
  event_bus_arn                    = "arn:aws:events:us-west-1:123456789012:event-bus/loopproof-production-findings"
  registration_url                 = "https://api.loopproof.ai/connector/registrations"
}
```

Then apply, fill both parameters, and apply again. If your Terraform may not decrypt SSM parameters, pass both values
from variables your runner sets instead: see [Without SSM](getting-started.md#without-ssm). Next:
[Getting Started](getting-started.md).
