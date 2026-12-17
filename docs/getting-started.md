# Getting Started

## Prerequisites

* Security Hub (the OCSF-based Security Hub, which emits "Findings Imported V2" events) enabled.
* Terraform `>= 1.11` for the root below, or `>= 1.10.5` for the one [without SSM](#without-ssm), with the AWS provider
  `>= 6.0`. The module itself needs `>= 1.10`.
* A Linux or macOS machine to run Terraform, with `curl` 7.76.0 or later and HTTPS access to LoopProof's API.
  Windows isn't supported. Without access to the API, see
  [A machine that can't reach LoopProof](#a-machine-that-cant-reach-loopproof).
* The AWS CLI, to fill the parameters.
* Credentials for the account and Region described below, allowed to manage IAM roles, EventBridge rules and SSM
  parameters, and `ssm:GetParameter` on `/loopproof/<environment>/*`; see
  [Security](security.md#permissions-for-whoever-applies-it). If they may not decrypt SSM parameters, install the
  connector [without SSM](#without-ssm).
* The two parts of Terraform from LoopProof's onboarding, and the ExternalId and registration token (`lprt_…`) it
  shows you once. The token is valid for 24 hours.

## Where to install it

Install the module in the account where Security Hub collects your findings, in Security Hub's home Region:

| Setup | Account |
|-------|---------|
| Control Tower, or an Organization | Security Hub's delegated administrator, usually Audit |
| A single account | That account |

In that account and Region, Security Hub's EventBridge feed carries the findings of every member account and of every
linked Region, and `GetFindingsV2` can read them all.

With AWS Control Tower, LoopProof also reads the tags of your other accounts' resources from Control Tower's Config
aggregator in Audit, with nothing to set, if Control Tower's home Region is that Region too. The role's query of an
aggregator can return any configuration it holds, not only tags; see [Architecture](architecture.md#resource-tags)
and [Security](security.md#permissions).

## First deployment

1. **Add both parts to one root.** Part 1 creates the two SSM SecureString parameters with the write-only placeholder
   `unset`; Part 2 calls the module with their ARNs:

    ```hcl
    resource "aws_ssm_parameter" "loopproof_external_ids" {
      name             = "/loopproof/production/external-ids"
      description      = "ExternalIds that LoopProof presents to the connector role, as a JSON list."
      type             = "SecureString"
      value_wo         = "unset"
      value_wo_version = 1
    }

    resource "aws_ssm_parameter" "loopproof_registration_token" {
      name             = "/loopproof/production/registration-token"
      description      = "Registration token from LoopProof's onboarding."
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

    The placeholder is write-only, so Terraform never stores the value or compares it, and never writes it again.

2. **Apply.** It creates the two parameters, then stops with an error that names the parameter to fill:

    ```text
    Error: Resource postcondition failed

    The SSM parameter
    arn:aws:ssm:us-east-1:111122223333:parameter/loopproof/production/external-ids
    still holds the placeholder "unset".
    Put the ExternalId from LoopProof's onboarding in it, as a JSON list such as
    ["<ExternalId>"], and apply again.
    ```

    Applying with `-target` on the two parameters creates them without the error.

3. **Fill both parameters.** Each command asks for the value without echoing it and passes it to the AWS CLI on its
   standard input, so it is on no command line and in no shell history:

    ```bash
    printf 'ExternalId: ' >&2; stty -echo; read -r value; stty echo; printf '\n' >&2
    printf '["%s"]' "$value" | aws ssm put-parameter --overwrite --type SecureString \
      --name /loopproof/production/external-ids --value file:///dev/stdin; unset value
    ```

    ```bash
    printf 'Registration token: ' >&2; stty -echo; read -r value; stty echo; printf '\n' >&2
    printf '%s' "$value" | aws ssm put-parameter --overwrite --type SecureString \
      --name /loopproof/production/registration-token --value file:///dev/stdin; unset value
    ```

    Use the account and Region of step 2. With a customer-managed KMS key on the parameters, add `--key-id` with it:
    without it, SSM re-encrypts the value with `aws/ssm`.

4. **Apply again.** It creates the connector and registers the role with LoopProof, once. If LoopProof refuses the
   token, the apply fails and says what to do; see
   [Troubleshooting](troubleshooting.md#the-apply-fails-with-loopproof-refused-the-connector-registration).

5. **Finish onboarding in LoopProof.** It proves the account by assuming the role. Until then, LoopProof's bus
   refuses your events; see [Troubleshooting](troubleshooting.md#eventbridge-reports-failed-invocations).

Later plans and applies read the parameters but never call LoopProof. Keep both parameters, since the module reads
them on every plan, and keep the token in its parameter: it registers the role again when the role is replaced. A
lost token has to come from LoopProof: before LoopProof has proven your account, a new one comes from its onboarding;
after, an admin of your tenant mints one on LoopProof's Settings page. Register with a new token within its 24 hours,
since LoopProof refuses an unused token once it has expired:
`terraform apply -replace=module.<name>.terraform_data.registration`, which changes nothing, or a plain apply if the
registration is tainted. See [Security](security.md#the-registration-token).

## Without SSM

Where your Terraform may not decrypt SSM parameters, skip Part 1. Your root declares two variables, and the machine that
runs Terraform, your runner, sets them from its own secrets:

1. **Declare the variables and pass them to the module,** in place of the two ARNs:

    ```hcl
    terraform {
      required_version = ">= 1.10.5"
    }

    variable "loopproof_external_ids" {
      description = "ExternalIds that LoopProof presents to the connector role. The runner sets it from its secrets."
      type        = list(string)
      sensitive   = true
    }

    variable "loopproof_registration_token" {
      description = "Registration token from LoopProof's onboarding. The runner sets it from its secrets."
      type        = string
      sensitive   = true
      ephemeral   = true
    }

    module "loopproof_connector" {
      source  = "registry.infrahouse.com/infrahouse/loopproof-connector/aws"
      version = "1.6.0"

      environment              = "production"
      control_plane_account_id = "123456789012"
      external_ids             = var.loopproof_external_ids
      registration_token       = var.loopproof_registration_token
      event_bus_arn            = "arn:aws:events:us-west-1:123456789012:event-bus/loopproof-production-findings"
      registration_url         = "https://api.loopproof.ai/connector/registrations"
    }
    ```

    Declare the token's variable `ephemeral`, as above: a variable that isn't puts the token in every saved plan.

2. **Put both values in your runner's secrets,** and have it set them as environment variables, for the plan and again
   for the apply:

    | Environment variable | Value |
    |----------------------|-------|
    | `TF_VAR_loopproof_external_ids` | The ExternalId, in a JSON list: `["<ExternalId>"]` |
    | `TF_VAR_loopproof_registration_token` | The registration token, `lprt_…`, as it is |

    Never write either value in code, a comment or a tfvars file, and never pass it with `-var`. Terraform can't tell
    where a variable's value came from, so the module can't check this for you.

3. **Apply,** with `terraform apply`, or `terraform plan -out=<file>` and `terraform apply <file>`. One apply creates
   the connector and registers the role with LoopProof, once: both values are known at plan, so there's nothing to fill.

4. **Finish onboarding in LoopProof,** as in step 5 above.

Keep both variables set: every plan, apply and destroy needs them. Later plans and applies never call LoopProof, though
the token stays set, and it registers the role again when the role is replaced. A new token, which comes from LoopProof
as a lost one does above, goes in your runner's secrets. To rotate the ExternalId, change the runner's secret; see
[Security](security.md#rotating-the-externalid).

Use Terraform 1.10.5 or later: 1.10.0 refuses to apply a saved plan while `TF_VAR_loopproof_external_ids` is set, and
its error shows the ExternalId (observed on 2026-12-16).

## A machine that can't reach LoopProof

The registration needs HTTPS from the machine that runs Terraform to `registration_url`. Without it, the apply that
creates the connector creates everything else, then fails at the registration with `curl`'s error, the role's ARN and
the Region. Paste those into LoopProof's onboarding: before LoopProof has proven your account, that registers the role
without a token. The registration stays tainted, so each later apply tries again and fails the same way, until one runs
from a machine that can reach LoopProof, or until LoopProof has proven your account and you clear the taint.

Once LoopProof has proven your account, it takes no paste: the registration needs a registration token and a machine
that reaches LoopProof. But LoopProof needs no registration any more, and
`terraform untaint 'module.<name>.terraform_data.registration'` stops the failing applies from the machine that can't
reach it. It registers nothing, so it is safe only after the proof. How to tell, and more, is in
[Troubleshooting](troubleshooting.md#the-registration-fails-on-every-apply-from-a-machine-that-cant-reach-loopproof).
