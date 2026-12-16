# terraform-aws-loopproof-connector

[![Need Help?](https://img.shields.io/badge/Need%20Help%3F-Contact%20Us-0066CC)](https://infrahouse.com/contact)
[![Docs](https://img.shields.io/badge/docs-github.io-blue)](https://infrahouse.github.io/terraform-aws-loopproof-connector/)
[![Registry](https://img.shields.io/badge/Terraform-Registry-purple?logo=terraform)](https://registry.terraform.io/modules/infrahouse/loopproof-connector/aws/latest)
[![Release](https://img.shields.io/github/release/infrahouse/terraform-aws-loopproof-connector.svg)](https://github.com/infrahouse/terraform-aws-loopproof-connector/releases/latest)
[![AWS Security Hub](https://img.shields.io/badge/AWS-Security%20Hub-orange?logo=amazonwebservices)](https://aws.amazon.com/security-hub/)
[![AWS EventBridge](https://img.shields.io/badge/AWS-EventBridge-orange?logo=amazonwebservices)](https://aws.amazon.com/eventbridge/)
[![Security](https://img.shields.io/github/actions/workflow/status/infrahouse/terraform-aws-loopproof-connector/vuln-scanner-pr.yml?label=Security)](https://github.com/infrahouse/terraform-aws-loopproof-connector/actions/workflows/vuln-scanner-pr.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

The LoopProof connector. LoopProof turns your AWS Security Hub findings into Linear tickets; this module gives it
the access it needs in your account, and nothing more:

* a cross-account IAM role that LoopProof's control plane assumes, with an ExternalId, to read findings and set
  their status and comment, to read GuardDuty's own copy of its findings, and to read the tags of the resources they
  relate to: your ECR repositories' tags, and queries of your Config aggregators, which return any configuration an
  aggregator holds, not only tags;
* an EventBridge rule that forwards Security Hub's "Findings Imported V2" events to LoopProof's event bus:
  GuardDuty's findings at every severity, and the other findings of the severities you choose, except the findings of
  the accounts you exclude;
* an SSM parameter that tells LoopProof which accounts you exclude, one per accept rule, the risks you accept, and one
  with your settings in LoopProof, such as your SLA targets;
* one call, on the apply that creates the role, that reports the role's ARN and the Region to LoopProof, so
  onboarding needs no copy and paste.

## Why This Module?

Connecting a third-party service to Security Hub usually means a hand-made role with broad Security Hub
permissions, a long-lived ExternalId in a tfvars file, and an ARN pasted into a web form. This module:

* trusts only LoopProof's own roles for your environment, by role name and ExternalId;
* grants the two IAM actions the Security Hub v2 APIs need, and denies any update but status and comment;
* reads your ECR repositories' tags, and nothing else of ECR, and queries your Config aggregators, such as AWS Control
  Tower's, whose answers can hold any configuration an aggregator holds;
* lists your GuardDuty detectors and reads GuardDuty's findings by their IDs, and nothing else of GuardDuty;
* treats the ExternalId and the registration token as credentials: it reads both from SSM SecureString parameters
  in your account or, where your Terraform may not decrypt those, takes both from variables your runner sets from its
  own secrets. Neither value belongs in your code or a tfvars file, and the token is in neither the plan nor the
  state;
* rotates the ExternalId without a single failed `AssumeRole`, and without a change to your Terraform;
* registers itself once, at apply, and never calls LoopProof on a plan.

## Features

* Connector role `loopproof-<environment>-connector`, assumable only by the control plane's
  `loopproof-<environment>-*` roles presenting one of one or two ExternalIds
* Least-privilege permissions: `securityhub:GetFindings` and `securityhub:BatchUpdateFindings`, the latter confined
  to the status and the comment
* Resource tags: `ecr:ListTagsForResource` on your account's repositories, and `config:SelectAggregateResourceConfig`
  on your account's Config aggregators in the module's Region, such as AWS Control Tower's, which returns any
  configuration they hold, not only tags
* GuardDuty findings: `guardduty:ListDetectors` and `guardduty:GetFindings` in every Region, for the containers
  Security Hub's copy of a GuardDuty finding can leave out (see [GuardDuty findings](#guardduty-findings))
* Forwarding of new, updated and closed findings, GuardDuty's at every severity and the others' by OCSF severity, to a
  bus in another account and Region
* Account exclusion: the findings of the accounts in `excluded_accounts` never leave your account, and the list is
  published in SSM for LoopProof to read
* Accept rules: the risks you accept, written in `threat_accept_rules` and `vulnerability_accept_rules` and changed by
  pull request in your repository, each published in SSM for LoopProof to read and never to write
* Your settings in LoopProof: your SLA targets, thresholds, quiet window, ticket budget and review due, written in
  `tenant_settings` and changed by pull request, published in SSM for LoopProof to read, LoopProof's defaults for
  those you leave out
* Forwarder role that may only `events:PutEvents` on LoopProof's bus
* The ExternalIds and the registration token from SSM parameters, or both from variables: the ExternalIds checked
  before use, the token an ephemeral value either way
* Self-registration once, at apply, with `curl`, retried on connection errors and 5xx answers only
* Input validation for account ID, parameter ARNs, the two values when they come from variables, bus ARN,
  registration URL, severities, excluded accounts, the shape of each accept rule, and your settings, refusing a
  misspelled one

## Quick Start

LoopProof's onboarding shows you the ExternalId and a registration token, once, and generates the Terraform for
you, in two parts that go in the same root. It looks like this. If your Terraform may not decrypt SSM parameters,
install it [without SSM](#without-ssm-both-values-from-variables) instead.

**Part 1, the values.** Two SSM SecureString parameters in the account and Region where you install the connector,
created with the placeholder `unset`. The placeholder is write-only (`value_wo`), so Terraform never stores or
compares the value, and never writes it again: you fill the parameters yourself, below. Write-only arguments need
Terraform 1.11.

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
```

**Part 2, the connector.** The module takes the two parameters' ARNs, never their values, and reads them itself
with the AWS provider's credentials:

```hcl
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

If you manage parameters another way, skip Part 1 and pass the ARNs of your own SecureString parameters as strings.

### Installing: apply, fill, apply

1. **`terraform apply`.** It creates the two parameters. The module waits for them, reads the placeholder, and
   stops with an error that names the parameter to fill. Nothing else is created yet.
2. **Fill both parameters**, with the commands below, in the same account and Region.
3. **`terraform apply`** again. It creates the connector and registers the role with LoopProof.

`terraform apply -target` on the two parameters, then a plain apply, does the same without the first error.

### Filling the parameters

Each command asks for the value without echoing it, and hands it to the AWS CLI on its standard input, so it is on
no command line and in no shell history. Use credentials and a Region for the account where you install the
connector, and the parameter names from Part 1.

The ExternalIds, as a JSON list:

```bash
printf 'ExternalId: ' >&2; stty -echo; read -r value; stty echo; printf '\n' >&2
printf '["%s"]' "$value" | aws ssm put-parameter --overwrite --type SecureString \
  --name /loopproof/production/external-ids --value file:///dev/stdin; unset value
```

The registration token:

```bash
printf 'Registration token: ' >&2; stty -echo; read -r value; stty echo; printf '\n' >&2
printf '%s' "$value" | aws ssm put-parameter --overwrite --type SecureString \
  --name /loopproof/production/registration-token --value file:///dev/stdin; unset value
```

If Part 1 gives the parameters a customer-managed KMS key (`key_id`), add `--key-id` with that key to both
commands: without it, SSM re-encrypts the value with the default key `aws/ssm`.

### Without SSM: both values from variables

Where your Terraform may not decrypt SSM parameters, skip Part 1, and pass both values to the module from two
variables of your root, which the machine that runs Terraform, your runner, sets from its own secrets:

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

1. **Put both values in your runner's secrets,** and have it set them as environment variables, for the plan and for
   the apply:

    | Environment variable | Value |
    |----------------------|-------|
    | `TF_VAR_loopproof_external_ids` | The ExternalId, in a JSON list: `["<ExternalId>"]` |
    | `TF_VAR_loopproof_registration_token` | The registration token, `lprt_…`, as it is |

   Never write either value in code, a comment or a tfvars file, and never pass it with `-var`. Terraform can't tell
   where a variable's value came from, so the module can't check this for you.
2. **`terraform apply`**, or `terraform plan -out=<file>` and `terraform apply <file>`. One apply creates the
   connector and registers the role with LoopProof: there's nothing to fill.

* **The apply needs the token again.** Its variable is ephemeral, so that the token is in no saved plan. An apply of
  a saved plan without it stops before it creates anything, and says that `loopproof_registration_token` must also be
  set during the apply phase.
* **Keep both variables set** after the connector registers: every plan, apply and destroy needs them. A token that
  stays set registers nothing again; see [Keep the token](#keep-the-token).
* **Both values come the same way.** The module refuses a plan with one value from a parameter and the other from a
  variable, with a value from both, and with a value from neither.
* **Use Terraform 1.10.5 or later.** Terraform 1.10.0 refuses to apply a saved plan while
  `TF_VAR_loopproof_external_ids` is set, and its error shows the ExternalId (observed on 2026-12-16).

A runnable version is in [examples/variables](examples/variables/).

### Where to install it

Install it in the account where Security Hub collects your findings, in Security Hub's **home Region**:

* with AWS Control Tower or an AWS Organization, that's the Security Hub delegated administrator, usually the Audit
  account;
* otherwise, it's your single account.

There, Security Hub's event feed includes the findings of the member accounts and of the linked Regions.

### Permissions for whoever applies it

Besides managing IAM roles, EventBridge rules and SSM parameters:

* `curl` 7.76.0 or later on the machine that runs Terraform, Linux or macOS, with HTTPS access to
  `registration_url`. Windows isn't supported;
* with the two values in SSM parameters:
  * `ssm:GetParameter` on `/loopproof/<environment>/*`: the module reads both parameters, decrypted, on every plan
    and apply;
  * `kms:Decrypt` on the key, if Part 1 gives the parameters a customer-managed key instead of the default
    `aws/ssm`, whose key policy already allows it to the account's principals;
  * for the fill commands, `ssm:PutParameter`, and with a customer-managed key `kms:Encrypt` and
    `kms:GenerateDataKey`;
* with the two values from variables, nothing more: Terraform reads no `SecureString` parameter, and needs no KMS
  permission.

Either way, the module publishes your excluded accounts, accept rules and settings in SSM `String` parameters, which
aren't encrypted, and managing those takes `ssm:GetParameter` on them: Terraform reads them on every plan and apply. The
AWS provider sets `WithDecryption` on each of those reads too, where it changes nothing, so a policy or an alert that
goes by the call, not by the key, meets it.

### The values are credentials

LoopProof generates the ExternalId and the token, and treats both as credentials; so does the module:

* it takes both from SSM parameters, by their ARNs, or both from variables, so neither needs to be in your code or a
  tfvars file. Keep them out: where a variable's value comes from is the one thing here that the module can't check;
* the ExternalIds are checked before they're used: the placeholder, or anything but one or two ExternalIds, stops the
  run with a message that names the parameter, or the input, and never shows the value;
* the plan shows the connector role's trust policy, which holds the ExternalIds, as `(sensitive value)`;
* the token is an ephemeral value, read from its parameter or passed in: it is in neither the plan nor the state, and
  reaches `curl` through its environment and standard input, never a command line;
* no output, tag or description holds either.

The ExternalIds are in the state, in the trust policy and in the module's read of their parameter. They are in any
saved plan file (`terraform plan -out`) too, which also holds the value of a variable that isn't ephemeral, as
`loopproof_external_ids` isn't. And anyone in your account allowed `iam:GetRole` can read them in the role. That is
unavoidable, and inside your account; protect saved plans, such as CI artifacts, as you protect the state.

Terraform's own log, which `TF_LOG` turns on, holds the ExternalIds too, in the role's trust policy: at every level but
`ERROR`, when the role is created or its trust policy changes. At `DEBUG`, the AWS provider also logs the responses of
its AWS calls but an ephemeral read's, so the log of a root with Part 1 holds both values: refreshing the parameters
reads them decrypted. Without Part 1, no log holds the token. Treat such a log as a secret.

`terraform destroy` deletes Part 1's parameters with their values, which is right for an uninstall; know it before you
destroy the root for another reason.

### Rotating the ExternalId

1. Put both values in the parameter, or without SSM in your runner's secret for `TF_VAR_loopproof_external_ids`, as
   `["<old>","<new>"]`, and apply. LoopProof's calls keep working with the old one.
2. Wait at least 10 minutes, then tell LoopProof to switch; it now presents the new one.
3. Put the new one only, `["<new>"]`, in the same place, and apply.

Your Terraform doesn't change: each apply takes the new list and updates the trust policy in place. IAM applies a
trust policy change gradually. For a few minutes after step 1, some STS requests still see the old policy and refuse
the new value, while the old value keeps working throughout. That's why step 2 waits, and why the old value stays
listed until LoopProof has switched.

### Registration

On the apply that creates the connector role, the module POSTs the role's ARN and the Region it's applied in to
`registration_url`, once, with `curl`, and `Authorization: Bearer <token>`, the token from its parameter or your
runner's variable. Later plans and applies make no call, whether or not the variable stays set.

LoopProof reads your Security Hub findings in that Region, the AWS provider's Region where you apply the module:
Security Hub's home Region, if you install it [where it belongs](#where-to-install-it). An IAM role ARN names no
Region, so LoopProof can't learn it from the ARN.

* **A refused call** (HTTP 4xx, such as an expired token) fails the apply. The error shows LoopProof's answer and
  says to get a new registration token in LoopProof and where to put it: in the token parameter, or in the variable
  behind `registration_token`. 4xx answers aren't retried.
* **Where a new token comes from** depends on whether LoopProof has proven your account, a later onboarding step in
  which it assumes the role. The module can't tell, so the error names both places:
  * before, LoopProof's onboarding gives you one;
  * after, an admin of your tenant mints one on LoopProof's Settings page, with "Mint a new registration token". A
    minted token registers only the role your tenant already has: LoopProof answers `200` and changes nothing.

  A new token replaces the one before it, which stops working at once, the one you keep included.
* **The paste.** The error also gives the role's ARN and the Region. Before LoopProof has proven your account, you
  can paste them into LoopProof's onboarding instead. After, LoopProof takes no paste.
* **Once the new token is in the parameter, or in your runner's secrets, apply again.** The failed registration is
  tainted, so the plain apply registers by itself.
* **Connection errors and 5xx answers** are retried, four attempts in all, before the apply fails the same way.
* **The call runs again** when the role is replaced, and with `terraform apply -replace` on
  `module.<name>.terraform_data.registration`. LoopProof answers `200` for a role it already has.
* While the call runs, Terraform shows its output as `(output suppressed due to ephemeral value in config)`, because
  the token is in its environment; when it fails, the error shows everything it printed. It never prints the token.

### Keep the token

Leave the registration token where it is after the connector registers, expired or not: in its parameter, or without
SSM in your runner's secrets, set as `TF_VAR_loopproof_registration_token`. It is what registers the role again when
the role is replaced, or with `terraform apply -replace`: LoopProof answers `200` to its tenant's token for the role it
already has, whatever the token's expiry, until a new one replaces it. A parameter put back to `unset`, or a parameter
or a variable holding another value, makes the next of those registrations fail on every apply, until it holds a token
from LoopProof again: before LoopProof has proven your account, a new one from LoopProof's onboarding; after, one an
admin of your tenant mints on LoopProof's Settings page. Without SSM, a variable that is no longer set, or doesn't look
like a token, stops every plan.

A new token is unused, and LoopProof refuses an unused token once its 24 hours have passed, so register with it as
soon as it is in place: `terraform apply -replace=module.<name>.terraform_data.registration`, which LoopProof
answers with `200` and which changes nothing, or a plain `terraform apply` if the registration is tainted. Once it has
registered, it keeps working for the role until a newer one replaces it.

The ARN is only a hint: LoopProof proves the account later by assuming the role.

### A machine that can't reach LoopProof

The registration needs HTTPS from the machine that runs Terraform to `registration_url`. Without it, the apply
creates everything else, then fails at the registration with `curl`'s error, the role's ARN and the Region. Before
LoopProof has proven your account, paste those into LoopProof's onboarding, which registers the role without a
token. The registration stays tainted, so each later apply tries again and fails the same way, until one runs from a
machine that can reach LoopProof, or until LoopProof has proven your account and you clear the taint, as below.

Once LoopProof has proven your account, it takes no paste: the registration needs a registration token and a machine
that reaches LoopProof. Replacing the role, or `terraform apply -replace` on the registration, from a machine that
can't reach LoopProof, fails at the registration, and so does every later apply from it. There is no way to register
from that machine, but LoopProof needs no registration any more: a replaced role keeps its ARN, and LoopProof keeps
using it. Stop the failing applies from that machine, and change nothing at LoopProof:

```bash
terraform untaint 'module.<name>.terraform_data.registration'
```

Do it only once LoopProof's onboarding page says "Account 111122223333 is proven, and the tenant is set up.", with your
account's ID. Untainting registers nothing, and before the proof the registration, or the paste, is what tells LoopProof
your role. See
[Troubleshooting](https://infrahouse.github.io/terraform-aws-loopproof-connector/troubleshooting/#the-registration-fails-on-every-apply-from-a-machine-that-cant-reach-loopproof).

### Excluding accounts

To keep an account out of LoopProof, such as an account outside your audit scope or a decommissioned one, list it in
`excluded_accounts`:

```hcl
module "loopproof_connector" {
  # ...
  excluded_accounts = ["111122223333"]
}
```

* The forwarding rule drops the findings of those accounts, by the finding's account (`cloud.account.uid`), so they
  never leave your account.
* The module publishes the list, sorted, as JSON in the SSM `String` parameter
  `/loopproof/<environment>/excluded-accounts`, in the module's Region; the `excluded_accounts_parameter` output
  names it. The parameter exists, holding `[]`, when you exclude nothing. LoopProof reads it with the connector role
  when it proves your account, and daily after, to keep those accounts out of its scope. In SSM, the role may read
  that parameter, the [accept rules](#accepting-risks) and [your settings](#your-settings-in-loopproof), and nothing
  else: not the ExternalIds' or the token's.
* A change takes effect on the next apply. Make it as you change the rest of your Terraform, by pull request;
  LoopProof doesn't ask why.
* IAM can't limit `securityhub:GetFindings` or `guardduty:GetFindings` to some accounts, so the connector role can
  still read an excluded account's findings through `GetFindingsV2`, and in GuardDuty's administrator account its
  GuardDuty findings. The list is how LoopProof knows to leave them out.
* EventBridge limits a rule's pattern to 4096 characters, which holds about 250 excluded accounts.

### Accepting risks

A risk you accept, such as port probes on a VPN endpoint that is public by design, is an accept rule: a threat in
`threat_accept_rules`, a vulnerability in `vulnerability_accept_rules`. LoopProof suppresses the findings a rule
matches, citing the rule, its version and its register entry, instead of filing them as work. The rule lives in your
Terraform, so you add, change or remove it by pull request in your repository, with your own review. LoopProof reads
it and never writes it.

```hcl
module "loopproof_connector" {
  # ...
  threat_accept_rules = [
    {
      id            = "vpn-port-probes"
      finding_types = ["Recon:EC2/PortProbeUnprotectedPort"]
      where = {
        tags     = { role = "vpn" }
        accounts = ["111122223333"] # narrows, never alone
      }
      reason       = "VPN endpoints are public by design"
      review_by    = "2027-03-31"
      decision_ref = "SEC-42" # its register entry
    },
  ]
  vulnerability_accept_rules = [
    {
      id   = "openssl-unreachable"
      cves = ["CVE-2024-12797"]
      where = {
        image_repositories = ["batch-worker"]
      }
      reason       = "The worker never opens a TLS connection"
      review_by    = "2027-01-15"
      decision_ref = "SEC-43"
    },
  ]
}
```

A rule has:

* `id`: 1 to 64 lowercase letters, digits or hyphens, starting with a letter or digit, and no other rule's, in
  either input;
* `reason`, and `review_by`, a date (`YYYY-MM-DD`), after which the rule stops applying unless a change renews it;
* `decision_ref`: its register entry's Linear issue identifier, such as `SEC-42`;
* **what** it accepts, each value in full, with no prefix or wildcard, and none listed twice: for a threat,
  GuardDuty's `finding_types`; for a vulnerability, `cves`, a `package`, or both (see
  [Accepting vulnerabilities](#accepting-vulnerabilities));
* **where** it applies: in `where`, at least one of `resource_ids`, `tags` and, for a vulnerability,
  `image_repositories`. `accounts` narrows a rule further but never stands alone: an account alone would accept
  everything in it;
* for a threat, `behavioral_exception`: `false` unless set; see below.

The input a rule is in gives its kind, which LoopProof reads as `threat_response` or `vuln_remediation`; a rule
doesn't write it.

How it works:

* **Each rule needs its register entry:** an issue in your Linear workspace, in the intake team's "LoopProof risk
  register" project, and not canceled. LoopProof reads it in Linear before the rule loads.
* **The module publishes each rule** of both inputs as JSON in its own SSM `String` parameter,
  `/loopproof/<environment>/accept-rules/<id>`, in the module's Region; the `accept_rules_parameter_path` output
  names the path. With no rule, there is no parameter. The connector role may read the parameters under that path,
  and nothing else new.
* **LoopProof reads the rules within 15 minutes of the apply,** or at once when an admin of your tenant asks on its
  Settings page. It numbers a rule's versions itself, v1 and then one more for each change of its content; you write
  no version.
* **The module checks each value at plan,** so a malformed one fails before anything is published: a missing field,
  a date that isn't one, a wildcard, an id used twice. Each message names the input and the rule's id. A rule must
  fit in a Standard parameter's 4096 characters as JSON, counted as SSM counts them: an emoji counts twice, and a
  combining accent on its own. Split a larger rule into narrower ones.
* **A misspelled field is not refused: read the published value in the plan.** Terraform drops an attribute the
  input's type doesn't name without an error, so a rule with a misspelled field, such as `acounts`, publishes without
  it. So does a field of the other kind, such as `image_repositories` in a threat rule.

LoopProof judges what a rule means when it loads it, and refuses, as a load error it shows in its Settings:

* an ordinary rule that accepts a threat on its behavioral denylist: a GuardDuty type whose threat purpose is
  `Backdoor`, `PrivilegeEscalation` or `CredentialAccess`, or whose family is `ReverseShell` or
  `InstanceCredentialExfiltration`;
* an exception rule, a threat rule with `behavioral_exception = true`, the only kind that accepts a denylisted threat,
  unless it names one finding type and one resource by its id, with no tags or accounts, and a `review_by` at most 30
  days after LoopProof first loads the rule.

A change that fails to load leaves the rule's last good version in force; remove the rule from your Terraform to stop
it.

#### Accepting vulnerabilities

A vulnerability rule names what it accepts in one of three ways:

| The rule names | It accepts a finding |
|----------------|----------------------|
| `cves` | whose CVE is among them, in any package |
| a `package`, its `name` and `version` | in that package at that version, whatever its CVE, now and later |
| `cves` and a `package`, its `version` optional | whose CVE is among them, in that package, at its version if given |

The package is the one LoopProof files the work under. For an OS package that is its source package, such as
`openssh`, with the version as `version-release` and no epoch, such as `8.7p1-38.amzn2023.0.4`; for a language
package, such as a pip package, it is the package's name and version as the finding reports them. A binary package's
name, such as `openssh-server`, matches nothing.

Name both when a CVE is reported against several packages on one host and you accept it in one of them. Terrapin,
`CVE-2023-48795`, is reported against openssh and libssh; on a host whose sshd is off and whose SSH service is
libssh's, accept it in openssh, and libssh's stays work:

```hcl
  vulnerability_accept_rules = [
    {
      id           = "terrapin-openssh"
      cves         = ["CVE-2023-48795"]
      package      = { name = "openssh" } # at any version
      where        = { resource_ids = ["i-0123456789abcdef0"] }
      reason       = "sshd is off on this host; its SSH service is libssh's"
      review_by    = "2027-02-28"
      decision_ref = "SEC-45"
    },
  ]
```

`cves` alone would accept the CVE in libssh too: `where` narrows a rule by resource, not by package. The package alone
would accept every other CVE in that version of openssh. Without a version, the rule keeps accepting the CVE in openssh
after an update that doesn't fix it; with one, it accepts that version only, and after such an update the finding is
work again. `review_by` bounds the rule either way. Beside `cves`, a misspelled `version`, such as `versoin`, isn't
refused: Terraform drops it, and the rule accepts the CVE at every version. Check that the published `package` in the
plan holds the version you meant.

### Your settings in LoopProof

Your SLA targets, your thresholds, your quiet window, your ticket budget and when an accept rule is due for review are
your policy, so they live in your Terraform, in `tenant_settings`, and change by pull request in your repository, as
your accept rules do. Set the ones your security policy states, and leave the rest out:

```hcl
module "loopproof_connector" {
  # ...
  tenant_settings = {
    sla_target_days = {
      threat_response  = { critical = 3, high = 10 }
      vuln_remediation = { critical = 15, high = 30, medium = 60, low = 180 } # critical covers Fatal
    }
    thresholds = {
      threat_response = "Medium" # the lowest severity that opens a work item
    }
    ticket_budget_per_hour = 50
  }
}
```

| Setting | Default | What |
|---------|---------|------|
| `sla_target_days.<kind>.<severity>` | `critical` 7, `high` 14, `medium` 30, `low` 90 | Days from a work item's start to its due date |
| `thresholds.<kind>` | `"High"` | The lowest severity that opens a work item: `"High"` or `"Medium"` for threats, `"High"` for vulnerabilities |
| `quiet_window_days` | 14 | How long after a work item closes a returning finding reopens it, rather than open a new one |
| `ticket_budget_per_hour` | 20 | How many tickets LoopProof files in any hour |
| `review_due_before_days` | 14 | How long before an accept rule's `review_by` LoopProof reopens its register entry for review |

The kinds are `threat_response`, GuardDuty's threats, and `vuln_remediation`, vulnerabilities. Days are whole days.

* **The module publishes every setting** as JSON in the SSM `String` parameter
  `/loopproof/<environment>/tenant-settings`, in the module's Region; the `tenant_settings_parameter` output names it.
  A setting you leave out is published as
  LoopProof's default in the module's release you run, so a later change to the defaults reaches you only in a module
  upgrade, whose plan shows it.
* **The module checks the settings at plan:** a setting it doesn't know, such as a misspelled `hihg` or `fatal`
  (`critical` covers Fatal), is refused, never published as the default in its place; so is a value outside the
  table, or an SLA target longer than a less severe one's, counting the defaults of those you leave out.
* **Before you change a setting:**
  * LoopProof reads the parameter within 15 minutes of the apply, and records each change as a new version in your
    tenant's audit trail. Your pull request is the approval.
  * A change applies to the work items that open after LoopProof reads it. Open work items keep their due dates, also
    when a more severe finding joins one later.
  * A grace window no longer shorter than its SLA target turns your grace policy off, and work items in grace are filed
    then. Set a grace policy that fits on LoopProof's Settings page afterwards.

See [Configuration](https://infrahouse.github.io/terraform-aws-loopproof-connector/configuration/#tenant_settings) for
each setting's bounds and the parameter's value.

### Resource tags

Where a finding's resource carries no tags, LoopProof takes them from a related resource: an ECR image's from its
repository, which neither Inspector's nor Security Hub's finding carries. The connector role reads them one of two
ways, and needs no input for either:

* **In its own account.** The role may `ecr:ListTagsForResource` on every repository of the account you install it
  in, in every Region, and nothing else of ECR. That's all a single account needs.
* **From AWS Control Tower's Config aggregator,** for an organization with Control Tower, whose findings come from
  other accounts. The role may `config:SelectAggregateResourceConfig` on every Config aggregator of the account you
  install it in, in the module's Region. In the Audit account that includes Control Tower's,
  `aws-controltower-GuardrailsComplianceAggregator`, which LoopProof queries by its name. Control Tower keeps it in
  Control Tower's home Region; if that isn't the Region you apply the module in, the role can't reach it.

  IAM names an aggregator by an ARN that ends in an ID AWS Config generates, not its name, so the grant is
  `config-aggregator/*`: it reaches any other aggregator of that account and Region too, such as one you made
  yourself, and matches nothing where there is none. A query can read whatever an aggregator holds: the
  configuration of every resource it covers, not only their tags, and the excluded accounts' too. IAM can't limit a
  query to some fields or accounts; as with the findings, the excluded accounts' list is how LoopProof knows to leave
  them out.

Where neither read reaches the related resource, LoopProof marks the tags as not derived; it never holds a ticket
back for them.

### GuardDuty findings

Security Hub's copy of a GuardDuty finding can leave out the containers GuardDuty lists under a Kubernetes workload or
an ECS task, and GuardDuty's own copy has them (observed on 2026-12-16). The connector role may read that copy, in
every Region, and needs no input for it:

* `guardduty:GetFindings` returns findings by detector ID and finding ID: any finding of the account's detectors,
  whole, and in GuardDuty's administrator account its members' findings too;
* `guardduty:ListDetectors` returns the account's detector IDs in the Region, and nothing else. `GetFindings` needs
  one: a member's finding names the member's detector, which GuardDuty refuses to its administrator account, and the
  administrator account's own detector returns the same finding (observed on 2026-12-16).

In an organization you install the connector in Security Hub's delegated administrator account. Where that account is
GuardDuty's administrator account too, the role reads the members' findings; where GuardDuty's administrator is
another account, the role reads only its own account's findings.

AWS lists no resource type and no service-specific condition key for either action, so both are on
`"Resource": "*"`, and IAM can't hold them to a detector or to some findings. The grant covers every Region on
purpose, with no `aws:RequestedRegion` condition: GuardDuty is regional, and Security Hub's home Region collects the
other Regions' findings. The role may do nothing else in GuardDuty: not read its settings, its members or its
findings' list, and not write. See
[Security](https://infrahouse.github.io/terraform-aws-loopproof-connector/security/#permissions).

### Events are refused until LoopProof proves the account

Until LoopProof has proven your account (a later onboarding step, in which it assumes the role), its bus refuses
your events. EventBridge doesn't retry a permission error; without a dead-letter queue, it drops the event and
counts it in the rule's `FailedInvocations` metric. Nothing is lost: once the account is proven, LoopProof imports
your findings' history through the connector role. You don't need to debug those failures.

### Upgrading from 1.5.0

Change the module's version and apply. The plan adds the connector role's policy `guardduty-findings`, its read of
GuardDuty's findings, and changes the role's description, which names them, and its `module_version` tag, in place; it
replaces nothing, and the role doesn't register again. LoopProof doesn't read GuardDuty's copy yet. On 1.5.0, reading
Security Hub's findings and setting their status and comment, the tag reads and the forwarding work as they do on
this release; once LoopProof starts to read GuardDuty's copy, it can't on 1.5.0, so it can't name the container of a
GuardDuty finding whose Security Hub copy leaves it out. See
[Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

### Upgrading from 1.4.0

Change the module's version and apply. The plan adds the parameter `/loopproof/<environment>/tenant-settings`, holding
LoopProof's defaults, the settings LoopProof applies to you until then, and the connector role's policy
`tenant-settings-parameter`, its read of it, and changes the role's `module_version` tag in place. It changes no policy
and replaces nothing; your accept rules' parameters keep their bytes, and the role doesn't register again. Set
`tenant_settings` when your policy's numbers differ (see [Your settings in LoopProof](#your-settings-in-loopproof)). See
[Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

### Upgrading from 1.3.0

Change the module's version and apply. The plan changes the connector role's `module_version` tag in place, and
nothing else: a rule of a shape 1.3.0 takes publishes the same bytes, so its parameter doesn't change and LoopProof
sees no new version of it. From then on a vulnerability rule may name `cves` and a `package` together (see
[Accepting vulnerabilities](#accepting-vulnerabilities)). 1.3.0 refuses such a rule at plan, so moving back to it takes
removing those rules first. See [Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

### Upgrading from 1.2.0

Change the module's version and apply. The plan adds the connector role's policy `accept-rules-parameters`, its read
of the accept rules, which is there with no rule, and changes the role's `module_version` tag in place. Until you set
`threat_accept_rules` or `vulnerability_accept_rules` it publishes nothing; it replaces nothing, and the role doesn't
register again. See [Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

### Upgrading from 1.0.1

Change the module's version and apply. The plan adds the connector role's policies `ecr-repository-tags` and
`config-aggregator-query`, and changes the role's description, which names them, and its `module_version` tag, in
place; it replaces nothing, and the role doesn't register again. See [Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

### Upgrading from 0.3.0

This release takes the two parameters' ARNs in place of `external_ids` and `registration_token`, and drops the
`registered` output and the `hashicorp/http` provider. An installed tenant upgrades with the registration token it
installed with. See
[Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/).

## Documentation

Full documentation is at [infrahouse.github.io/terraform-aws-loopproof-connector](https://infrahouse.github.io/terraform-aws-loopproof-connector/):

* [Getting Started](https://infrahouse.github.io/terraform-aws-loopproof-connector/getting-started/)
* [Architecture](https://infrahouse.github.io/terraform-aws-loopproof-connector/architecture/)
* [Configuration](https://infrahouse.github.io/terraform-aws-loopproof-connector/configuration/)
* [Security](https://infrahouse.github.io/terraform-aws-loopproof-connector/security/)
* [Troubleshooting](https://infrahouse.github.io/terraform-aws-loopproof-connector/troubleshooting/)
* [Upgrading](https://infrahouse.github.io/terraform-aws-loopproof-connector/upgrading/)

## Requirements

* Terraform `>= 1.11` with the two values in SSM parameters, for Part 1's write-only placeholder, or `>= 1.10.5`
  [without SSM](#without-ssm-both-values-from-variables). The module itself takes `>= 1.10`
* AWS provider `>= 6.0`
* `curl` 7.76.0 or later, on Linux or macOS, with HTTPS access to LoopProof's API from the machine that runs
  Terraform
* Security Hub (the OCSF-based version, not Security Hub CSPM alone) enabled in the account and Region

## Usage

<!-- BEGIN_TF_DOCS -->

## Requirements

| Name | Version |
|------|---------|
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.10 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | >= 6.0 |

## Providers

| Name | Version |
|------|---------|
| <a name="provider_aws"></a> [aws](#provider\_aws) | >= 6.0 |
| <a name="provider_terraform"></a> [terraform](#provider\_terraform) | n/a |

## Modules

No modules.

## Resources

| Name | Type |
|------|------|
| [aws_cloudwatch_event_rule.findings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_target.control_plane](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_target) | resource |
| [aws_iam_role.connector](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role.forwarder](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.connector](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_accept_rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_config_aggregator](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_excluded_accounts](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_guardduty_findings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_repository_tags](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.connector_tenant_settings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.forwarder](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_ssm_parameter.accept_rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ssm_parameter) | resource |
| [aws_ssm_parameter.excluded_accounts](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ssm_parameter) | resource |
| [aws_ssm_parameter.tenant_settings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ssm_parameter) | resource |
| [terraform_data.registration](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [aws_caller_identity.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |
| [aws_iam_policy_document.connector_accept_rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_config_aggregator](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_excluded_accounts](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_guardduty_findings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_permissions](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_repository_tags](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_tenant_settings](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.connector_trust](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.forwarder_permissions](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_iam_policy_document.forwarder_trust](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/iam_policy_document) | data source |
| [aws_partition.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/partition) | data source |
| [aws_region.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/region) | data source |
| [aws_ssm_parameter.external_ids](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/ssm_parameter) | data source |

## Inputs

| Name | Description | Type | Default | Required |
|------|-------------|------|---------|:--------:|
| <a name="input_control_plane_account_id"></a> [control\_plane\_account\_id](#input\_control\_plane\_account\_id) | ID of LoopProof's control-plane AWS account for this environment. Twelve digits. | `string` | n/a | yes |
| <a name="input_environment"></a> [environment](#input\_environment) | LoopProof's environment, such as staging or production. It names the connector role<br/>(loopproof-<environment>-connector) and selects the control-plane roles allowed to assume it<br/>(loopproof-<environment>-*). | `string` | n/a | yes |
| <a name="input_event_bus_arn"></a> [event\_bus\_arn](#input\_event\_bus\_arn) | ARN of LoopProof's control-plane EventBridge bus that receives the forwarded findings. | `string` | n/a | yes |
| <a name="input_excluded_accounts"></a> [excluded\_accounts](#input\_excluded\_accounts) | IDs of the AWS accounts you exclude from LoopProof, such as an account outside your audit scope or a<br/>decommissioned one. The forwarding rule drops their findings, so they never leave this account, and the<br/>module publishes the list in the SSM parameter /loopproof/<environment>/excluded-accounts, where LoopProof<br/>reads it. A change takes effect on the next apply. | `list(string)` | `[]` | no |
| <a name="input_external_ids"></a> [external\_ids](#input\_external\_ids) | The ExternalIds LoopProof presents when it assumes the connector role: one, or two during a rotation. For a<br/>root whose Terraform may not decrypt SSM parameters, in place of external\_ids\_parameter\_arn. Pass a sensitive<br/>variable of your root whose value the runner sets from its own secrets, as a TF\_VAR\_ environment variable.<br/>Never write the value in code or a tfvars file. Set registration\_token the same way. | `list(string)` | `null` | no |
| <a name="input_external_ids_parameter_arn"></a> [external\_ids\_parameter\_arn](#input\_external\_ids\_parameter\_arn) | ARN of the SSM SecureString parameter that holds the ExternalIds LoopProof presents when it assumes the<br/>connector role, as a JSON list: one value, or two during a rotation. Pass the ARN of the parameter your<br/>root creates, aws\_ssm\_parameter.<name>.arn, never the value. The module reads it with the AWS<br/>provider's credentials. Until you fill it, it holds the placeholder "unset", and the apply stops there.<br/>Set this or external\_ids, not both, and the registration token's input of the same kind. | `string` | `null` | no |
| <a name="input_registration_token"></a> [registration\_token](#input\_registration\_token) | The registration token (lprt\_...) from LoopProof's onboarding. For a root whose Terraform may not decrypt SSM<br/>parameters, in place of registration\_token\_parameter\_arn. Pass a sensitive, ephemeral variable of your root whose<br/>value the runner sets from its own secrets, as a TF\_VAR\_ environment variable, for the plan and again for the<br/>apply. Never write the value in code or a tfvars file. The token is in neither the plan nor the state, and the<br/>module uses it once, as it does the parameter's. Keep it set after that: a replaced connector role registers<br/>again with it. Set external\_ids the same way. | `string` | `null` | no |
| <a name="input_registration_token_parameter_arn"></a> [registration\_token\_parameter\_arn](#input\_registration\_token\_parameter\_arn) | ARN of the SSM SecureString parameter that holds the registration token (lprt\_...) from LoopProof's<br/>onboarding. Pass the ARN of the parameter your root creates, aws\_ssm\_parameter.<name>.arn, never the<br/>value. The module reads it as an ephemeral value, so the token is in neither the plan nor the state, and<br/>uses it once: on the apply that creates the connector role, it reports the role's ARN and the Region to<br/>registration\_url. Set this or registration\_token, not both, and the ExternalIds' input of the same kind. | `string` | `null` | no |
| <a name="input_registration_url"></a> [registration\_url](#input\_registration\_url) | LoopProof's connector registration endpoint, such as<br/>https://api.staging.loopproof.ai/connector/registrations. The module POSTs the connector<br/>role's ARN and the Region it is applied in there. It must use https://;<br/>http:// is accepted only for 127.0.0.1 and localhost, for tests. | `string` | n/a | yes |
| <a name="input_severities"></a> [severities](#input\_severities) | Severities of the Security Hub findings to forward, as they appear in the OCSF severity field:<br/>Unknown, Informational, Low, Medium, High, Critical, Fatal or Other. GuardDuty's findings are<br/>forwarded at every severity, whatever this lists. | `list(string)` | <pre>[<br/>  "High",<br/>  "Critical",<br/>  "Fatal"<br/>]</pre> | no |
| <a name="input_tenant_settings"></a> [tenant\_settings](#input\_tenant\_settings) | Your settings in LoopProof, as your security policy states them: sla\_target\_days, the days from a work item's<br/>start to its due date, by kind (threat\_response, vuln\_remediation) and severity (critical, which covers Fatal,<br/>high, medium, low); thresholds, by kind, the lowest severity that opens a work item ("High" or "Medium" for<br/>threat\_response, "High" for vuln\_remediation); quiet\_window\_days, how long after a work item closes a returning<br/>finding reopens it rather than open a new one; ticket\_budget\_per\_hour, how many tickets LoopProof files in any<br/>hour; and review\_due\_before\_days, how long before an accept rule's review\_by date it is due for review. A<br/>setting left out is LoopProof's default: SLA targets of 7, 14, 30 and 90 days for both kinds, both thresholds<br/>"High", a quiet window of 14 days, 20 tickets an hour, and review due 14 days before. Days are whole days, and<br/>no SLA target may be longer than a less severe one's. The module refuses a setting it doesn't know, such as a<br/>misspelled one, and publishes every setting as JSON in the SSM parameter /loopproof/<environment>/tenant-settings,<br/>where LoopProof reads it with the connector role within 15 minutes and records each change as a version. A<br/>change applies to work items that open after LoopProof reads it. See "Your settings in LoopProof" in the README. | `any` | `{}` | no |
| <a name="input_threat_accept_rules"></a> [threat\_accept\_rules](#input\_threat\_accept\_rules) | The threats you accept, GuardDuty's findings, each rule with its register entry in Linear. The module<br/>publishes each rule as JSON, with the kind threat\_response, in the SSM parameter<br/>/loopproof/<environment>/accept-rules/<id>, where LoopProof reads it with the connector role, and checks<br/>each rule's shape at plan. LoopProof judges what a rule means when it loads it: the behavioral denylist, an<br/>exception rule's limits, and the register entry. See "Accepting risks" in the README. | <pre>list(object({<br/>    id           = string<br/>    reason       = optional(string)<br/>    review_by    = optional(string)<br/>    decision_ref = optional(string)<br/><br/>    # What the rule accepts: GuardDuty's finding types.<br/>    finding_types = optional(list(string))<br/><br/>    # Where: at least one of resource_ids and tags; accounts only narrows them.<br/>    where = optional(object({<br/>      resource_ids = optional(list(string))<br/>      tags         = optional(map(string))<br/>      accounts     = optional(list(string))<br/>    }))<br/><br/>    behavioral_exception = optional(bool, false)<br/>  }))</pre> | `[]` | no |
| <a name="input_vulnerability_accept_rules"></a> [vulnerability\_accept\_rules](#input\_vulnerability\_accept\_rules) | The vulnerabilities you accept, each rule with its register entry in Linear. A rule names cves, and accepts<br/>them in any package; or a package with its version, and accepts every CVE in it; or both, and accepts its<br/>cves in that package only, at that version if it gives one: beside cves the version is optional. The package<br/>is the one LoopProof files the work under: an OS package's source package, such as openssh, never a binary<br/>package such as openssh-server, or a language package by its name. The module publishes each rule as JSON,<br/>with the kind vuln\_remediation, in the SSM parameter /loopproof/<environment>/accept-rules/<id>, where<br/>LoopProof reads it with the connector role, and checks each rule's shape at plan. LoopProof judges what a<br/>rule means when it loads it, and checks its register entry. An id must not be a threat rule's too. See<br/>"Accepting risks" in the README. | <pre>list(object({<br/>    id           = string<br/>    reason       = optional(string)<br/>    review_by    = optional(string)<br/>    decision_ref = optional(string)<br/><br/>    # What the rule accepts: cves, a package with its version, or both, the version then optional.<br/>    cves = optional(list(string))<br/>    package = optional(object({<br/>      name    = optional(string)<br/>      version = optional(string)<br/>    }))<br/><br/>    # Where: at least one of resource_ids, tags and image_repositories; accounts only narrows them.<br/>    where = optional(object({<br/>      resource_ids       = optional(list(string))<br/>      tags               = optional(map(string))<br/>      image_repositories = optional(list(string))<br/>      accounts           = optional(list(string))<br/>    }))<br/>  }))</pre> | `[]` | no |

## Outputs

| Name | Description |
|------|-------------|
| <a name="output_accept_rules_parameter_path"></a> [accept\_rules\_parameter\_path](#output\_accept\_rules\_parameter\_path) | Path of the SSM parameters that publish accept\_rules to LoopProof, /loopproof/<environment>/accept-rules: one<br/>String parameter per rule, named by its id. |
| <a name="output_event_rule_arn"></a> [event\_rule\_arn](#output\_event\_rule\_arn) | ARN of the EventBridge rule that forwards Security Hub findings to LoopProof. |
| <a name="output_excluded_accounts_parameter"></a> [excluded\_accounts\_parameter](#output\_excluded\_accounts\_parameter) | Name of the SSM parameter that publishes excluded\_accounts to LoopProof, /loopproof/<environment>/excluded-accounts. |
| <a name="output_region"></a> [region](#output\_region) | Region the module is applied in, where LoopProof reads the Security Hub findings. Before LoopProof has proven<br/>your account, paste it into LoopProof's onboarding with role\_arn if the registration call can't succeed. |
| <a name="output_role_arn"></a> [role\_arn](#output\_role\_arn) | ARN of the connector role. Before LoopProof has proven your account, paste it into LoopProof's onboarding, with<br/>region, if the registration call can't succeed, such as from a machine that can't reach LoopProof. After,<br/>LoopProof takes no paste. |
| <a name="output_role_name"></a> [role\_name](#output\_role\_name) | Name of the connector role, loopproof-<environment>-connector. |
| <a name="output_tenant_settings_parameter"></a> [tenant\_settings\_parameter](#output\_tenant\_settings\_parameter) | Name of the SSM parameter that publishes tenant\_settings to LoopProof, /loopproof/<environment>/tenant-settings:<br/>every setting, LoopProof's default for each one left out. |
<!-- END_TF_DOCS -->

## Examples

See [examples/](examples/) for a working configuration.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache 2.0](LICENSE)
