# Upgrading

## From 1.6.0

This release lets a tenant whose Terraform may not decrypt SSM parameters install the connector: the ExternalIds and the
registration token can come from two variables your runner sets, instead of the two SSM parameters. It adds the inputs
`external_ids` and `registration_token`, both optional, and makes `external_ids_parameter_arn` and
`registration_token_parameter_arn` optional. See [Without SSM](getting-started.md#without-ssm). No output changes, and
LoopProof's generated module call needs no change but its version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan changes the connector role's `module_version` tag in place, and nothing else.

Keep your two parameters, and their ARNs in the module call: nothing about them changes. The role's trust policy stays
as it is, the registration doesn't run again, and the registration token isn't needed.

The new inputs have the names of two that 0.3.0 had and 1.0.0 removed, but they are new:

* they are optional, for a tenant that can't use SSM, and the module refuses them beside the parameters' ARNs;
* `registration_token` is ephemeral, so it is in neither the plan nor the state, and it registers once, on the apply
  that creates the role, however long it stays set. 0.3.0 called LoopProof on every plan and apply while its token was
  set;
* keep it set. 0.3.0's was for the first apply; this one also registers the role again if the role is ever replaced, and
  a plan without it fails.

## From 1.5.0

This release lets the connector role read GuardDuty's own copy of its findings, with `guardduty:ListDetectors` and
`guardduty:GetFindings`, in a policy of its own. Security Hub's copy of a GuardDuty finding can leave out the
containers GuardDuty lists under a Kubernetes workload or an ECS task, and GuardDuty's copy has them (observed on
2026-12-16), for LoopProof to name the container and its image on a ticket. See
[GuardDuty findings](architecture.md#guardduty-findings) and [Security](security.md#permissions). No input or output
changes, and LoopProof's generated module call needs no change but its version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan adds the connector role's policy `guardduty-findings`, and changes the role's
   description, which names GuardDuty's findings, and its `module_version` tag, in place.

Nothing else changes: the role's trust and its other policies, the forwarding rule and the parameters stay as they
are, and none is replaced. The registration doesn't run again, and the registration token isn't needed.

LoopProof doesn't call the two actions yet. The connector grants them first because it is the part you apply: with
this release in place, you don't need to upgrade again when LoopProof starts to read. If you stay on 1.5.0, reading
Security Hub's findings and setting their status and comment, the tag reads and the forwarding work as they do on
this release. Once LoopProof starts to read GuardDuty's copy, it can't on 1.5.0, so it can't name the container of a
GuardDuty finding whose Security Hub copy leaves it out.

## From 1.4.0

This release adds `tenant_settings`, your settings in LoopProof: the SLA targets, the thresholds, the quiet window, the
ticket budget and review due, which the module publishes in SSM for LoopProof to read, and the connector role's read of
them; see [Configuration](configuration.md#tenant_settings). LoopProof's generated module call needs no change but its
version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan adds the parameter `/loopproof/<environment>/tenant-settings`, holding LoopProof's
   defaults, and the connector role's policy `tenant-settings-parameter`, which reads it, and changes the role's
   `module_version` tag in place.

The defaults it publishes are the settings LoopProof applies to every tenant until then, so the upgrade changes no
policy. Nothing else changes: an accept rule's parameter keeps its bytes and its version, nothing is replaced, the
registration doesn't run again, and the registration token isn't needed. Set `tenant_settings` when your policy's
numbers differ from the defaults, in a pull request of its own; read "Before you change a setting" in
[Configuration](configuration.md#tenant_settings) first. 1.4.0 has no such input: to move back to it, remove
`tenant_settings` first, and the apply deletes the parameter and its read.

## From 1.3.0

This release lets a vulnerability rule name its `cves` and a `package` together, and LoopProof then accepts a finding
only when both hold; beside `cves`, the package's `version` is optional. See
[Configuration](configuration.md#threat_accept_rules-and-vulnerability_accept_rules) and the
[example](examples.md#accept-a-cve-in-one-package). No input or output changes, and LoopProof's generated module call
needs no change but its version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan changes the connector role's `module_version` tag in place, and nothing else.

A rule of a shape 1.3.0 takes publishes the same bytes as before, so its parameter doesn't change, and LoopProof sees
no new version of it. The registration doesn't run again, and the registration token isn't needed. 1.3.0 refuses a
rule that names both `cves` and a `package` at plan: to move back to 1.3.0, remove those rules first.

## From 1.2.0

This release adds `threat_accept_rules` and `vulnerability_accept_rules`, the risks you accept, which the module
publishes in SSM for LoopProof to read, and the connector role's read of them; see
[Configuration](configuration.md#threat_accept_rules-and-vulnerability_accept_rules). Without them, nothing is
published. LoopProof's generated module call needs no change but its version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan adds the connector role's policy `accept-rules-parameters`, which reads the
   parameters under `/loopproof/<environment>/accept-rules`, and changes the role's `module_version` tag in place.

Nothing else changes: the role's trust and its other policies, the forwarding rule and both parameters stay as they
are, and none is replaced. The registration doesn't run again, and the registration token isn't needed. Add rules
when you need them: each is a new parameter on the apply that adds it.

## From 1.1.0

This release forwards GuardDuty's findings at every severity, whatever `severities` lists. The other products'
findings, such as Inspector's, CSPM's and exposure findings, are forwarded by `severities`, as before, and the
findings of the accounts in `excluded_accounts` stay in your account, GuardDuty's included. See
[Forwarding](architecture.md#forwarding). No input or output changes, and LoopProof's generated module call needs no
change but its version.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan changes the forwarding rule's pattern and description, and the connector role's
   `module_version` tag, in place. It also shows the forwarder role's `assume_role_policy` as `(known after apply)`:
   the policy names the rule's ARN, and Terraform reads it again only once the rule's update is applied. The ARN
   doesn't change, so the apply leaves the policy as it is. A change to `excluded_accounts` shows the same.

Nothing else changes: the connector role's trust and policies, the rule's target, the forwarder role's permissions
and both parameters stay as they are, and none is replaced. The registration doesn't run again, and the registration
token isn't needed. From the apply on, LoopProof receives GuardDuty's findings below High as Security Hub imports or
updates them.

## From 1.0.1

This release lets the connector role read resource tags, for the findings whose resource carries none: the tags of
the account's ECR repositories, and a query of the account's Config aggregators in the module's Region, such as AWS
Control Tower's, which can return any configuration an aggregator holds. See
[Resource tags](architecture.md#resource-tags) and [Security](security.md#permissions). No input or output changes.

### Steps

1. **Change the module's version** and run `terraform init`.
2. **`terraform apply`.** The plan adds the connector role's policies `ecr-repository-tags` and
   `config-aggregator-query`, and changes the role's description, which names them, and its `module_version` tag,
   in place.

Nothing else changes: the role's trust and its other policies, the forwarding rule and both parameters stay as they
are, and none is replaced. The registration doesn't run again, and the registration token isn't needed.

## From 0.3.0

1.0.0 and later read the ExternalIds and the registration token from two SSM parameters in your account, and register
once, at apply, with `curl`. The interface changed. `external_ids` and `registration_token` are inputs again in the
release after 1.6.0, for a tenant that can't use SSM, but they aren't 0.3.0's: see [From 1.6.0](#from-160).

* `external_ids`, a sensitive list, becomes `external_ids_parameter_arn`: the ARN of a SecureString parameter that
  holds the list as JSON.
* `registration_token`, sensitive and set for the first apply, becomes `registration_token_parameter_arn`: the ARN of
  a SecureString parameter that holds the token.
* The `registered` output is gone: an apply that finishes has registered the role.
* The `hashicorp/http` provider, which called LoopProof on every plan while the token was set, gives way to `curl` on
  the machine that runs Terraform, which calls once, when the registration resource is created.
* Terraform `~> 1.5` becomes `>= 1.10`, and `>= 1.11` for Part 1's write-only placeholder; the AWS provider `~> 6.0`
  becomes `>= 6.0`.

Nothing else changes: the role, its trust and permissions, the forwarding rule and the excluded accounts' parameter
stay as they are, and none is replaced.

### Steps

1. **Check the machine that runs Terraform:** Linux or macOS, `curl` 7.76.0 or later, HTTPS access to
   `registration_url`, and Terraform 1.11 or later.
2. **Find the registration token you installed with.** The upgrade registers the role once more, with the token in
   the parameter, and LoopProof answers `200` to its tenant's token for the role it already has, whatever the token's
   expiry, unless a newer one has replaced it. Without a token that works, the upgrade's apply fails at the
   registration, and so does every apply after it, the registration staying tainted. If you no longer have it, get a
   new one, and upgrade within 24 hours of getting it: the upgrade's apply registers with it, and LoopProof refuses an
   unused token once it has expired. Once LoopProof has proven your account, an admin of your tenant mints one on
   LoopProof's Settings page; before, it comes from LoopProof's onboarding.
3. **Add Part 1** to the root, the two parameters, as in [Getting Started](getting-started.md#first-deployment).
4. **Change the module call:** set `version` to this release, remove `external_ids` and `registration_token`, and add
   `external_ids_parameter_arn` and `registration_token_parameter_arn` with the two parameters' ARNs. Remove the
   variables or data sources that fed the old inputs, and any use of the `registered` output.
5. **Create the parameters:** `terraform apply -target` on the two parameters.
6. **Fill them:** the ExternalIds' parameter with the value or values you passed in `external_ids`, as a JSON list,
   and the token's parameter with the registration token you installed with.
7. **`terraform apply`.** The plan shows the connector role's trust policy unchanged, since the ExternalIds are the
   same, and adds `terraform_data.registration`, which registers the role once.

Keep the token in its parameter afterwards: it registers the role again if the role is ever replaced. The next
`terraform init` drops the `hashicorp/http` provider from the lock file if nothing else in the root uses it.
