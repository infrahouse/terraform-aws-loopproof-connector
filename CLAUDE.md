# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## First Steps

**Your first tool call in this repository MUST be reading .claude/CODING_STANDARD.md.
Do not read any other files, search, or take any actions until you have read it.**
This contains InfraHouse's comprehensive coding standards for Terraform, Python, and general formatting rules.

## Module Overview

`terraform-aws-loopproof-connector` is the tenant side of LoopProof, which turns AWS Security Hub v2 findings into
Linear tickets. Tenants install it in the account where Security Hub collects findings, in its home Region.
It creates:

- `loopproof-<environment>-connector`: a role the control plane assumes (`aws:PrincipalArn` matching
  `loopproof-<environment>-*` in `control_plane_account_id`, plus `sts:ExternalId` from the ExternalIds
  parameter or the `external_ids` input, below), allowed
  `securityhub:GetFindings` and `securityhub:BatchUpdateFindings` (its policy `security-hub-findings`), the latter
  limited by Deny statements on `securityhub:OCSFSyntaxPath/*` to status and comment; two reads for the tags
  LoopProof derives from a related resource, such as an ECR image's repository (IH-120), the second of which returns
  any configuration an aggregator holds, not only tags; and two reads of GuardDuty's own copy of its findings
  (IH-239). The role's description names all of them:
  - `ecr:ListTagsForResource` on `arn:<partition>:ecr:*:<account>:repository/*`, every repository of the account in
    every Region (`ecr-repository-tags`). `tag:GetResources` would serve too, but takes no resource ARN and reads
    every tagged resource's tags;
  - `config:SelectAggregateResourceConfig` on `arn:<partition>:config:<module's Region>:<account>:config-aggregator/*`
    (`config-aggregator-query`), for AWS Control Tower's Config aggregator in Audit,
    `aws-controltower-GuardrailsComplianceAggregator`, which LoopProof queries by its name. IAM names an aggregator
    by an ARN that ends in a generated ID, so the grant covers every aggregator there, and matches nothing where there
    is none: no input and no lookup (Aleks, 2026-10-27, over an opt-in exact-ARN lookup through Cloud Control);
  - `guardduty:ListDetectors` and `guardduty:GetFindings` on `*` (`guardduty-findings`), and nothing else of
    GuardDuty. Security Hub's copy of a GuardDuty finding can leave out the containers GuardDuty lists under a
    Kubernetes workload or an ECS task, GuardDuty's own copy has them, and Security Hub's copy carries the finding's
    ID in `finding_info.uid_alt` (observed on 2026-12-16). The role may read GuardDuty's copy by that ID, in the
    finding's Region, for LoopProof to name the container. GuardDuty refuses its administrator account a member's
    detector ID, the one in the finding's ARN, and returns the member's finding with the administrator account's
    own, which `ListDetectors` returns (observed on 2026-12-16; the two actions, Aleks, 2026-12-16). In an
    organization the connector is in Security Hub's delegated administrator account: where that account is
    GuardDuty's administrator account too, the role reads the members' findings, and elsewhere only its own. AWS
    lists no resource type and no service-specific condition key for either action, so the grant reaches every
    finding of the account's detectors, and in GuardDuty's administrator account its members' findings too; it
    covers every Region on purpose, with no `aws:RequestedRegion` condition;
- `loopproof-<environment>-findings`: an EventBridge rule for "Findings Imported V2" events whose finding has an
  OCSF `severity_id` among `severities`, or (`$or`) is GuardDuty's (`metadata.product.name`), at any severity
  (`local.every_severity_products`; IH-65, Aleks, 2026-10-27), and, when `excluded_accounts` isn't empty, beside the
  `$or`, `anything-but` those accounts on the finding's `cloud.account.uid`, which applies to both, targeting
  `event_bus_arn` through `loopproof-<environment>-forwarder`, which may only `events:PutEvents` there;
- `/loopproof/<environment>/excluded-accounts`: a standard `String` SSM parameter, always created, holding
  `excluded_accounts` sorted as JSON (`[]` when empty), which the connector role may `ssm:GetParameter` (its policy
  `excluded-accounts-parameter`) and nothing else in SSM but the accept rules and the tenant's settings, below.
  LoopProof reads it at onboarding and daily; a registration token sets the role only while the tenant is
  provisional, and the list changes after that;
- `/loopproof/<environment>/accept-rules/<id>`: one standard `String` SSM parameter per rule in `threat_accept_rules`
  and `vulnerability_accept_rules`, one input per kind (Aleks, 2026-11-04), none without a rule, holding the rule as
  JSON with the kind its input gives it (IH-60). The connector role may `ssm:GetParametersByPath` on the path and
  `ssm:GetParameter` and `ssm:GetParameters` on `<path>/*` (its policy `accept-rules-parameters`), even with no rule:
  LoopProof reads them every 15 minutes, and an older connector's role refuses the read, which tells it "no rules"
  from "too old to have them". The module checks each rule's shape at plan; what a rule means, the behavioral
  denylist, an exception rule's limits and the register entry in Linear, is LoopProof's to judge when it loads it,
  so none of that is copied here;
- `/loopproof/<environment>/tenant-settings`: a standard `String` SSM parameter, always created, holding
  `tenant_settings` (IH-156): every setting, the tenant's or LoopProof's default for one it leaves out, as JSON. The
  connector role may `ssm:GetParameter` on it (its policy `tenant-settings-parameter`). LoopProof reads it every 15
  minutes, numbers each new content as a version, and applies a version to the work items that open under it. A
  setting is policy, so it lives in the tenant's Terraform and the tenant's pull request approves a change (Aleks,
  2026-11-10). The defaults, `local.tenant_settings_defaults`, are `DEFAULTS` in infrahouse/loopproof's
  `src/loopproof/core/tenant_settings.py`, in whole days; a setting left out is published as the default of the
  module's release, never "LoopProof's current default", so a change to a default reaches a tenant only in an upgrade
  whose plan shows it. The input is `type = any`: an object type drops a misspelled attribute without an error, so a
  misspelled setting would publish the default in its place. Its checks refuse any name they don't know, at every
  level, any value LoopProof's `tenant_settings` table refuses, and an SLA target longer than a less severe one's;
  each mistake gets one message, so a later check passes what an earlier one refuses. A validation can't refer to a
  local that depends on its own variable (Terraform reports a cycle), so the checks repeat their expressions;
- `terraform_data.registration`, keyed on the role's ARN, whose `local-exec` runs `/bin/sh files/register.sh` once, when
  the resource is created: on the apply that creates the role, when the role is replaced, and with
  `terraform apply -replace`. The script POSTs `{"role_arn": ..., "region": ...}` to `registration_url` with `curl`, the
  token from the token parameter, or the `registration_token` input, in `Authorization`, retrying connection errors and
  5xx, never a 4xx. A failure fails the apply and taints the resource, so the next apply calls again. Nothing that
  decides a replacement may refer to the token: before 1.0.0 a token that stayed set called LoopProof on every plan and
  apply, and that mustn't come back. `region` is
  the AWS provider's Region, where the tenant applies the module: LoopProof reads the tenant's Security Hub there, and
  an IAM ARN carries no Region. What a failure tells the tenant to do depends on whether LoopProof has proven the
  account, which the script can't see, so its messages say both: a new token comes from LoopProof's onboarding before
  and from the Settings page after, where an admin mints one that registers only the tenant's role; and the role's ARN
  and Region, which every failure prints, are a paste into onboarding only before (`tests/test_register_script.py`).

The ExternalIds and the registration token each come from one of two inputs, and both the same way: from SSM parameters,
which is what LoopProof's onboarding generates, or from variables, for a tenant whose Terraform may not decrypt SSM
parameters (IH-242; the charter's decision 11, step 2, "Without SSM").

**From SSM parameters.** The tenant's root creates two SSM SecureString parameters,
`/loopproof/<environment>/external-ids` (a JSON list) and `/loopproof/<environment>/registration-token`, with the
write-only placeholder `unset` (`value_wo`, Terraform 1.11), and passes their ARNs ("Part 1" in the docs;
`test_data/connector` does it as the README says). The module reads the ExternalIds with `data "aws_ssm_parameter"`
(`external_ids.tf`), whose postconditions refuse the placeholder, then anything but a JSON list of one or two
ExternalIds, before `local.external_ids` decodes it; and the token with `ephemeral "aws_ssm_parameter"`
(`registration.tf`). On a new root's first apply, both ARNs are unknown at plan, so both reads wait for the parameters,
and the run stops at the placeholder: apply, fill, apply.

**From variables.** The root has no Part 1, and passes `external_ids` (sensitive, with the parameter's check) and
`registration_token` (sensitive and ephemeral, its shape checked at plan) from variables whose values the tenant's
runner sets at run time, as `TF_VAR_` environment variables from its own secrets. One apply registers
(`test_data/variables`, `examples/variables`). `local.external_ids`, which the trust policy is built from, and
`files/register.sh` are the same either way; the script's messages name the input instead of a parameter when
`LOOPPROOF_TOKEN_PARAMETER_ARN` is empty.

The checks of one source are validations of the two ARN inputs (`variables.tf`), which may refer to a sensitive or an
ephemeral value in a condition, and in no message. `local.values_from_variables`, whether `external_ids` is set, gives
the module's two reads their `count`, and so decides the way for both values: at plan a `count` can't depend on Part
1's ARNs, unknown on a new root's first apply, nor on an ephemeral value. So the module refuses one value from each.
The one combination a plan can't see is a value set from a variable beside an ARN that is still unknown: the apply
refuses it, before the connector role and the registration (`test_first_apply_sources.py`).

### Interface contract

LoopProof's onboarding generates the module call, so the variable names (`environment`, `control_plane_account_id`,
`external_ids_parameter_arn`, `registration_token_parameter_arn`, `external_ids`, `registration_token`, `event_bus_arn`,
`registration_url`, `severities`, `excluded_accounts`, `threat_accept_rules`, `vulnerability_accept_rules`,
`tenant_settings`) and outputs (`role_arn`, `region`, `role_name`, `event_rule_arn`, `excluded_accounts_parameter`,
`accept_rules_parameter_path`, `tenant_settings_parameter`) are a contract. Don't rename them without a major version.
So are:

- the registration request body's fields, `role_arn` and `region`, which LoopProof's `POST /connector/registrations`
  reads, and the token in `Authorization: Bearer`;
- the ExternalIds parameter's value, a JSON list of one or two ExternalIds, and the placeholder `unset` that both
  parameters hold until the tenant fills them, which LoopProof's generated Part 1 creates;
- that the call LoopProof generates, with the two ARNs and without the two values, validates with no diagnostic:
  infrahouse/loopproof checks that against each release, so don't deprecate the ARN inputs (`test_no_diagnostics`);
- the excluded accounts' parameter, its name and its value, a JSON list of account IDs, which LoopProof reads with
  the connector role;
- the accept rules' parameters, which LoopProof reads by path with the connector role: the path
  `/loopproof/<environment>/accept-rules`, each parameter named by its rule's id under it, an id unique across both
  inputs, and its value, the rule as JSON with the fields `id`, `kind` (`threat_response` for a rule of
  `threat_accept_rules`, `vuln_remediation` for one of `vulnerability_accept_rules`), `reason`, `review_by`,
  `decision_ref`, `finding_types`, `cves`, `package` (`name`, `version`), `where` (`resource_ids`, `tags`,
  `image_repositories`, `accounts`) and `behavioral_exception`, as `jsonencode` writes them: keys sorted, lists
  sorted, and an unset field, an empty list or map, a false `behavioral_exception` or a package's unset `version`
  left out, so the same rule is always the same bytes (`published_rule()` in `tests/conftest.py`). LoopProof numbers
  a rule's versions by its content; a change to the encoding would make every tenant's rules a new version. A
  vulnerability rule names `cves`, a `package` with its `version`, or both, the `version` then optional (IH-60,
  Aleks, 2026-11-08); a rule with both accepts a finding only when both hold, which is LoopProof's to apply. The
  package is the one LoopProof's work grain holds: an OS package's source package, with its `version-release` and no
  epoch, or a language package by its name and version as reported;
- the tenant's settings: the input's shape, which LoopProof's onboarding writes, and the parameter's name and value,
  which LoopProof reads with the connector role and numbers versions by. The input has five settings, each optional:
  `sla_target_days`, by kind (`threat_response`, `vuln_remediation`, as a rule's `kind`) and severity (`critical`,
  which covers Fatal, `high`, `medium`, `low`), whole days from 1 to 3650; `thresholds`, by kind, `"High"` or
  `"Medium"` for `threat_response`, `"High"` for `vuln_remediation`, as LoopProof's table allows; `quiet_window_days`,
  0 to 3650; `ticket_budget_per_hour`, 1 to 10000; `review_due_before_days`, 1 to 3650. The value is every setting as
  `jsonencode` writes it, keys sorted at every level and whole numbers without a fraction (`14` whether written `14`,
  `"14"` or `14.0`; a quiet window of `-0` as `0`), so the same settings are always the same bytes. With the defaults:
  `{"quiet_window_days":14,"review_due_before_days":14,"sla_target_days":{"threat_response":{"critical":7,"high":14,`
  `"low":90,"medium":30},"vuln_remediation":{"critical":7,"high":14,"low":90,"medium":30}},"thresholds":`
  `{"threat_response":"High","vuln_remediation":"High"},"ticket_budget_per_hour":20}`, one line
  (`DEFAULT_TENANT_SETTINGS_JSON` in `tests/conftest.py`). A new setting changes every tenant's bytes, and so makes a
  new version for each on its upgrade: add one only with a decision like IH-156's;
- the reads LoopProof calls with the connector role: `ListTagsForResource` on a repository's ARN,
  `SelectAggregateResourceConfig` with the aggregator's name, `aws-controltower-GuardrailsComplianceAggregator`,
  `ListDetectors` in a finding's Region, and `GetFindings` there with that detector and up to 50 finding IDs a call.

0.3.0's `external_ids` and `registration_token` inputs and `registered` output went in IH-114's major release. The
inputs of those names since IH-242 are new: optional, beside the ARNs, and the token ephemeral and used once.

What the rule forwards is part of the contract too: every GuardDuty finding, whatever its severity, and every other
finding at a severity in `severities` (IH-65, Aleks, 2026-10-27). LoopProof decides what it acts on, so GuardDuty's
every severity is fixed, not an input. Through 1.1.0 the rule forwarded by `severities` alone, and with
`excluded_accounts` empty its pattern was 0.2.0's; 1.2.0 changes every tenant's rule, in place, on purpose. Keep the
pattern one rule and one target, and change what it forwards only with a decision like IH-65's: every tenant's upgrade
carries it. With `excluded_accounts` empty the pattern has no account filter: `anything-but` with no values isn't a
valid pattern. The account filter, like the control plane's echo filter, relies on one finding per event: EventBridge
matches an array when any element matches.

### Credentials

The ExternalIds and the registration token are credentials. Each comes from an SSM parameter or, since IH-242, from a
variable, and a variable is code where its value isn't: never write a value in code, a comment, an example or a tfvars
file, and have the docs say to set both as `TF_VAR_` environment variables from the runner's secrets. The charter
rejects a value in code and two handlings for the two values, so every page shows both ways whole, and says to keep the
token after the registration, in its parameter or in the runner's secrets. Never put a value in an output, a tag, a
description, or a message: the checks' messages name the parameter or the input, never the value, and Terraform hides a
message that refers to a sensitive value. The trust policy is wrapped in `sensitive()` because Terraform doesn't carry
either source's sensitivity into `aws_iam_policy_document.json`; never `nonsensitive()` it. The one `nonsensitive()` is
of whether `external_ids` is set. The token stays ephemeral: it reaches `files/register.sh`
through the provisioner's `environment`, never its `command`, and `curl` through standard input, never an argument.
Terraform suppresses the provisioner's output because of it, but shows all of it in the error when the script fails,
so the script prints what to do and never the token, the request or `set -x`. The module uses no AWS CLI.

The docs ask for Terraform 1.10.5 for the install from variables, though the module takes 1.10: 1.10.0 refuses to apply
a saved plan while a root variable that isn't ephemeral is set in the environment, and prints its value, the ExternalId
(observed on 2026-12-16).

The ARN inputs aren't sensitive: the checks' messages must name the parameter, and Terraform hides any message that
holds a sensitive value. So Terraform prints a malformed ARN beside its validation error, as for any string input.

The tests check plan and apply output, the outputs, the state, a saved plan and a `TF_LOG=DEBUG` log for both values
(`test_bootstrap.py`, and `test_variables.py` for an install from variables). At DEBUG the AWS provider logs its reads'
responses but an ephemeral resource's: the token shows there only in the refresh of Part 1's parameter, which is the
root's, not the module's, and never in an install from variables. The ExternalIds show in Terraform's log at WARN too,
in its warning on the role's plan, which quotes the trust policy.

## Commands

```bash
make bootstrap          # Install dependencies (pip) and git hooks
make lint               # yamllint, terraform fmt -check, black --check
make format             # terraform fmt -recursive && black tests
make test               # Run all tests (CI)
make test-keep          # Run tests, keep AWS resources (TEST_PATH, TEST_SELECTOR narrow it)
make test-clean         # Run tests, destroy resources
make release-minor      # Update CHANGELOG, bump version, tag (from main)
```

Example: `make test-clean TEST_PATH=tests/test_rotation.py`.

## Testing

Integration tests with `pytest-infrahouse`, in the InfraHouse test account (`TEST_ROLE`, default region
`us-west-2`). The test account plays the control plane: `test_data/connector` creates a bus in `us-west-1` and the
probe roles `loopproof-pytest-probe` (matches the trust) and `outsider-pytest-probe` (doesn't). It plays the tenant's
resources too: `test_data/connector` creates the ECR repository `loopproof-pytest-tagged`, with a tag, and the
aggregator `loopproof-pytest-aggregator`, over the test account and Region, a stand-in for Control Tower's, which
`test_module.py` queries as the connector role. Never give a stand-in Control Tower's name:
`PutConfigurationAggregator` also updates an existing aggregator of that name, so in an account that has Control
Tower's, the tests would take it over and then delete it. GuardDuty's detector isn't a stand-in: the test account has
one in `us-west-2`, which its organization manages, and `test_module.py` lists it as the connector role and reads a
made-up finding ID with it. Create no detector and no sample finding: GuardDuty allows one detector per account and
Region ([CreateDetector](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreateDetector.html)), and a
sample finding travels to Security Hub and on to LoopProof's staging. Probe no GuardDuty write live; the simulator
covers the writes.

| File | Covers |
|------|--------|
| `tests/test_bootstrap.py` | Apply, fill, apply without `-target`; both placeholders; the request; leaks |
| `tests/test_first_apply_sources.py` | A value set both ways beside Part 1's unknown ARNs: the apply refuses it |
| `tests/test_variables.py` | An install from `TF_VAR_` variables: saved plan, one call, AssumeRole, no decryption, leaks |
| `tests/test_variables_change.py` | From variables: two ExternalIds, then one; a replaced role; a refused token |
| `tests/test_registration_refused.py` | A 401 on the first registration, its message, the tainted retry |
| `tests/test_registration.py` | No later call; `-replace`; a replaced role; retries; 4xx; `untaint`; no `curl` |
| `tests/test_register_script.py` | `files/register.sh` with a stand-in `curl`: token on stdin only (no AWS) |
| `tests/test_module.py` | Install, outputs, leaks, trust, permissions, tags, GuardDuty, forwarding, `[]`, no rule |
| `tests/test_excluded_accounts.py` | Two accounts excluded: pattern, matching, parameter, plan, reordering |
| `tests/test_excluded_accounts_change.py` | `[]` → `[account]` → `[]`, each in place, then an empty plan |
| `tests/test_accept_rules.py` | Rules of each shape in both inputs: a parameter each, exact bytes, kind, the read |
| `tests/test_accept_rules_change.py` | A threat changed, a vulnerability added, the threat removed, an empty plan |
| `tests/test_tenant_settings.py` | Settings left out: the defaults' bytes, the read, the outsider; all changed |
| `tests/test_tenant_settings_change.py` | Defaults → a target → left out, each a new SSM version, an empty plan |
| `tests/test_forwarding_pattern.py` | The rule alone, planned: default and widened `severities`, exclusions or not |
| `tests/test_rotation.py` | The parameter `[old]` → `[old, new]` → `[new]` without a failed AssumeRole |
| `tests/test_upgrade.py` | 1.6.0 from the registry, with its rules' shapes, then this checkout: no rule's bytes move |
| `tests/test_validation.py` | Inputs, one source per value, rules' shapes, settings and their bytes, ExternalIds, at plan |

The forwarding tests judge every pattern with EventBridge's `TestEventPattern`, never the JSON alone, for GuardDuty,
Inspector, CSPM (`Security Hub`) and exposure (`Security Hub Exposure Detection`) findings: `finding_event` sets the
sample's `metadata.product.name`, GuardDuty's when no product is given. `test_forwarding_pattern.py` plans the
validation root with `-target` on the rule, which depends on neither parameter, so it creates nothing.

The connector tests install the tidy way, `connector_applied` in `conftest.py`: apply Part 1's parameters with
`-target`, fill them, apply everything, with a stand-in for LoopProof's registration API on 127.0.0.1
(`RegistrationServer`, which counts the calls and answers as told). Every install registers, so every connector test
runs the stand-in. `test_bootstrap.py` takes the first apply without `-target`, and so does
`test_first_apply_sources.py`, which stops there.

The tests of the install from variables use a root of their own, `test_data/variables`, with no Part 1. They set the two
values as a runner does, as `TF_VAR_` environment variables (`TenantRunner`), never in `terraform.tfvars.json`.

`new_external_id` never returns an ExternalId that the AWS provider's log masks: the tests that look for it in a debug
log would miss it, as about 2% of random ones have a run of 40 base64 characters there.

Tests that change a deployment after its fixture applied it can't share a file with parametrized tests: pytest runs
the parametrized cases grouped by index, after the later tests of the file. Put such a sequence in one test, in a file
of its own, as `test_excluded_accounts_change.py` does.

`test_upgrade.py` installs `test_data/upgrade`, a tenant's root, at `UPGRADE_FROM_VERSION` from the registry, by writing
`main_override.tf` (gitignored) to swap the module's source, then removes it and plans this checkout: only `ADDED` may
be created, only `UPDATED`'s attributes may change, and of the connector role only `ROLE_UPDATED`'s, besides its
`module_version` tag at a release, never its trust policy, and nothing registers again. The root holds an accept rule
of every shape that release takes, and each rule's parameter must keep its value and its SSM version through the
upgrade, as the tenant's settings' must: LoopProof numbers their versions by their bytes. A change to the rule shows
the forwarder role's trust policy as known after apply, since the policy names the rule's ARN; the test checks the
apply leaves it as it was. A change that adds or changes a resource updates `ADDED`, `UPDATED` or `ROLE_UPDATED`, and
moves `UPGRADE_FROM_VERSION` to the latest release. Don't name it `*MODULE_VERSION`: bumpversion would rewrite it.

`test_rotation.py` takes about 20 minutes on purpose, and covers STS for both ways: the trust policy is built from the
same local, so `test_variables_change.py` checks the policy alone. After a trust policy change, STS refuses a newly
added ExternalId now and then for a few minutes (a value listed before and after is never refused), so each step waits
until its change has held for `SETTLE_SECONDS` without a refusal. Don't shorten it to the first success.

Tests write `terraform.tf` and `terraform.tfvars.json` into the `test_data` roots; both are gitignored. The connector
root needs Terraform 1.11, for Part 1's `value_wo`. Every test takes the `aws-6` id, which `make test-clean`'s
default `TEST_SELECTOR` selects; `test_register_script.py` takes it without using it.
`tests/data/findings-imported-v2.json` is the sample event.

## Version Management

`.bumpversion.cfg` tracks the version in `locals.tf`, `tests/conftest.py`, `README.md` and `docs/`. Use the
`make release-*` targets; don't bump by hand.

## Files Managed Externally

These files are managed by Terraform in the `github-control` repository; don't edit them here:
`.claude/CODING_STANDARD.md`, `hooks/`, `.terraform-docs.yml`, `cliff.toml`, and the workflows that say so in their
header.
