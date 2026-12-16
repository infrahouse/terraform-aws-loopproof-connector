# Configuration

LoopProof's onboarding fills in every input. The ExternalIds and the registration token each have two: the ARN of the
SSM parameter that holds the value, which onboarding fills in, or the value itself, from a variable your runner sets,
where your Terraform may not decrypt SSM parameters.

| Both values from | Set | Leave unset |
|------------------|-----|-------------|
| SSM parameters | `external_ids_parameter_arn`, `registration_token_parameter_arn` | `external_ids`, `registration_token` |
| Variables | `external_ids`, `registration_token` | `external_ids_parameter_arn`, `registration_token_parameter_arn` |

Any other combination fails the plan with a message that names the inputs and shows no value: a value from neither of
its inputs or from both, or one value from a parameter and the other from a variable. One case waits for the apply: on a
new root's first apply, Terraform doesn't know the ARNs of Part 1's parameters until it creates them, so the plan can't
tell that a value is set from a variable too. The apply then stops with the same message, before it creates the
connector role or registers anything.

## Inputs

### `environment`

LoopProof's environment, such as `staging` or `production`: 1 to 44 lowercase letters, digits or hyphens. It names
the resources (`loopproof-<environment>-connector`, `-forwarder`, `-findings`) and selects the control-plane roles
that may assume the connector role (`loopproof-<environment>-*`).

### `control_plane_account_id`

LoopProof's control-plane account for that environment. Twelve digits.

### `external_ids_parameter_arn`

The ARN of the SSM SecureString parameter that holds the ExternalIds LoopProof presents when it assumes the role, as a
JSON list: one value, or two during a [rotation](security.md#rotating-the-externalid), such as `["<ExternalId>"]`.
Pass `aws_ssm_parameter.<name>.arn` from Part 1, or the ARN of a parameter you manage another way.

The module reads it with a data source, decrypted, on every plan and apply. Before using the value, it checks it, and
fails the run with a message that names the parameter and never shows the value:

* the placeholder `unset`: "still holds the placeholder";
* anything but a JSON list of one or two ExternalIds, each 43 characters of `A-Z`, `a-z`, `0-9`, `_` and `-`, none
  twice.

The validation message for a value that isn't an SSM parameter ARN doesn't repeat it; Terraform shows the value it
was given beside the message, as for any input that isn't sensitive.

### `external_ids`

Default `null`. The ExternalIds themselves, in place of `external_ids_parameter_arn`: a list of one, or of two during a
[rotation](security.md#rotating-the-externalid). Pass a sensitive variable of your root, whose value your runner sets
from its own secrets as a `TF_VAR_` environment variable, and never a value written in code or a tfvars file; see
[Without SSM](getting-started.md#without-ssm).

The module checks the list at plan, as it checks the parameter's: one or two ExternalIds, each 43 characters of `A-Z`,
`a-z`, `0-9`, `_` and `-`, none twice. The message names the input and never shows a value. The input is sensitive, so
no plan shows it; the state and a saved plan hold it, as they hold the parameter's (see
[Security](security.md#the-externalid)).

### `registration_token_parameter_arn`

The ARN of the SSM SecureString parameter that holds the registration token (`lprt_…`) from LoopProof's onboarding.
The module reads it as an ephemeral value, so the token is in neither the plan nor the state, and uses it for the one
[registration](#registration). The registration fails, naming the parameter, if it holds the placeholder `unset` or
something that doesn't look like a token. Validated as an SSM parameter ARN like `external_ids_parameter_arn`.

### `registration_token`

Default `null`. The registration token itself, in place of `registration_token_parameter_arn`. Pass a sensitive and
ephemeral variable of your root, whose value your runner sets as it sets the one for `external_ids`, for the plan and
again for the apply. The input is ephemeral, so the token is in neither the plan nor the state, as when the module reads
it from its parameter, and the module uses it for the same one [registration](#registration): a token that stays set
registers nothing again. Keep it set: a plan without it fails, and a replaced role registers again with it.

The module checks at plan that it starts with `lprt_` and holds no spaces or line breaks, and its message never shows
it.

### `event_bus_arn`

LoopProof's EventBridge bus, which receives the forwarded findings. It must be an event bus ARN in the
control-plane account.

### `registration_url`

LoopProof's registration endpoint, such as `https://api.staging.loopproof.ai/connector/registrations`. The module
POSTs the role's ARN and the Region it's applied in there; see [Registration](#registration). It must use
`https://`, without credentials in the URL; `http://` is accepted only for `127.0.0.1` and `localhost`, which the
module's tests use.

### `severities`

Default `["High", "Critical", "Fatal"]`. The severities to forward, as Security Hub writes them in the OCSF `severity`
field: `Unknown`, `Informational`, `Low`, `Medium`, `High`, `Critical`, `Fatal`, `Other`. Values are case-sensitive;
the ASFF labels of Security Hub CSPM, such as `HIGH`, are rejected.

GuardDuty's findings are forwarded at every severity, whatever this lists; `severities` decides which of the other
products' findings are forwarded, such as Inspector's, CSPM's and exposure findings. See
[Forwarding](architecture.md#forwarding).

```hcl
severities = ["Medium", "High", "Critical", "Fatal"]
```

### `excluded_accounts`

Default `[]`. The AWS accounts you keep out of LoopProof, such as an account outside your audit scope or a
decommissioned one: twelve digits each, each listed once. Validation messages name the input but don't echo the
values.

```hcl
excluded_accounts = ["111122223333", "444455556666"]
```

* The forwarding rule drops their findings, by the finding's account, `cloud.account.uid`: they never leave your
  account.
* The module publishes the list, sorted, as JSON in the `String` parameter `/loopproof/<environment>/excluded-accounts`
  in the module's Region, such as `["111122223333","444455556666"]`, or `[]` when you exclude nothing. LoopProof reads
  it with the connector role when it proves your account and daily after. The plan shows the list.
* A change takes effect on the next apply, which updates the rule and the parameter in place. The order doesn't
  matter: the module sorts the list.
* EventBridge limits a rule's pattern to 4096 characters, which holds about 250 accounts.

### `threat_accept_rules` and `vulnerability_accept_rules`

Default `[]` each. The risks you accept, one list per kind, each a rule with its register entry in Linear, which
LoopProof applies instead of filing the findings it matches as work; see the [example](examples.md#accept-a-risk).

```hcl
threat_accept_rules = [
  {
    id            = "vpn-port-probes"
    finding_types = ["Recon:EC2/PortProbeUnprotectedPort"]
    where         = { tags = { role = "vpn" }, accounts = ["111122223333"] }
    reason        = "VPN endpoints are public by design"
    review_by     = "2027-03-31"
    decision_ref  = "SEC-42"
  },
]
vulnerability_accept_rules = [
  {
    id           = "legacy-glibc"
    package      = { name = "glibc", version = "2.26-64.amzn2.0.1" }
    where        = { resource_ids = ["i-0123456789abcdef0"] }
    reason       = "The instance is retired in January"
    review_by    = "2027-01-31"
    decision_ref = "OPS-7"
  },
]
```

| Field | Input | Required | What |
|-------|-------|----------|------|
| `id` | both | yes | 1 to 64 lowercase letters, digits or hyphens, starting with a letter or digit; no other rule's, in either input |
| `reason` | both | yes | Why the risk is accepted; not blank |
| `review_by` | both | yes | A date, `YYYY-MM-DD`, after which the rule stops applying unless a change renews it |
| `decision_ref` | both | yes | The register entry's Linear issue identifier, such as `SEC-42` |
| `finding_types` | threats | yes | GuardDuty's finding types, each in full, such as `Recon:EC2/PortProbeUnprotectedPort` |
| `cves` | vulnerabilities | this, `package`, or both | CVE identifiers, such as `CVE-2024-12797` |
| `package` | vulnerabilities | this, `cves`, or both | `name` and `version`, in full; `version` optional with `cves` |
| `where.resource_ids` | both | one of the selectors | Resources by their ids |
| `where.tags` | both | one of the selectors | Resources by their tags, a map |
| `where.image_repositories` | vulnerabilities | one of the selectors | Container images by their repositories |
| `where.accounts` | both | no | 12-digit account IDs, which narrow the selectors and never stand alone |
| `behavioral_exception` | threats | no | `false` unless set |

* The input a rule is in gives its kind: the module publishes `threat_response` for a rule of `threat_accept_rules`
  and `vuln_remediation` for one of `vulnerability_accept_rules`.
* A vulnerability rule names `cves`, and accepts a finding whose CVE is among them, in any package; or a `package`
  with its `version`, and accepts every finding in that package at that version; or both, and accepts a finding only
  when both hold: its CVE is among `cves`, and it is in that package, at that version if the rule gives one. Name
  both to accept a CVE in one of the packages it is reported against, such as Terrapin's in openssh and not in
  libssh; see the [example](examples.md#accept-a-cve-in-one-package). Beside `cves`, a misspelled `version` isn't
  refused: Terraform drops it, and the rule accepts the CVEs at every version of the package, so check the published
  `package` in the plan.
* The package is the one LoopProof files the work under: for an OS package, its source package, such as `openssh`,
  with the version as `version-release` and no epoch, such as `8.7p1-38.amzn2023.0.4`; for a language package, its
  name and version as the finding reports them. A binary package's name, such as `openssh-server`, matches nothing.
* The module checks each value at plan: the fields above, each list without a value twice, and an id used twice, in
  one input or across both. Each message names the input and the ids of the rules it refuses, and no other value of
  theirs. Terraform drops an attribute the input's type doesn't name without an error, so a misspelled field, or a
  field of the other kind, is missing from the rule's published value, which the plan shows.
* The module publishes each rule as JSON in the `String` parameter `/loopproof/<environment>/accept-rules/<id>`, in the
  module's Region, with its fields sorted by name, its lists sorted, and the fields it doesn't set left out, a package's
  `version` included, so the same rule always publishes the same bytes. Reordering rules, fields or lists plans no
  change. A rule must fit in a Standard parameter's 4096 characters as JSON, as SSM counts them: an emoji counts twice,
  and a combining accent on its own.
* LoopProof judges what a rule means when it loads it: the register entry in Linear, the behavioral denylist and an
  exception rule's limits. See [Accepting risks](https://github.com/infrahouse/terraform-aws-loopproof-connector#accepting-risks)
  in the README.

### `tenant_settings`

Default `{}`: LoopProof's defaults. Your settings in LoopProof, as your security policy states them: the SLA targets,
the thresholds, the quiet window, the ticket budget and review due. A setting is policy, so it lives in your Terraform
and changes by pull request in your repository, as an accept rule does; LoopProof reads it and never writes it. Set
the ones your policy states and leave the rest out:

```hcl
tenant_settings = {
  sla_target_days = {
    threat_response  = { critical = 3, high = 10 }
    vuln_remediation = { critical = 15, high = 30, medium = 60, low = 180 }
  }
  thresholds = {
    threat_response = "Medium"
  }
  ticket_budget_per_hour = 50
}
```

| Setting | Default | What |
|---------|---------|------|
| `sla_target_days.<kind>.<severity>` | `critical` 7, `high` 14, `medium` 30, `low` 90, for both kinds | The days from a work item's start to its due date, by the severity of its most severe finding. `critical` covers Fatal. Whole days, from 1 to 3650 |
| `thresholds.<kind>` | `"High"` for both kinds | The lowest severity that opens a work item: `"High"` or `"Medium"` for `threat_response`, `"High"` for `vuln_remediation` |
| `quiet_window_days` | 14 | How long after a work item closes a returning finding reopens it, rather than open a new work item. Whole days, from 0 to 3650 |
| `ticket_budget_per_hour` | 20 | How many tickets LoopProof files in any hour, every severity alike. From 1 to 10000 |
| `review_due_before_days` | 14 | How long before an accept rule's `review_by` the rule is due for review: LoopProof reopens its register entry then. Whole days, from 1 to 3650 |

The kinds are LoopProof's: `threat_response` for GuardDuty's threats, the findings `threat_accept_rules` accepts, and
`vuln_remediation` for vulnerabilities, the findings `vulnerability_accept_rules` accepts. A threats' threshold of
`"Medium"` works because the connector forwards GuardDuty's findings at every severity; LoopProof allows no
vulnerabilities' threshold below High.

* **Every setting, always.** The module publishes all five as JSON in the `String` parameter
  `/loopproof/<environment>/tenant-settings`, in the module's Region; the `tenant_settings_parameter` output names it.
  It exists with the defaults too, so that LoopProof can tell a tenant on the defaults from a connector too old to say.
  A setting you leave out is published as the default of the module's release you run, never read as "LoopProof's
  default now": a later change to LoopProof's defaults reaches you only in a module upgrade, whose plan shows it.
* **The same settings are the same bytes:** keys sorted at every level, as `jsonencode` writes them, and whole numbers
  without a fraction, so writing `"14"` or `14.0` for `14`, or the settings in another order, plans no change. With
  the defaults:

  ```json
  {"quiet_window_days":14,"review_due_before_days":14,"sla_target_days":{"threat_response":{"critical":7,"high":14,"low":90,"medium":30},"vuln_remediation":{"critical":7,"high":14,"low":90,"medium":30}},"thresholds":{"threat_response":"High","vuln_remediation":"High"},"ticket_budget_per_hour":20}
  ```

* **The module checks the settings at plan,** and each message names the input and the settings it refuses:
  * a setting it doesn't know, such as a misspelled `hihg`, or `fatal`, which `critical` covers. It refuses it rather
    than publish the default in its place;
  * a value outside the table above, or a threshold LoopProof doesn't allow;
  * an SLA target longer than a less severe one's, counting the defaults of those you leave out: `high = 45` alone is
    refused, since Medium's default is 30, so set `medium` and `low` too. Equal targets are allowed.

  Nothing checks your targets against your grace policy, which the module doesn't know: see below.
* **Before you change a setting:**
  * LoopProof reads the parameter within 15 minutes of the apply, and records each change as a new version in your
    tenant's audit trail, with the time it took effect. Your pull request is the approval; LoopProof asks for none.
  * A change applies to the work items that open after LoopProof reads it. An open work item keeps the settings it
    opened under: its due date, also when a more severe finding joins it later, and its SLA judgement when it closes.
  * A grace window no longer shorter than its SLA target turns your grace policy off: work items in grace are filed
    then. Set a grace policy that fits on LoopProof's Settings page afterwards.

## Outputs

| Output | Description |
|--------|-------------|
| `role_arn` | ARN of the connector role, to paste with `region` if the registration call failed; see below. |
| `region` | The module's Region, where LoopProof reads the findings, to paste with `role_arn`; see below. |
| `role_name` | `loopproof-<environment>-connector` |
| `event_rule_arn` | ARN of the EventBridge rule |
| `excluded_accounts_parameter` | `/loopproof/<environment>/excluded-accounts`, which publishes `excluded_accounts` |
| `accept_rules_parameter_path` | `/loopproof/<environment>/accept-rules`, under which each rule of both inputs is a parameter |
| `tenant_settings_parameter` | `/loopproof/<environment>/tenant-settings`, which publishes `tenant_settings` |

Before LoopProof has proven your account, you can paste `role_arn` and `region` into LoopProof's onboarding if the
registration call failed. Once it has, LoopProof takes no paste.

No output contains an ExternalId or the token. 0.3.0's `registered` output is gone: an apply that finishes has
registered the role, since a refused registration fails it.

## Registration

The module reports the role's ARN and the AWS provider's Region to `registration_url`, once: when its
`terraform_data.registration` resource is created, on the apply that creates the role. A `local-exec` provisioner
runs `files/register.sh` with `/bin/sh`, which POSTs `{"role_arn": "...", "region": "..."}` with `curl`. LoopProof
reads your Security Hub findings in that Region; an IAM role ARN names no Region, so the call carries it.

* The token reaches the script through the provisioner's environment, from the ephemeral read or the ephemeral
  `registration_token`, and `curl` through its standard input; it is on no command line, in the plan or in the state.
* `curl -sS --fail-with-body --max-time 30`. The script checks `command -v curl` first, and `curl --version` for
  7.76.0 or later, which added `--fail-with-body`, and fails with a plain message if either is wrong.
* A 2xx answer registers. A 4xx fails at once; connection errors, timeouts and 5xx answers are tried again, four
  attempts in all, two, four and eight seconds apart.
* Later plans and applies make no call, also while `registration_token` stays set. The call runs again when the role is
  replaced, and with `terraform apply -replace=module.<name>.terraform_data.registration`.
* A failed call fails the apply and leaves the resource tainted, so the next plain apply calls again.

While the script runs, Terraform shows its output as `(output suppressed due to ephemeral value in config)`, because
its environment holds the token. When it fails, the error shows all it printed, and never the request or the token:

```text
Error: local-exec provisioner error

Error running command '.terraform/modules/loopproof_connector/files/register.sh':
exit status 1. Output: LoopProof refused the connector registration: HTTP/2 401
LoopProof's answer: {"detail": "..."}
Get a new registration token in LoopProof and put it in the SSM parameter
arn:aws:ssm:us-east-1:111122223333:parameter/loopproof/production/registration-token, then apply again.
Before LoopProof has proven your account, a new registration token comes from LoopProof's onboarding.
Once it has, an admin of your tenant mints one on LoopProof's Settings page.
A minted token registers only the role your tenant already has.
Before LoopProof has proven your account, you can paste the connector role ARN and the Region into
LoopProof's onboarding instead:
Role ARN: arn:aws:iam::111122223333:role/loopproof-production-connector
Region: us-east-1
Once LoopProof has proven your account, it takes no paste: the registration needs a registration token
and a machine that reaches LoopProof.
```

With the token from a variable, the error says to set the variable behind the connector's `registration_token` input to
the new token, in your runner's secrets, instead of naming a parameter.

The script can't tell whether LoopProof has proven your account, so it names both cases. Every failure ends with the
paste and its condition; a failure that may need a new token (a 4xx, the placeholder, or a value that isn't a token)
also says where one comes from.

## Tags

Every resource gets `created_by_module = "infrahouse/loopproof-connector/aws"` and
`loopproof_environment = <environment>`; the connector role also gets `module_version`. Add your own with the AWS
provider's `default_tags`.
