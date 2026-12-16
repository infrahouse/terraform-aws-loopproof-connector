# Security

## Trust

The connector role trusts only the control-plane account, and within it only roles named
`loopproof-<environment>-*` (`aws:PrincipalArn`), presenting one of the configured ExternalIds (`sts:ExternalId`).
A role of another environment, another account, or any caller without the ExternalId is refused.

## Permissions

The role can read findings, set their status and comment, read the list of the accounts you exclude, your accept
rules and your settings, read your ECR repositories' tags, query your Config aggregators, which can return any
configuration they hold, not only tags, and list your GuardDuty detectors and read GuardDuty's findings; nothing else:

* `securityhub:GetFindings`, which `GetFindingsV2` requires;
* `securityhub:BatchUpdateFindings`, which `BatchUpdateFindingsV2` requires, denied when the request sets
  `SeverityId` or sets neither `StatusId` nor `Comment`;
* `ssm:GetParameter` on `/loopproof/<environment>/excluded-accounts` alone. That's a `String` parameter, which KMS
  doesn't encrypt, so the role has no KMS permission. It can't read the parameters that hold the ExternalIds and the
  token;
* `ssm:GetParametersByPath` on `/loopproof/<environment>/accept-rules`, and `ssm:GetParameter` and
  `ssm:GetParameters` on the parameters under it: your accept rules, `String` parameters too. It can't write them;
* `ssm:GetParameter` on `/loopproof/<environment>/tenant-settings` alone: your settings, a `String` parameter too. It
  can't write it;
* `ecr:ListTagsForResource` on the account's ECR repositories, in every Region: their tags, and nothing else of ECR,
  not their images or settings;
* `config:SelectAggregateResourceConfig` on the account's AWS Config aggregators in the module's Region, such as AWS
  Control Tower's in the Audit account: a query, and nothing else of AWS Config, not the account's own configuration
  or the list of its aggregators;
* `guardduty:ListDetectors`, in every Region: the IDs of the account's GuardDuty detectors in the Region
  ([ListDetectors](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListDetectors.html)), and nothing
  else;
* `guardduty:GetFindings`, in every Region: any finding of the account's detectors, whole, and in GuardDuty's
  administrator account its members' findings too
  ([GuardDuty concepts](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_concepts.html)). It reads findings
  by their IDs ([GetFindings](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html)): the
  role can't list GuardDuty's findings, but Security Hub's copy of a GuardDuty finding, which the role reads, carries
  its ID (observed on 2026-12-16).

Nothing else of GuardDuty is allowed: not its settings, its members, its findings' list, or any write.

There is no `iam:*`, no wildcard action, and no write but a finding's status and comment. The two Security Hub
actions take `"Resource": "*"`: their resource types are optional, and AWS doesn't document which ARN the V2 APIs are
authorized against. `securityhub:GetFindings` also authorizes the ASFF `GetFindings` API of Security Hub CSPM; IAM
can't tell the two apart. The two GuardDuty actions take `"Resource": "*"` too: AWS lists no resource type and no
service-specific condition key for either
([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_guardduty.html)),
so IAM can't hold them to a detector, to some accounts' findings or to some findings. They cover every Region on
purpose, with no `aws:RequestedRegion` condition: GuardDuty is regional, so a GuardDuty finding is read in its own
Region (see [GuardDuty findings](architecture.md#guardduty-findings)).

The aggregator query reads more than tags. A query can return any configuration an aggregator holds, of every
resource it covers, such as a security group's rules or a bucket's policy: for Control Tower's, every resource of the
organization's enrolled accounts in its governed Regions. IAM can't limit `SelectAggregateResourceConfig` to some
fields, resource types or accounts, and it names an aggregator by an ARN that ends in a generated ID, not its name,
so the grant covers every aggregator of the account in the module's Region (`config-aggregator/*`): any you made
yourself too. Where the account has none, it reaches nothing.

The GuardDuty read reaches more than its use. LoopProof needs a GuardDuty finding's containers, which Security Hub's
copy can leave out (see [GuardDuty findings](architecture.md#guardduty-findings)), but `GetFindings` returns the
whole finding, of any of the account's detectors, in any Region, and in GuardDuty's administrator account the
members' findings too.

The forwarder role may only `events:PutEvents` on LoopProof's bus, and only EventBridge, for this rule, may assume it.
What the rule forwards leaves your account: GuardDuty's findings at every severity, and the other products' findings
at the severities in `severities`, but never an excluded account's (see [Forwarding](architecture.md#forwarding)).

## Permissions for whoever applies it

Besides what managing IAM roles, EventBridge rules and SSM parameters takes:

* **With the two values in SSM parameters:**
  * `ssm:GetParameter` on `/loopproof/<environment>/*`. The module reads both parameters, decrypted, on every plan and
    apply, and Terraform refreshes Part 1's parameters.
  * `kms:Decrypt` on the key, if Part 1 gives the parameters a customer-managed key (`key_id`). With the default
    `aws/ssm`, whose key policy allows the account's principals to use it through SSM, nothing more is needed.
  * To fill the parameters, `ssm:PutParameter`, and with a customer-managed key `kms:Encrypt` and
    `kms:GenerateDataKey` too.
* **With the two values from variables,** nothing more. Terraform reads no `SecureString` parameter, so it decrypts
  nothing and needs no KMS permission.

Either way, managing the module's own parameters takes `ssm:GetParameter` on them, on every plan and apply: your
excluded accounts, accept rules and settings, at `/loopproof/<environment>/excluded-accounts`, `accept-rules/*` and
`tenant-settings`. They are `String` parameters, which KMS doesn't encrypt. The AWS provider sets `WithDecryption` on
each of those reads all the same, where it changes nothing (observed on 2026-12-16): a policy that denies
`ssm:GetParameter`, or an alert on reads with `WithDecryption` in CloudTrail, meets them too.

## Excluded accounts

The findings of the accounts in `excluded_accounts` never leave your account: the forwarding rule drops them. IAM
can't limit `securityhub:GetFindings`, `guardduty:GetFindings` or the aggregator query to some accounts, so the
connector role can still read those accounts' findings, and their resources' configuration through the aggregator;
LoopProof reads the list from the parameter to leave them out. The list itself isn't secret: the plan shows it, and
anyone in your account allowed `ssm:GetParameter` on it can read it.

## Accept rules

Your accept rules live in your Terraform, so a rule changes only by pull request in your repository, with your own
review, and an apply. LoopProof reads them with the connector role and can't write them: the role may read the
parameters under `/loopproof/<environment>/accept-rules`, and change none. A rule isn't secret: the plan shows it, and
anyone in your account allowed to read those parameters can read it.

## Your settings

Your settings in LoopProof, your SLA targets among them, live in your Terraform, so a setting changes only by pull
request in your repository, with your own review, and an apply. LoopProof reads them with the connector role and
can't write them: the role may `ssm:GetParameter` on `/loopproof/<environment>/tenant-settings`, and nothing else of
it. LoopProof records each change it reads as a version in your tenant's audit trail. The settings aren't secret: the
plan shows them, and anyone in your account allowed to read the parameter can read them.

## The ExternalId

LoopProof generates the ExternalId and treats it as a credential, and so does the module:

* the module reads it from the SSM SecureString parameter whose ARN you pass. Where your Terraform may not decrypt SSM
  parameters, the module takes it from a sensitive variable instead, whose value your runner sets at run time from its
  own secrets. Neither way needs it in your code or a tfvars file;
* **keep it out of both.** Set the variable as a `TF_VAR_` environment variable, and never write the value in code, a
  comment or a tfvars file. Terraform can't tell where a variable's value came from, so the module can't refuse one that
  was committed;
* Part 1 creates the parameter with a write-only placeholder, so Terraform keeps no copy of what you put in it;
* the module checks the value before it uses it, and its messages name the parameter or the input, never the value;
* the plan shows the connector role's trust policy as `(sensitive value)`: Terraform doesn't carry the value's
  sensitivity into the JSON of a policy document, so the module marks it;
* no output, tag or description contains it.

These places hold it anyway, by design:

* the role's trust policy, readable by anyone in your account allowed `iam:GetRole`;
* the Terraform state: the trust policy, and the module's read of the parameter. Protect the state as you protect
  other credentials;
* every saved plan file (`terraform plan -out`), which holds the same as the state, and without SSM the variable's value
  too. Pipelines often keep plan files as artifacts, protected less than the state: protect them as you protect the
  state;
* Terraform's own log, if you turn it on: see [Terraform's log](#terraforms-log).

With Terraform 1.10.0 an error can show it too: that release refuses to apply a saved plan while
`TF_VAR_loopproof_external_ids` is set, and prints the value (observed on 2026-12-16). Terraform 1.10.5 does neither, so
without SSM, use 1.10.5 or later.

## Rotating the ExternalId

You change the ExternalIds in one place: the SSM parameter, or without SSM your runner's secret for
`TF_VAR_loopproof_external_ids`. Both hold the same JSON list.

1. Put both values there, `["<old>","<new>"]`, and apply. The old one keeps working throughout.
2. Wait at least 10 minutes, then tell LoopProof to switch; it presents the new one from then on.
3. Put the new one only, `["<new>"]`, and apply.

Your Terraform doesn't change. Each apply updates the trust policy in place; the role isn't replaced, so it doesn't
register again. IAM applies the change gradually: in the module's tests, STS refused a newly added ExternalId now
and then for up to about four minutes after the apply, while the value listed before and after the change was never
refused. Hence the wait in step 2, and the old value stays listed until LoopProof has switched. The tests also hold
each step until the change has been in effect for five minutes without a refusal.

The same lag applies the other way: after step 3, STS still accepts the removed value now and then for a few
minutes. If an ExternalId leaked, count on it being revoked only once that has passed, and remember that it is only
half of the access: the caller must also be one of LoopProof's control-plane roles.

## The registration token

The token (`lprt_…`) is valid for 24 hours and only lets LoopProof learn your role's ARN and the Region you applied
the module in. The ARN is just a hint: LoopProof proves the account by assuming the role. The module:

* reads it with `ephemeral "aws_ssm_parameter"`, or takes it from an ephemeral input, so it is in neither the plan nor
  the state. Declare your root's own variable `ephemeral` too: one that isn't puts the token in every saved plan;
* hands it to the registration script through the provisioner's environment, never its command, and the script
  hands it to `curl` on standard input, so it is on no command line, where another user of the machine could read
  it in the process list;
* never prints it: the script runs without `set -x` or `curl -v`, and prints only the answer's status, LoopProof's
  message and what to do;
* refuses any URL but `https://` (or a loopback address), and URLs with credentials in them.

Keep the token where it is after the connector registers, expired or not: in its parameter, or without SSM in your
runner's secrets, set as `TF_VAR_loopproof_registration_token`. The registration runs again when the role is replaced,
or with `terraform apply -replace`, with that token, and LoopProof answers `200` to its tenant's token for the role it
already has, whatever the token's expiry. A parameter put back to `unset`, or a parameter or a variable holding another
value, makes such a registration fail on every apply, until it holds a token from LoopProof again. Without SSM, a
variable that is no longer set, or doesn't look like a token, stops every plan. Between registrations, the module sends
the token nowhere. Once spent, the token gives nothing but that repeat: LoopProof refuses it for any other role.

A lost token is replaced in LoopProof, and where depends on whether LoopProof has proven your account:

* before, LoopProof's onboarding gives a new one, and also takes the role's ARN and the Region pasted in instead;
* after, an admin of your tenant mints one on LoopProof's Settings page, and LoopProof takes no paste. A minted token
  registers only the role your tenant already has, and changes nothing at LoopProof. Only the tenant's admins can
  mint one, and LoopProof records each mint in the tenant's audit trail.

A new token, from either place, replaces the one before it, which stops working at once, the one you keep included. The
module can't tell which case applies, so its error messages name both.

A new token is unused, and LoopProof refuses an unused token once its 24 hours have passed. Register with it as soon as
it is in the parameter, or in your runner's secrets:
`terraform apply -replace=module.<name>.terraform_data.registration`, which LoopProof answers with `200` and which
changes nothing, or a plain `terraform apply` if the registration is tainted. Once it has registered, it keeps working
for the role until a newer one replaces it.

## Terraform's log

The log that `TF_LOG` turns on holds the ExternalIds, whichever way you pass them:

* at `WARN` and every more verbose level, when Terraform creates the connector role or changes its trust policy: it logs
  a warning on the role's plan that quotes the policy (observed on 2026-12-16);
* at `DEBUG` and `TRACE`, also whenever the AWS provider reads the role or the ExternalIds' parameter: it logs the
  responses of its AWS calls, but an ephemeral resource's.

The token shows there only with Part 1 in the root: at `DEBUG` and `TRACE`, Terraform's refresh of the token's parameter
reads it decrypted. The module's own read of the token shows nothing, and nor does a token from a variable. Treat a log
of this root as a secret, and turn logging off when you're done with it.

## Uninstalling

`terraform destroy` deletes the connector, and Part 1's parameters with their values. That is right for an
uninstall; know it before you destroy the root for another reason. Without SSM, it needs both variables set, as a plan
does; delete the two secrets from your runner after it.
