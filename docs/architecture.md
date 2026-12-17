# Architecture

```mermaid
flowchart LR
    subgraph tenant["Your account, Security Hub's home Region"]
        SH["Security Hub"]
        DB["Default event bus"]
        RULE["Rule loopproof-&lt;env&gt;-findings"]
        FWD["Role loopproof-&lt;env&gt;-forwarder"]
        CONN["Role loopproof-&lt;env&gt;-connector"]
        PARAM["SSM parameter /loopproof/&lt;env&gt;/excluded-accounts"]
        RULES["SSM parameters /loopproof/&lt;env&gt;/accept-rules/*"]
        SETTINGS["SSM parameter /loopproof/&lt;env&gt;/tenant-settings"]
        CREDS["ExternalIds and registration token: SSM parameters, or the runner's variables"]
        ECR["ECR repositories, every Region"]
        AGG["Config aggregators, such as Control Tower's"]
        GD["GuardDuty, every Region"]
        TF["Terraform, the applier's machine"]
        SH -- "Findings Imported V2" --> DB --> RULE
        RULE -. assumes .-> FWD
    end
    subgraph cp["LoopProof control plane (us-west-1)"]
        BUS["LoopProof event bus"]
        CPR["Roles loopproof-&lt;env&gt;-*"]
        API["Registration API"]
    end
    RULE -- "events:PutEvents" --> BUS
    CPR -- "sts:AssumeRole + ExternalId" --> CONN
    CONN -- "GetFindingsV2, BatchUpdateFindingsV2" --> SH
    CONN -- "GetParameter" --> PARAM
    CONN -- "GetParametersByPath" --> RULES
    CONN -- "GetParameter" --> SETTINGS
    CONN -- "ListTagsForResource" --> ECR
    CONN -- "SelectAggregateResourceConfig" --> AGG
    CONN -- "ListDetectors, GetFindings" --> GD
    TF -- "reads" --> CREDS
    TF -. "role ARN and Region, once, with curl" .-> API
```

## The connector role

`loopproof-<environment>-connector` trusts the control-plane account (`arn:aws:iam::<account>:root`) under two
conditions:

* `ArnLike aws:PrincipalArn` `arn:aws:iam::<account>:role/loopproof-<environment>-*`: only LoopProof's own roles
  for that environment;
* `StringEquals sts:ExternalId` over the ExternalIds, from the parameter that `external_ids_parameter_arn` names or
  from `external_ids`: one value, or two during a rotation.

Its inline policy `security-hub-findings`:

| Statement | Effect | Action | Why |
|-----------|--------|--------|-----|
| `ReadFindings` | Allow | `securityhub:GetFindings` | Authorizes `GetFindingsV2` |
| `UpdateFindings` | Allow | `securityhub:BatchUpdateFindings` | Authorizes `BatchUpdateFindingsV2` |
| `DenySeverityUpdates` | Deny | same | If the request sets `SeverityId` |
| `DenyUpdatesWithoutStatusOrComment` | Deny | same | If it sets no `StatusId` and no `Comment` |

Its inline policy `excluded-accounts-parameter` allows `ssm:GetParameter` on the
[excluded accounts' parameter](#excluded-accounts) alone, `accept-rules-parameters` reads the
[accept rules](#accept-rules), `tenant-settings-parameter` allows `ssm:GetParameter` on the
[tenant's settings](#tenant-settings) alone, its policies `ecr-repository-tags` and `config-aggregator-query` read
[resource tags](#resource-tags), the second more than tags, and `guardduty-findings` reads
[GuardDuty findings](#guardduty-findings). The role's description names the Security Hub, GuardDuty and tag reads.

The Security Hub v2 APIs have no IAM actions of their own: `GetFindingsV2` uses `securityhub:GetFindings`, and
`BatchUpdateFindingsV2` uses `securityhub:BatchUpdateFindings`
([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_securityhub.html),
[GetFindingsV2](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindingsV2.html),
[BatchUpdateFindingsV2](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindingsV2.html)).
Those actions also authorize the older ASFF APIs. The `securityhub:OCSFSyntaxPath/<field>` condition key lets the
policy refuse a severity change, and refuse any update that carries no OCSF status or comment, which includes every
ASFF `BatchUpdateFindings` call.

## Resource tags

Where a finding's resource carries no tags, LoopProof derives them from a related resource: an ECR image's from its
repository. Neither Inspector's finding nor Security Hub's carries the repository's tags, so LoopProof reads them with
the connector role, one of two ways.

**The direct read**, policy `ecr-repository-tags`, always there:

| Statement | Effect | Action | Resource |
|-----------|--------|--------|----------|
| `ReadRepositoryTags` | Allow | `ecr:ListTagsForResource` | `arn:aws:ecr:*:<account>:repository/*` |

Every repository of the account, in every Region: Security Hub's home Region collects the findings of the linked
Regions, and a repository is in its finding's Region. The action has no dependent actions, and a repository's tags
aren't encrypted with its key, so it needs no KMS permission
([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonelasticcontainerregistry.html)).
The Resource Groups Tagging API's `tag:GetResources` would read the tags too, but it takes no resource ARN in IAM and
returns every tagged resource of the account, of every type.

**The aggregator query**, policy `config-aggregator-query`, always there:

| Statement | Effect | Action | Resource |
|-----------|--------|--------|----------|
| `QueryConfigAggregators` | Allow | `config:SelectAggregateResourceConfig` | `config-aggregator/*`, see below |

AWS Control Tower keeps an AWS Config aggregator, `aws-controltower-GuardrailsComplianceAggregator`, in the Audit
account and its home Region, over the enrolled accounts, so the account where Security Hub collects findings can
read the organization's resources' tags from it. IAM names an aggregator by an ARN that ends in an ID AWS Config
generates, such as `arn:aws:config:us-west-1:<account>:config-aggregator/config-aggregator-a1b2c3d4`, not by its
name, so the grant covers every aggregator of the account in the module's Region,
`arn:aws:config:<module's Region>:<account>:config-aggregator/*`. It needs no input and no lookup;
where there's no aggregator it matches nothing, and it holds when Control Tower recreates its aggregator under a new
ID. It also reaches any other aggregator there, such as one the tenant made. LoopProof needs nothing to find Control
Tower's: `SelectAggregateResourceConfig` takes the aggregator's name
([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsconfig.html),
[SelectAggregateResourceConfig](https://docs.aws.amazon.com/config/latest/APIReference/API_SelectAggregateResourceConfig.html)).

The grant is in the module's Region only, Security Hub's home Region. Control Tower keeps its aggregator in Control
Tower's home Region; where the two differ, the role can't reach it.

Where neither read reaches the related resource, LoopProof marks the tags as not derived; it never holds a ticket
back for them.

## GuardDuty findings

Security Hub's copy of a GuardDuty finding can leave out the containers GuardDuty lists under a Kubernetes workload or
an ECS task (observed on 2026-12-16), so a ticket made from it can't name the container or its image. GuardDuty's own
copy of the finding has them. With the connector role, LoopProof can read that copy by the finding's ID, which Security
Hub's copy carries in `finding_info.uid_alt`, with the finding's ARN in `finding_info.uid` (observed on 2026-12-16).

**Policy `guardduty-findings`**, always there:

| Statement | Effect | Action | Resource |
|-----------|--------|--------|----------|
| `ListGuardDutyDetectors` | Allow | `guardduty:ListDetectors` | `*` |
| `ReadGuardDutyFindings` | Allow | `guardduty:GetFindings` | `*` |

`GetFindings` takes a detector ID and up to 50 finding IDs, and returns those findings from the Region it is called in
([GetFindings](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html)). The detector ID isn't
always the one in the finding's ARN. GuardDuty's administrator account reads its members' findings
([GuardDuty accounts](https://docs.aws.amazon.com/guardduty/latest/ug/administrator_member_relationships.html)),
but a member's finding names the member's detector, which GuardDuty refuses to the administrator account: "The request
is rejected because the input detectorId is not owned by the current account." With the administrator account's own
detector, which `ListDetectors` returns
([ListDetectors](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListDetectors.html)), the same call
returns the member's finding (observed on 2026-12-16).

In an organization the connector is in Security Hub's delegated administrator account (see
[Getting started](getting-started.md)), which may or may not be GuardDuty's administrator account. Where it is, the
role reads the members' findings with that account's detector. Where GuardDuty's administrator is another account, the
connector's account is a GuardDuty member or stands alone, and the role can't read the members' findings: only its
own account's.

AWS lists no resource type and no service-specific condition key for either action
([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_guardduty.html)),
so the grant is `"Resource": "*"`, and IAM can't hold it to a detector, to some accounts' findings or to some
findings. It covers every Region on purpose, with no `aws:RequestedRegion` condition: Security Hub's home Region
collects the findings of the linked Regions, and GuardDuty is regional
([GuardDuty concepts](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_concepts.html)), so a GuardDuty
finding is read in its own Region.

The grant is wider than that use. `GetFindings` returns the whole finding, not only its containers, for any finding of
the account's detectors in any Region, and in GuardDuty's administrator account for its members' findings too. The
role can't list GuardDuty's findings, but Security Hub's copy of a GuardDuty finding carries its ID (observed on
2026-12-16). Nothing else of GuardDuty is allowed: not its settings, its members, its findings' list, or any write.

## Forwarding

The rule `loopproof-<environment>-findings`, on the default bus, forwards a finding if its severity is one of
`severities`, or if it is GuardDuty's, at any severity. With the default `severities`, it matches:

```json
{
  "source": ["aws.securityhub"],
  "detail-type": ["Findings Imported V2"],
  "detail": {
    "findings": {
      "$or": [
        {"severity_id": [4, 5, 6]},
        {"metadata": {"product": {"name": ["GuardDuty"]}}}
      ]
    }
  }
}
```

Security Hub sends one finding per event, at `detail.findings[0]`, in OCSF
([event format](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-cwe-event-formats.html)).
`$or` matches if either of its patterns does
([EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html)).

GuardDuty's findings are forwarded at every severity, whatever `severities` lists, by the finding's
`metadata.product.name`, as Security Hub writes it. GuardDuty sends few findings next to Inspector and CSPM, and a
threat below High is still a threat: every part of an attack sequence reaches LoopProof, and a finding whose severity
drops arrives as an event. Inspector's, CSPM's and exposure findings are forwarded only at a severity `severities`
lists. LoopProof decides what it acts on, so GuardDuty's every severity isn't an input. Through 1.1.0, the rule
forwarded GuardDuty's findings by `severities` too.

The rule matches the OCSF `severity_id`, which OCSF requires, rather than the `severity` caption, which for
`Other` (99) the source defines ([OCSF](https://schema.ocsf.io/1.6.0/classes/detection_finding)). The `severities`
input takes the captions and the module maps them:

| `severities` value | `severity_id` |
|--------------------|---------------|
| Unknown | 0 |
| Informational | 1 |
| Low | 2 |
| Medium | 3 |
| High | 4 |
| Critical | 5 |
| Fatal | 6 |
| Other | 99 |

When `excluded_accounts` lists accounts, the pattern also refuses their findings, by the finding's account. The
account filter sits beside the `$or`, so it applies to both: an excluded account's GuardDuty findings stay in your
account too.

```json
{
  "source": ["aws.securityhub"],
  "detail-type": ["Findings Imported V2"],
  "detail": {
    "findings": {
      "$or": [
        {"severity_id": [4, 5, 6]},
        {"metadata": {"product": {"name": ["GuardDuty"]}}}
      ],
      "cloud": {"account": {"uid": [{"anything-but": ["111122223333"]}]}}
    }
  }
}
```

With an empty list, the pattern has no account filter, as before the input existed: `anything-but` with no values
isn't a valid pattern. A finding without `cloud.account.uid` doesn't match `anything-but`, so while accounts are
excluded it isn't forwarded, GuardDuty's neither; Security Hub's findings carry it. The filter relies on one finding
per event: EventBridge matches an array when any of its elements matches, so an event that held findings of an
excluded account and of another would be forwarded whole.

The rule doesn't filter on the activity: new (`Create`), updated and closed findings all pass, and the control plane
drops the echoes of its own updates. Security Hub CSPM events share the `aws.securityhub` source but use another
detail-type, so they don't match.

The target is LoopProof's bus, in another account and usually another Region. EventBridge requires a role for such a
target; `loopproof-<environment>-forwarder` trusts `events.amazonaws.com` for this rule only (`aws:SourceArn`,
`aws:SourceAccount`) and may only `events:PutEvents` on that bus.

## Excluded accounts

The `String` parameter `/loopproof/<environment>/excluded-accounts`, in the module's Region, holds `excluded_accounts`
sorted, as JSON: `[]` when you exclude nothing. It always exists, so that LoopProof can tell a connector that excludes
nothing from one too old to say. LoopProof reads it with the connector role when it proves your account and daily
after: the registration token works only until then, and the list may change later. It's a standard parameter, not a
`SecureString`, so it isn't encrypted with a KMS key and reading it needs no KMS permission
([Parameter Store and KMS](https://docs.aws.amazon.com/kms/latest/developerguide/services-parameter-store.html)).

## Accept rules

Each rule of `threat_accept_rules` and `vulnerability_accept_rules` is its own `String` parameter,
`/loopproof/<environment>/accept-rules/<id>`, in the module's Region, under one path for both. Its value is the rule as
JSON with its `kind`, which its input gives it, `threat_response` or `vuln_remediation`, its fields sorted by name, as
`jsonencode` writes an object, its lists sorted, and the fields it doesn't set left out, such as an empty list, a
false `behavioral_exception` or a package's `version` beside `cves`, so the same rule always publishes the same
bytes:

```json
{"decision_ref":"SEC-42","finding_types":["Recon:EC2/PortProbeUnprotectedPort"],"id":"vpn-port-probes","kind":"threat_response","reason":"VPN endpoints are public by design","review_by":"2027-03-31","where":{"accounts":["111122223333"],"tags":{"role":"vpn"}}}
```

A vulnerability rule that names `cves` and a package without its version publishes the package's `name` alone, not
`"version":null`:

```json
{"cves":["CVE-2023-48795"],"decision_ref":"SEC-45","id":"terrapin-openssh","kind":"vuln_remediation","package":{"name":"openssh"},"reason":"sshd is off on this host; its SSH service is libssh's","review_by":"2027-02-28","where":{"resource_ids":["i-0123456789abcdef0"]}}
```

One parameter per rule keeps each within a Standard parameter's 4096 characters, and the module refuses a larger
rule at plan, naming it. It counts as SSM does, in UTF-16 code units, where Terraform's `length()` counts what a reader
sees as one character: an emoji is one for Terraform and two for SSM. With no rule there is no parameter.

The connector role's policy `accept-rules-parameters` allows `ssm:GetParametersByPath` on the path, and
`ssm:GetParameter` and `ssm:GetParameters` on `<path>/*`: the parameters under it, and not a path that only starts
like it, such as `accept-rules-old`. Whoever may read a path with `GetParametersByPath` may read every parameter under
it ([Parameter Store access](https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-access.html)),
so nothing above the path is granted. The policy is there with no rule: LoopProof's read by path then returns none,
while a connector too old to have the policy refuses it, so LoopProof can tell the two apart. The rules are `String`
parameters, which need no KMS permission.

## Tenant settings

The `String` parameter `/loopproof/<environment>/tenant-settings`, in the module's Region, holds `tenant_settings`:
every setting, the tenant's or, for one it leaves out, LoopProof's default in this release of the module. It always
exists, so that LoopProof can tell a tenant on the defaults from a connector too old to say. Its value is the settings
as `jsonencode` writes them, keys sorted at every level and whole numbers without a fraction, so the same settings
always publish the same bytes, which LoopProof numbers its versions of them by. With the defaults:

```json
{"quiet_window_days":14,"review_due_before_days":14,"sla_target_days":{"threat_response":{"critical":7,"high":14,"low":90,"medium":30},"vuln_remediation":{"critical":7,"high":14,"low":90,"medium":30}},"thresholds":{"threat_response":"High","vuln_remediation":"High"},"ticket_budget_per_hour":20}
```

The input is of any type, not an object type: Terraform drops an attribute an object type doesn't name, without an
error, so a misspelled setting would publish the default in its place. The module's checks refuse every name they
don't know, at every level, and every value LoopProof's `tenant_settings` table refuses. The connector role's policy
`tenant-settings-parameter` allows `ssm:GetParameter` on this parameter alone; LoopProof reads it every 15 minutes. It
is a `String` parameter, which needs no KMS permission.

## The ExternalIds and the registration token

Each comes from one of two inputs, and both the same way: from SSM parameters, or from variables.

**From SSM parameters.** The tenant's root creates two SSM SecureString parameters (Part 1), with the write-only
placeholder `unset`, and passes their ARNs to the module (Part 2). The module reads them with the AWS provider's
credentials:

* the ExternalIds with `data "aws_ssm_parameter"`, decrypted. Two postconditions check the value before anything
  uses it: first that it isn't the placeholder, then that it is a JSON list of one or two ExternalIds. Only then
  does `local.external_ids` decode it, for the trust policy;
* the token with `ephemeral "aws_ssm_parameter"`, decrypted, which Terraform keeps out of the plan and the state.

On a new root's first apply, the parameters' ARNs are unknown at plan, so both reads wait until the apply has created
the parameters; the ExternalIds' check then stops the run at the placeholder. After the tenant fills both, the next
apply creates the connector.

**From variables,** where the tenant's Terraform may not decrypt SSM parameters. The tenant's root has no Part 1, and
passes `external_ids`, a sensitive input, and `registration_token`, a sensitive and ephemeral one, from variables whose
values the runner sets at run time. The module reads neither parameter. Both values are known at plan, so one apply
creates the connector and registers it. The check of `external_ids` is the parameter's, and the trust policy is built
from `local.external_ids` either way.

The checks of the two ARN inputs hold each value to one source, and both values to the same way. `external_ids`, set or
not, decides the way for both: Terraform needs to know at plan whether to read the parameters, the ARNs of Part 1's
parameters are unknown on the first plan, and an ephemeral value, the token, can't decide it. That is why the module
takes both values the same way and refuses one of each.

## Registration

`terraform_data.registration`, keyed on the role's ARN (`triggers_replace`), runs a `local-exec` provisioner when it
is created: `/bin/sh files/register.sh`, after the role and its policies exist. The script:

1. checks `command -v curl` and `curl --version`, and fails with a plain message without curl 7.76.0 or later;
2. fails, naming the parameter, if the token parameter holds the placeholder or something that doesn't start with
   `lprt_`; the module checks a token from a variable at plan;
3. POSTs `{"role_arn": "<role arn>", "region": "<region>"}` to `registration_url` with
   `curl -sS --fail-with-body --max-time 30`, the header `Authorization: Bearer <token>` read from standard input;
4. succeeds on a 2xx; fails at once on a 4xx; tries again after a connection error, a timeout or a 5xx, four
   attempts in all.

A failure prints LoopProof's answer and what to do, and leaves the resource tainted, so the next apply runs it again. A
replaced role has an unknown ARN in the plan, which replaces the resource and registers again; so does
`terraform apply -replace`. Nothing else does: nothing that decides a replacement refers to the token, so later plans
and applies make no call, also while the token's variable stays set. See
[Security](security.md#the-registration-token) for what Terraform prints and stores.

What to do depends on whether LoopProof has proven the account, which the script can't see, so it says both:

* a new registration token, where one helps, comes from LoopProof's onboarding before, and after, from LoopProof's
  Settings page, where an admin of the tenant mints one that registers only the role the tenant already has;
* the role's ARN and the Region, which it prints, can be pasted into LoopProof's onboarding instead only before.
  After, LoopProof takes no paste, and the registration needs a token and a machine that reaches LoopProof.

`region` is the AWS provider's Region, such as `us-east-1`: the Region the module is applied in, which should be
Security Hub's home Region. LoopProof reads the findings there. An IAM role ARN carries no Region, so LoopProof can't
learn it otherwise.
