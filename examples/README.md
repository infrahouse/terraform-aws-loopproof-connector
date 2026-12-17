# Examples

* [basic](basic/): the two parts LoopProof's onboarding generates, in one root: the SSM parameters that hold the
  ExternalIds and the registration token, and the module call with their ARNs.
* [variables](variables/): the module call without SSM parameters, for a tenant whose Terraform may not decrypt them:
  both values from variables, which your runner sets from its own secrets.

## basic

```bash
cd examples/basic
terraform init
terraform apply \
  -var region=us-east-1 \
  -var environment=production \
  -var control_plane_account_id=123456789012 \
  -var event_bus_arn=arn:aws:events:us-west-1:123456789012:event-bus/loopproof-production-findings \
  -var registration_url=https://api.loopproof.ai/connector/registrations
```

The first apply creates the two parameters and stops: they hold the placeholder `unset`. Fill them with the commands
in the [README](../README.md#filling-the-parameters), then apply again with the same variables. That apply creates
the connector and registers it with LoopProof, once.

To keep an account's findings out of LoopProof, add `-var 'excluded_accounts=["111122223333"]'`; any later apply can
change the list.

To set your SLA targets, or another of your settings in LoopProof, add `tenant_settings`, such as
`-var 'tenant_settings={sla_target_days={vuln_remediation={critical=15,high=30,medium=60,low=180}}}'`. The settings you
leave out are LoopProof's defaults; see [Your settings in LoopProof](../README.md#your-settings-in-loopproof).

## variables

Your runner sets `TF_VAR_loopproof_external_ids`, a JSON list such as `["<ExternalId>"]`, and
`TF_VAR_loopproof_registration_token`, from its own secrets, for both commands. Never write either value in code or a
tfvars file, and never pass it with `-var`.

```bash
cd examples/variables
terraform init
terraform plan -out=connector.tfplan \
  -var region=us-east-1 \
  -var environment=production \
  -var control_plane_account_id=123456789012 \
  -var event_bus_arn=arn:aws:events:us-west-1:123456789012:event-bus/loopproof-production-findings \
  -var registration_url=https://api.loopproof.ai/connector/registrations
terraform apply connector.tfplan
```

That one apply creates the connector and registers it with LoopProof, once. The saved plan doesn't hold the token, which
is why the apply needs it again, but it holds the ExternalId: protect it as you protect the state, and delete it when
it's applied. Keep both variables set afterwards; see
[Without SSM](../README.md#without-ssm-both-values-from-variables).
