"""
The install of a tenant whose Terraform may not decrypt SSM parameters: no Part 1, both values from variables,
which the test sets as TF_VAR_ environment variables, as a runner sets them from its own secrets. One plan, saved,
and one apply of it, with the values given again, register the connector; later plans and applies don't. Neither
value shows in anything Terraform printed, and the token is in no state file, saved plan or debug log. One test,
so that the steps run in order.
"""

import json
import subprocess
import zipfile
from os import path as osp
from typing import Any, Dict, Set

import pytest

from tests.conftest import (
    REGISTRATION_PATH,
    ROLE_ADDRESS,
    STATE_FILES,
    TEST_ENVIRONMENT,
    VARIABLES_ROOT,
    ConnectorProbe,
    credentials_env,
    new_external_id,
    new_registration_token,
    printed,
    state_text,
    terraform,
    terraform_check,
    terraform_outputs,
    tf_var_env,
    trusted_external_ids,
    wait_for,
    write_terraform_tf,
    write_tfvars,
)
from tests.test_bootstrap import debug_log_readers, resource_address

TRUST_POLICY_ADDRESS = "module.connector.data.aws_iam_policy_document.connector_trust"


@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_install_from_variables(
    aws_provider_version,
    aws_region,
    test_role_arn,
    keep_after,
    boto3_session,
    registration_server,
    ssm_client,
    iam_client,
    tmp_path,
):
    """Plan, then apply the saved plan: the connector registers once, and LoopProof's role can assume it."""
    external_id = new_external_id()
    token = new_registration_token()
    env = credentials_env([external_id], token)
    write_terraform_tf(VARIABLES_ROOT, aws_provider_version)
    # Everything but the two values.
    write_tfvars(
        VARIABLES_ROOT,
        {
            "region": aws_region,
            "role_arn": test_role_arn,
            "environment": TEST_ENVIRONMENT,
            "registration_url": registration_server.url,
        },
    )
    role_name = f"loopproof-{TEST_ENVIRONMENT}-connector"
    # Terraform appends each command's debug log to the file.
    debug_log = str(tmp_path / "terraform-debug.log")
    debug_env = {**env, "TF_LOG": "DEBUG", "TF_LOG_PATH": debug_log}
    logs = []

    try:
        terraform_check(VARIABLES_ROOT, "init", "-input=false")

        # A plan calls nothing. Both values are known, so it plans the whole connector.
        logs.append(
            terraform_check(
                VARIABLES_ROOT, "plan", "-input=false", "-out=tfplan", env=debug_env
            )
        )
        assert registration_server.requests == []
        assert f"# {ROLE_ADDRESS} will be created" in logs[0]

        # The saved plan doesn't hold the token, so a runner that gives it to the plan alone can't apply: Terraform
        # names the variable, before it creates anything.
        result = terraform(
            VARIABLES_ROOT,
            "apply",
            "-input=false",
            "tfplan",
            env=tf_var_env(loopproof_external_ids=[external_id]),
        )
        logs.append(result.stdout + result.stderr)
        assert result.returncode != 0
        assert '"loopproof_registration_token"' in printed(result)
        assert registration_server.requests == []
        with pytest.raises(iam_client.exceptions.NoSuchEntityException):
            iam_client.get_role(RoleName=role_name)

        # With both values again, the same plan applies, and registers.
        logs.append(
            terraform_check(
                VARIABLES_ROOT, "apply", "-input=false", "tfplan", env=debug_env
            )
        )
        outputs = terraform_outputs(VARIABLES_ROOT)
        raw_outputs = terraform_check(VARIABLES_ROOT, "output", "-json")

        assert len(registration_server.requests) == 1
        request = registration_server.requests[0]
        assert request["method"] == "POST"
        assert request["path"] == REGISTRATION_PATH
        assert request["headers"]["Authorization"] == f"Bearer {token}"
        assert json.loads(request["body"]) == {
            "role_arn": outputs["role_arn"],
            "region": aws_region,
        }

        # LoopProof's role assumes the connector role with the ExternalId, and not without it.
        assert trusted_external_ids(iam_client, role_name) == [external_id]
        probe = ConnectorProbe(boto3_session, aws_region, outputs["role_arn"])
        wait_for(
            lambda: probe.can_assume(outputs["probe_role_arn"], external_id),
            "the probe role can assume the connector role with the right ExternalId",
        )
        assert not probe.can_assume(outputs["probe_role_arn"], None)
        assert not probe.can_assume(outputs["probe_role_arn"], new_external_id())

        # No SecureString parameter: nothing in SSM holds either value, and Terraform decrypted nothing. What the
        # module publishes is in String parameters, which Terraform reads.
        parameters = ssm_client.get_parameters_by_path(
            Path=f"/loopproof/{TEST_ENVIRONMENT}", Recursive=True
        )["Parameters"]
        assert {parameter["Type"] for parameter in parameters} == {"String"}
        with open(debug_log, encoding="utf-8") as fp:
            assert "SecureString" not in fp.read()

        # The token variable stays set, as the docs say to keep it: a later plan is clean, a later apply changes
        # nothing, and neither calls LoopProof.
        result = terraform(
            VARIABLES_ROOT, "plan", "-input=false", "-detailed-exitcode", env=env
        )
        logs.append(result.stdout + result.stderr)
        assert result.returncode == 0, printed(result)
        logs.append(
            terraform_check(
                VARIABLES_ROOT, "apply", "-input=false", "-auto-approve", env=env
            )
        )
        assert "Resources: 0 added, 0 changed, 0 destroyed." in logs[-1]
        assert len(registration_server.requests) == 1

        # The leaks. Neither value in anything Terraform printed, the outputs included.
        for value in [token, external_id]:
            for log in logs:
                assert value not in log
            assert value not in raw_outputs
        # In Terraform's debug log, nothing holds the token. The ExternalId shows in the role's trust policy, as it
        # does when it comes from a parameter: where the AWS provider logs its calls, and in an entry of Terraform's
        # own, which names no reader, a warning on the role's plan that quotes the policy.
        assert debug_log_readers(debug_log, token) == []
        readers = {reader[:2] for reader in debug_log_readers(debug_log, external_id)}
        assert ("resource", "aws_iam_role") in readers
        assert readers <= {("resource", "aws_iam_role"), ("", "")}
        # The token in no state file and in no part of the saved plan. The ExternalId is in both: in the trust
        # policy, as the charter accepts, and in the saved plan as the variable's value too.
        assert token not in state_text(VARIABLES_ROOT)
        assert holders_in_state(external_id) == {TRUST_POLICY_ADDRESS, ROLE_ADDRESS}
        # Not through terraform_check(), which logs what it prints: the plan's JSON holds the ExternalId.
        saved_plan = subprocess.run(
            ["terraform", "show", "-json", "tfplan"],
            cwd=VARIABLES_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert token not in saved_plan
        with zipfile.ZipFile(osp.join(VARIABLES_ROOT, "tfplan")) as archive:
            for name in archive.namelist():
                assert token.encode("utf-8") not in archive.read(name), name
        variables = json.loads(saved_plan)["variables"]
        assert variables["loopproof_external_ids"]["value"] == [external_id]
        assert "value" not in variables.get("loopproof_registration_token", {})
    finally:
        if not keep_after:
            terraform_check(
                VARIABLES_ROOT, "destroy", "-input=false", "-auto-approve", env=env
            )


def holders_in_state(value: str) -> Set[str]:
    """
    :param value: What to look for in the ``variables`` root's state.
    :return: The addresses of the resources and data sources whose attributes hold it.
    """
    with open(osp.join(VARIABLES_ROOT, STATE_FILES[0]), encoding="utf-8") as fp:
        state: Dict[str, Any] = json.load(fp)
    return {
        resource_address(resource)
        for resource in state["resources"]
        for instance in resource["instances"]
        if value in json.dumps(instance["attributes"])
    }
