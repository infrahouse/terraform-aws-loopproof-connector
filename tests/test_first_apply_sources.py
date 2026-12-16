"""
A new root with Part 1 that also sets both values from variables. Its first plan can't refuse that, as
test_validation.py's plans do: Terraform doesn't know the ARNs of Part 1's parameters until it creates them, so it
can't tell that they aren't null. The apply refuses it instead, before it creates the connector role or registers
anything, and from then on so does the plan. One test, so that the steps run in order.
"""

import pytest

from tests.conftest import (
    CONNECTOR_ROOT,
    TEST_ENVIRONMENT,
    connector_tfvars,
    new_external_id,
    new_registration_token,
    printed,
    terraform,
    terraform_check,
    tf_var_env,
    write_terraform_tf,
    write_tfvars,
)

BOTH_SET = [
    "external_ids_parameter_arn and external_ids are both set.",
    "registration_token_parameter_arn and registration_token are both set.",
]


@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_both_sources_on_a_first_apply(
    aws_provider_version,
    aws_region,
    test_role_arn,
    keep_after,
    registration_server,
    iam_client,
):
    """Both sources set on a new root stop the first apply, with the plan's messages, and then every plan."""
    external_id = new_external_id()
    token = new_registration_token()
    env = tf_var_env(external_ids=[external_id], registration_token=token)
    write_terraform_tf(CONNECTOR_ROOT, aws_provider_version)
    write_tfvars(
        CONNECTOR_ROOT,
        connector_tfvars(aws_region, test_role_arn, registration_server.url),
    )

    try:
        terraform_check(CONNECTOR_ROOT, "init", "-input=false")
        results = [
            terraform(
                CONNECTOR_ROOT, "apply", "-input=false", "-auto-approve", env=env
            ),
            terraform(CONNECTOR_ROOT, "plan", "-input=false", env=env),
        ]
        for result in results:
            assert result.returncode != 0
            for message in BOTH_SET:
                assert message in printed(result)
            for value in [external_id, token]:
                assert value not in result.stdout + result.stderr
        assert registration_server.requests == []
        with pytest.raises(iam_client.exceptions.NoSuchEntityException):
            iam_client.get_role(RoleName=f"loopproof-{TEST_ENVIRONMENT}-connector")
    finally:
        if not keep_after:
            # With one source, Part 1's, whose parameters hold the placeholder: a destroy plans, so it would stop at
            # the ExternalIds' check if it refreshed.
            terraform_check(
                CONNECTOR_ROOT,
                "destroy",
                "-input=false",
                "-auto-approve",
                "-refresh=false",
            )
