"""
What happens after an install from variables. A rotation: the tenant sets two ExternalIds, then the new one, and
applies after each, and the connector doesn't register again. Then a replaced role, which registers again with the
token the runner still holds, and a token LoopProof refuses, with its replacement. One test, so that the steps run
in order.

Whether STS honors each step of a rotation is test_rotation.py's, with the values in a parameter: the trust policy
is built from the same local either way, so here the policy itself is checked.
"""

import re
from typing import List

import pytest

from tests.conftest import (
    NEW_TOKEN_AFTER_PROOF,
    NEW_TOKEN_BEFORE_PROOF,
    REGISTRATION_ADDRESS,
    ROLE_ADDRESS,
    TEST_ENVIRONMENT,
    VARIABLES_ROOT,
    ConnectorRole,
    TenantRunner,
    new_external_id,
    new_registration_token,
    printed,
    terraform,
    terraform_check,
    wait_for,
    write_terraform_tf,
    write_tfvars,
)


@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_rotation_then_registrations(
    aws_provider_version,
    aws_region,
    test_role_arn,
    keep_after,
    registration_server,
    iam_client,
):
    """The trust policy holds [old], [old, new], then [new]; only a replaced or refused registration calls again."""
    old = new_external_id()
    new = new_external_id()
    token = new_registration_token()
    renewed = new_registration_token()
    runner = TenantRunner([old], token)
    role = ConnectorRole(iam_client)
    logs = []

    def apply_with(external_ids: List[str], *args: str) -> str:
        """Set the runner's ExternalIds, apply with the token it holds, and check the trust policy."""
        runner.external_ids = external_ids
        logs.append(
            terraform_check(
                VARIABLES_ROOT,
                "apply",
                "-input=false",
                "-auto-approve",
                *args,
                env=runner.env,
            )
        )
        # IAM may answer with the previous policy for a moment.
        wait_for(
            lambda: role.trusted_external_ids == sorted(external_ids),
            f"the trust policy holds the {len(external_ids)} ExternalIds",
        )
        return logs[-1]

    write_terraform_tf(VARIABLES_ROOT, aws_provider_version)
    write_tfvars(
        VARIABLES_ROOT,
        {
            "region": aws_region,
            "role_arn": test_role_arn,
            "environment": TEST_ENVIRONMENT,
            "registration_url": registration_server.url,
        },
    )
    try:
        terraform_check(VARIABLES_ROOT, "init", "-input=false")
        # The install, in one apply.
        apply_with([old])
        assert len(registration_server.requests) == 1

        # The rotation: the trust policy changes in place, and nothing registers.
        for external_ids in [[old, new], [new]]:
            log = apply_with(external_ids)
            assert "Resources: 0 added, 1 changed, 0 destroyed." in log
            assert re.search(r"assume_role_policy\s+=\s+\(sensitive value\)", log)
            assert len(registration_server.requests) == 1

        # A replaced role registers again, with the token the runner kept.
        apply_with([new], f"-replace={ROLE_ADDRESS}")
        assert len(registration_server.requests) == 2
        assert (
            registration_server.requests[1]["headers"]["Authorization"]
            == f"Bearer {token}"
        )

        # LoopProof refuses the token, such as one a newer token replaced: the error says where the new one goes,
        # which is no parameter.
        registration_server.answer(401)
        refused = terraform(
            VARIABLES_ROOT,
            "apply",
            "-input=false",
            "-auto-approve",
            f"-replace={REGISTRATION_ADDRESS}",
            env=runner.env,
        )
        logs.append(refused.stdout + refused.stderr)
        message = printed(refused)
        assert refused.returncode != 0
        assert len(registration_server.requests) == 3
        assert (
            "Get a new registration token in LoopProof and set the variable behind the connector's"
            " registration_token input to it, in your runner's secrets, then apply again."
            f" {NEW_TOKEN_BEFORE_PROOF} {NEW_TOKEN_AFTER_PROOF}" in message
        )
        assert "SSM" not in message

        # With the new token set, the next plain apply registers: the failed registration is tainted.
        registration_server.answer(200)
        runner.registration_token = renewed
        assert "is tainted, so must be replaced" in apply_with([new])
        assert len(registration_server.requests) == 4
        assert (
            registration_server.requests[3]["headers"]["Authorization"]
            == f"Bearer {renewed}"
        )

        for value in [old, new, token, renewed]:
            for log in logs:
                assert value not in log
    finally:
        if not keep_after:
            terraform_check(
                VARIABLES_ROOT,
                "destroy",
                "-input=false",
                "-auto-approve",
                env=runner.env,
            )
