"""
The upgrade from the previous release, as a tenant takes it: the connector installed at that release from
the registry, with accept rules of every shape it takes, then the module's version changed and applied, and
nothing else. One test, so that the steps run in order.
"""

import json
import os
import subprocess
from os import path as osp
from textwrap import dedent
from typing import Any, Dict, List, Set

import pytest

from tests.conftest import (
    ACCEPT_RULES_PATH,
    CONNECTOR_POLICIES,
    DEFAULT_TENANT_SETTINGS_JSON,
    EXCEPTION_RULE,
    ROLE_ADDRESS,
    RULE_NAME,
    STANDARD_PARAMETER_LIMIT,
    TENANT_SETTINGS_PARAMETER,
    TEST_ENVIRONMENT,
    THREAT_KIND,
    THREAT_RULE,
    UPGRADE_ROOT,
    VULN_CVE_RULE,
    VULN_CVES_IN_PACKAGE_RULE,
    VULN_CVES_IN_VERSION_RULE,
    VULN_KIND,
    VULN_PACKAGE_RULE,
    accept_rules_by_path,
    connector_applied,
    finding_event,
    forwarded,
    forwarding_pattern_document,
    new_external_id,
    new_registration_token,
    published_rule,
    rule_of_length,
    terraform,
    terraform_check,
    terraform_json,
    write_terraform_tf,
    write_tfvars,
)

# The release tenants run before this one.
UPGRADE_FROM_VERSION = "1.5.0"
REGISTRY_SOURCE = "registry.infrahouse.com/infrahouse/loopproof-connector/aws"
# Terraform merges an override file's module block into the root's, so this one swaps the root's source,
# this checkout, for the release on the registry.
OVERRIDE_FILE = osp.join(UPGRADE_ROOT, "main_override.tf")
FORWARDER_ROLE_NAME = f"loopproof-{TEST_ENVIRONMENT}-forwarder"
# All the upgrade may create: the connector role's read of GuardDuty's findings (IH-239). 1.5.0 already has the
# tenant's settings.
ADDED: Set[str] = {
    "module.connector.aws_iam_role_policy.connector_guardduty_findings",
}
# What the plan updates in place, and which of their attributes: nothing, an accept rule's parameter included.
# The connector role is checked apart: see ROLE_UPDATED.
UPDATED: Dict[str, List[str]] = {}
# What the plan changes of the connector role: its description, which names GuardDuty's findings, and at a
# release its module_version tag. Never its trust policy, which holds the ExternalId.
ROLE_UPDATED: List[str] = ["description"]
# Accept rules of every shape the previous release takes, as test_accept_rules.py has them: the exception's
# finding type holds a character jsonencode escapes, and the long rule characters SSM counts twice or on their
# own. LoopProof numbers a rule's versions by its bytes, so this checkout must publish the same bytes for each.
THREAT_RULES = [THREAT_RULE, EXCEPTION_RULE]
VULN_RULES = [
    VULN_CVE_RULE,
    VULN_PACKAGE_RULE,
    VULN_CVES_IN_PACKAGE_RULE,
    VULN_CVES_IN_VERSION_RULE,
    rule_of_length(STANDARD_PARAMETER_LIMIT, tail="q\u0301\U0001f600"),
]


def pin_previous_release() -> None:
    """Make the upgrade root's module the previous release, from the registry."""
    with open(OVERRIDE_FILE, "w", encoding="utf-8") as fp:
        fp.write(dedent(f"""\
            module "connector" {{
              source  = "{REGISTRY_SOURCE}"
              version = "{UPGRADE_FROM_VERSION}"
            }}
            """))


def planned_changes(root: str) -> Dict[str, Dict[str, Any]]:
    """
    Read a saved plan's changes. Not through :func:`terraform`, which logs what it prints: the plan's
    JSON holds the ExternalId, in the trust policy.

    :param root: A root module with a saved plan in ``tfplan``.
    :return: Each change by resource address, but those that change nothing.
    """
    result = subprocess.run(
        ["terraform", "show", "-json", "tfplan"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return {
        resource["address"]: resource["change"]
        for resource in json.loads(result.stdout).get("resource_changes", [])
        if resource["change"]["actions"] not in (["no-op"], ["read"])
    }


def changed_keys(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """
    :param before: A mapping, such as a resource's attributes before a change.
    :param after: The same mapping after it.
    :return: The keys whose values differ, sorted.
    """
    return sorted(
        key for key in set(before) | set(after) if before.get(key) != after.get(key)
    )


@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_upgrade_from_previous_release(
    aws_provider_version,
    aws_region,
    test_role_arn,
    keep_after,
    ssm_client,
    iam_client,
    events_client,
    registration_server,
):
    """
    Changing the version creates the connector role's policy guardduty-findings, and changes the role's
    description in place, and at a release its module_version tag, and nothing else: not the role's trust
    policy. Each accept rule's parameter and the tenant's settings' keep their bytes and their version, nothing
    is replaced, the forwarding rule and the forwarder role's trust policy stay as they were, the connector
    doesn't register again, and the next plan is empty.
    """
    write_terraform_tf(UPGRADE_ROOT, aws_provider_version)
    write_tfvars(
        UPGRADE_ROOT,
        {
            "region": aws_region,
            "role_arn": test_role_arn,
            "environment": TEST_ENVIRONMENT,
            "registration_url": registration_server.url,
            "threat_accept_rules": THREAT_RULES,
            "vulnerability_accept_rules": VULN_RULES,
        },
    )
    pin_previous_release()
    try:
        with connector_applied(
            UPGRADE_ROOT,
            ssm_client,
            [new_external_id()],
            new_registration_token(),
            destroy_after=not keep_after,
        ) as (outputs, _):
            role_name = outputs["role_name"]
            role = iam_client.get_role(RoleName=role_name)["Role"]
            tags = {tag["Key"]: tag["Value"] for tag in role["Tags"]}
            assert tags["module_version"] == UPGRADE_FROM_VERSION
            assert len(registration_server.requests) == 1
            # The sample is a GuardDuty finding, which the previous release forwards at every severity too.
            assert forwarded(events_client, finding_event("Low"))
            forwarder_trust = iam_client.get_role(RoleName=FORWARDER_ROLE_NAME)["Role"][
                "AssumeRolePolicyDocument"
            ]
            # What the previous release published, the bytes published_rule() gives, each at its version 1.
            rules_before = accept_rules_by_path(ssm_client)
            assert {
                name: parameter["Value"] for name, parameter in rules_before.items()
            } == {
                f"{ACCEPT_RULES_PATH}/{rule['id']}": terraform_json(
                    published_rule(rule, kind)
                )
                for rules, kind in [
                    (THREAT_RULES, THREAT_KIND),
                    (VULN_RULES, VULN_KIND),
                ]
                for rule in rules
            }
            assert {parameter["Version"] for parameter in rules_before.values()} == {1}
            # The previous release publishes LoopProof's defaults for a tenant that sets no setting.
            settings_before = ssm_client.get_parameter(Name=TENANT_SETTINGS_PARAMETER)[
                "Parameter"
            ]
            assert settings_before["Value"] == DEFAULT_TENANT_SETTINGS_JSON

            os.remove(OVERRIDE_FILE)
            terraform_check(UPGRADE_ROOT, "init", "-input=false")
            terraform_check(UPGRADE_ROOT, "plan", "-input=false", "-out=tfplan")
            changes = planned_changes(UPGRADE_ROOT)

            # No delete, so no replacement, and nothing created but ADDED.
            assert {
                address: change["actions"]
                for address, change in changes.items()
                if change["actions"] not in (["create"], ["update"])
            } == {}
            assert {
                address
                for address, change in changes.items()
                if change["actions"] == ["create"]
            } == ADDED
            updated = {
                address: change
                for address, change in changes.items()
                if change["actions"] == ["update"]
            }
            # The messages name addresses and attribute names only: the role's before and after hold the
            # ExternalId.
            assert set(updated) - {ROLE_ADDRESS} == set(UPDATED), sorted(updated)
            for address, attributes in UPDATED.items():
                # An attribute unknown until the apply is missing from "after", so it counts as changed.
                changed = changed_keys(
                    updated[address]["before"], updated[address]["after"]
                )
                assert changed == attributes, address
            # The role's ROLE_UPDATED attributes, at a release its module_version tag, and nothing else of the
            # role: its trust policy above all.
            role_changed = (
                changed_keys(
                    updated[ROLE_ADDRESS]["before"], updated[ROLE_ADDRESS]["after"]
                )
                if ROLE_ADDRESS in updated
                else []
            )
            assert "assume_role_policy" not in role_changed
            assert set(role_changed) - {"tags", "tags_all"} == set(
                ROLE_UPDATED
            ), role_changed
            for tags in ["tags", "tags_all"]:
                if tags in role_changed:
                    assert set(
                        changed_keys(
                            updated[ROLE_ADDRESS]["before"][tags],
                            updated[ROLE_ADDRESS]["after"][tags],
                        )
                    ) <= {"module_version"}

            terraform_check(UPGRADE_ROOT, "apply", "-input=false", "tfplan")
            assert len(registration_server.requests) == 1
            assert json.loads(
                events_client.describe_rule(Name=RULE_NAME)["EventPattern"]
            ) == forwarding_pattern_document([])
            assert forwarded(events_client, finding_event("Low"))
            assert (
                iam_client.get_role(RoleName=FORWARDER_ROLE_NAME)["Role"][
                    "AssumeRolePolicyDocument"
                ]
                == forwarder_trust
            )
            assert (
                sorted(iam_client.list_role_policies(RoleName=role_name)["PolicyNames"])
                == CONNECTOR_POLICIES
            )
            # The same values at the same versions, last modified when the previous release wrote them.
            assert accept_rules_by_path(ssm_client) == rules_before
            assert (
                ssm_client.get_parameter(Name=TENANT_SETTINGS_PARAMETER)["Parameter"]
                == settings_before
            )
            result = terraform(
                UPGRADE_ROOT, "plan", "-input=false", "-detailed-exitcode"
            )
            assert result.returncode == 0, "the plan after the upgrade isn't empty"
    finally:
        if osp.exists(OVERRIDE_FILE):
            os.remove(OVERRIDE_FILE)
