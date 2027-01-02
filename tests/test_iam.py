import json
from datetime import UTC, datetime, timedelta

import pytest

from aws_scanner.checks import iam as checks
from scripts.seed_account import create_policies, create_users

ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}


@pytest.fixture
def iam(aws):
    return aws.client("iam")


def resources(findings):
    return [finding.resource for finding in findings]


def days_later(days):
    return datetime.now(UTC) + timedelta(days=days, minutes=1)


def test_user_with_password_and_no_mfa_is_found(aws, iam):
    create_users(iam)

    assert resources(checks.user_without_mfa(aws)) == ["user-without-mfa"]


def test_user_without_password_does_not_need_mfa(aws, iam):
    iam.create_user(UserName="backup-script")

    assert checks.user_without_mfa(aws) == []


def test_old_key_is_found_and_new_is_not(aws, iam):
    iam.create_user(UserName="anna")
    key_id = iam.create_access_key(UserName="anna")["AccessKey"]["AccessKeyId"]

    assert checks.old_access_key(aws, now=days_later(90)) == []
    assert resources(checks.old_access_key(aws, now=days_later(91))) == [f"anna/{key_id}"]


def test_old_inactive_key_is_ignored(aws, iam):
    iam.create_user(UserName="anna")
    key_id = iam.create_access_key(UserName="anna")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="anna", AccessKeyId=key_id, Status="Inactive")

    assert checks.old_access_key(aws, now=days_later(200)) == []


def test_only_admin_policy_is_found(aws, iam):
    create_policies(iam)

    assert resources(checks.admin_policy(aws)) == ["everything-allowed"]


def test_inline_admin_policies_are_found(aws, iam):
    document = json.dumps({"Version": "2012-10-17", "Statement": ADMIN})
    iam.create_user(UserName="anna")
    iam.put_user_policy(UserName="anna", PolicyName="all", PolicyDocument=document)
    iam.create_group(GroupName="devs")
    iam.put_group_policy(GroupName="devs", PolicyName="all", PolicyDocument=document)
    iam.create_role(RoleName="app", AssumeRolePolicyDocument=document)
    iam.put_role_policy(RoleName="app", PolicyName="all", PolicyDocument=document)

    assert sorted(resources(checks.admin_policy(aws))) == ["anna/all", "app/all", "devs/all"]


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        (ADMIN, True),
        ([{"Effect": "Allow", "Action": ["s3:*", "*:*"], "Resource": ["*"]}], True),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
        ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::my-bucket"}, False),
    ],
)
def test_allows_everything(statement, expected):
    assert checks.allows_everything({"Statement": statement}) is expected


def test_missing_password_policy_is_found(aws):
    assert len(checks.weak_password_policy(aws)) == 1


def test_short_passwords_are_found(aws, iam):
    iam.update_account_password_policy(MinimumPasswordLength=8, PasswordReusePrevention=24)

    findings = checks.weak_password_policy(aws)

    assert "shorter than 14" in findings[0].description
    assert "used again" not in findings[0].description


def test_strong_password_policy_is_not_reported(aws, iam):
    iam.update_account_password_policy(MinimumPasswordLength=14, PasswordReusePrevention=24)

    assert checks.weak_password_policy(aws) == []
