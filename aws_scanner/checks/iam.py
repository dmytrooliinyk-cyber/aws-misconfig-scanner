from datetime import UTC, datetime

from aws_scanner.checks.common import get_or_none
from aws_scanner.finding import Finding

MAX_KEY_AGE_DAYS = 90
MIN_PASSWORD_LENGTH = 14
REMEMBERED_PASSWORDS = 24


def user_names(iam):
    names = []
    for page in iam.get_paginator("list_users").paginate():
        names.extend(user["UserName"] for user in page["Users"])
    return names


def user_without_mfa(aws):
    iam = aws.client("iam")
    findings = []
    for user in user_names(iam):
        password = get_or_none(iam.get_login_profile, "NoSuchEntity", UserName=user)
        devices = iam.list_mfa_devices(UserName=user)["MFADevices"]
        if password and not devices:
            findings.append(
                Finding(
                    check_id="IAM-1",
                    severity="high",
                    resource=user,
                    description="The user can log in to the console with only a password.",
                    fix="Turn on MFA for the user.",
                )
            )
    return findings


def old_access_key(aws, now=None):
    iam = aws.client("iam")
    now = now or datetime.now(UTC)
    findings = []
    for user in user_names(iam):
        for key in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
            age = (now - key["CreateDate"]).days
            if key["Status"] == "Active" and age > MAX_KEY_AGE_DAYS:
                findings.append(
                    Finding(
                        check_id="IAM-2",
                        severity="medium",
                        resource=f"{user}/{key['AccessKeyId']}",
                        description=f"The access key is {age} days old. "
                        "If it leaked, it still works.",
                        fix="Create a new key, switch to it, then delete the old one.",
                    )
                )
    return findings


def as_list(value):
    return value if isinstance(value, list) else [value]


def allows_everything(document):
    for statement in as_list(document["Statement"]):
        actions = as_list(statement.get("Action", []))
        resources = as_list(statement.get("Resource", []))
        if statement["Effect"] == "Allow" and "*" in resources:
            if "*" in actions or "*:*" in actions:
                return True
    return False


def all_policies(iam):
    # customer policies and inline policies, without the ones managed by AWS
    policies = []
    pages = iam.get_paginator("get_account_authorization_details").paginate(
        Filter=["User", "Group", "Role", "LocalManagedPolicy"]
    )
    for page in pages:
        for policy in page["Policies"]:
            # moto does not return PolicyName here, so take it from the ARN
            name = policy["Arn"].split("/")[-1]
            for version in policy["PolicyVersionList"]:
                if version["IsDefaultVersion"]:
                    policies.append((name, version["Document"]))
        for kind in ("User", "Group", "Role"):
            for owner in page[f"{kind}DetailList"]:
                for policy in owner.get(f"{kind}PolicyList", []):
                    name = f"{owner[f'{kind}Name']}/{policy['PolicyName']}"
                    policies.append((name, policy["PolicyDocument"]))
    return policies


def admin_policy(aws):
    findings = []
    for name, document in all_policies(aws.client("iam")):
        if allows_everything(document):
            findings.append(
                Finding(
                    check_id="IAM-3",
                    severity="high",
                    resource=name,
                    description="The policy allows every action on every resource.",
                    fix="List only the actions and resources that are really needed.",
                )
            )
    return findings


def weak_password_policy(aws):
    iam = aws.client("iam")
    answer = get_or_none(iam.get_account_password_policy, "NoSuchEntity")
    policy = answer["PasswordPolicy"] if answer else {}

    problems = []
    if not policy:
        problems.append("no custom policy is set")
    else:
        if policy["MinimumPasswordLength"] < MIN_PASSWORD_LENGTH:
            problems.append(f"passwords can be shorter than {MIN_PASSWORD_LENGTH} characters")
        if policy.get("PasswordReusePrevention", 0) < REMEMBERED_PASSWORDS:
            problems.append("old passwords can be used again too soon")
    if not problems:
        return []
    return [
        Finding(
            check_id="IAM-4",
            severity="medium",
            resource="account password policy",
            description=f"Password policy is weak: {', '.join(problems)}.",
            fix=f"Require at least {MIN_PASSWORD_LENGTH} characters and "
            f"remember the last {REMEMBERED_PASSWORDS} passwords.",
        )
    ]
