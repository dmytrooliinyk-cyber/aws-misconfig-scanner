import pytest

from scripts.seed_account import (
    check_endpoint,
    create_buckets,
    create_security_groups,
    create_users,
)


@pytest.mark.parametrize("url", ["http://localhost:5000", "http://127.0.0.1:5000"])
def test_local_address_is_allowed(url):
    check_endpoint(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://s3.eu-central-1.amazonaws.com",
        "http://localhost.example.com:5000",
        "http://localhost@example.com",
        "localhost:5000",
    ],
)
def test_other_address_stops_the_script(url):
    with pytest.raises(SystemExit):
        check_endpoint(url)


def test_only_one_bucket_is_public(aws):
    s3 = aws.client("s3")
    create_buckets(s3)

    bad = s3.get_public_access_block(Bucket="company-public-files")
    good = s3.get_public_access_block(Bucket="company-private-files")

    assert not any(bad["PublicAccessBlockConfiguration"].values())
    assert all(good["PublicAccessBlockConfiguration"].values())


def test_only_one_user_has_mfa(aws):
    iam = aws.client("iam")
    create_users(iam)

    assert iam.list_mfa_devices(UserName="user-without-mfa")["MFADevices"] == []
    assert len(iam.list_mfa_devices(UserName="user-with-mfa")["MFADevices"]) == 1


def test_only_one_group_is_open_to_world(aws):
    ec2 = aws.client("ec2")
    create_security_groups(ec2)

    open_groups = []
    for group in ec2.describe_security_groups()["SecurityGroups"]:
        for rule in group["IpPermissions"]:
            if {"CidrIp": "0.0.0.0/0"} in rule["IpRanges"]:
                open_groups.append(group["GroupName"])

    assert open_groups == ["ssh-open-to-world"]
