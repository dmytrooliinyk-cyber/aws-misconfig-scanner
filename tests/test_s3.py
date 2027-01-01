import pytest
from botocore.exceptions import ClientError

from aws_scanner.checks import s3 as checks
from scripts.seed_account import create_buckets

BAD = "company-public-files"
GOOD = "company-private-files"
ALL_ON = {name: True for name in checks.BLOCK_SETTINGS}


@pytest.fixture
def s3(aws):
    client = aws.client("s3")
    create_buckets(client)
    return client


@pytest.mark.parametrize(
    "check",
    [
        checks.public_bucket,
        checks.public_access_block_off,
        checks.no_encryption,
        checks.no_versioning,
    ],
)
def test_bad_bucket_is_found_and_good_is_not(aws, s3, check):
    resources = [finding.resource for finding in check(aws)]

    assert BAD in resources
    assert GOOD not in resources


def test_bucket_with_public_acl_is_found(aws, s3):
    s3.delete_bucket_policy(Bucket=BAD)
    assert checks.public_bucket(aws) == []

    s3.put_bucket_acl(Bucket=BAD, ACL="public-read")

    assert [finding.resource for finding in checks.public_bucket(aws)] == [BAD]


def test_public_policy_is_harmless_when_bucket_block_is_on(aws, s3):
    s3.put_public_access_block(Bucket=BAD, PublicAccessBlockConfiguration=ALL_ON)

    assert checks.public_bucket(aws) == []


def test_account_block_protects_all_buckets(aws, s3):
    aws.client("s3control").put_public_access_block(
        AccountId="123456789012", PublicAccessBlockConfiguration=ALL_ON
    )

    assert checks.public_bucket(aws) == []
    assert checks.public_access_block_off(aws) == []


def test_one_disabled_setting_is_reported(aws, s3):
    settings = ALL_ON | {"BlockPublicPolicy": False}
    s3.put_public_access_block(Bucket=GOOD, PublicAccessBlockConfiguration=settings)

    finding = next(f for f in checks.public_access_block_off(aws) if f.resource == GOOD)

    assert "Disabled: BlockPublicPolicy." in finding.description


def test_suspended_versioning_is_found(aws, s3):
    s3.put_bucket_versioning(Bucket=GOOD, VersioningConfiguration={"Status": "Suspended"})

    assert GOOD in [finding.resource for finding in checks.no_versioning(aws)]


def test_access_denied_is_not_hidden():
    def denied():
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": ""}}, "GetBucketPolicy")

    with pytest.raises(ClientError):
        checks.get_or_none(denied, "NoSuchBucketPolicy")
