from botocore.exceptions import ClientError

from aws_scanner.finding import Finding

BLOCK_SETTINGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
]
PUBLIC_GROUPS = [
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
]


def get_or_none(method, missing_code, **params):
    # AWS answers with an error when a setting does not exist
    try:
        return method(**params)
    except ClientError as error:
        if error.response["Error"]["Code"] == missing_code:
            return None
        raise


def bucket_names(s3):
    return [bucket["Name"] for bucket in s3.list_buckets()["Buckets"]]


def read_block(client, **params):
    answer = get_or_none(
        client.get_public_access_block, "NoSuchPublicAccessBlockConfiguration", **params
    )
    return answer["PublicAccessBlockConfiguration"] if answer else {}


def account_block(aws):
    account = aws.client("sts").get_caller_identity()["Account"]
    return read_block(aws.client("s3control"), AccountId=account)


def active_block(s3, bucket, account):
    # a setting works if it is on for the bucket or for the whole account
    own = read_block(s3, Bucket=bucket)
    return {name: own.get(name, False) or account.get(name, False) for name in BLOCK_SETTINGS}


def has_public_policy(s3, bucket):
    answer = get_or_none(s3.get_bucket_policy_status, "NoSuchBucketPolicy", Bucket=bucket)
    return answer is not None and answer["PolicyStatus"]["IsPublic"]


def has_public_acl(s3, bucket):
    grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
    return any(grant["Grantee"].get("URI") in PUBLIC_GROUPS for grant in grants)


def public_bucket(aws):
    s3 = aws.client("s3")
    account = account_block(aws)
    findings = []
    for bucket in bucket_names(s3):
        block = active_block(s3, bucket, account)
        by_policy = has_public_policy(s3, bucket) and not block["RestrictPublicBuckets"]
        by_acl = has_public_acl(s3, bucket) and not block["IgnorePublicAcls"]
        if by_policy or by_acl:
            findings.append(
                Finding(
                    check_id="S3-1",
                    severity="critical",
                    resource=bucket,
                    description="The bucket is public, people outside the account can access it.",
                    fix="Turn on Block Public Access, then remove the public policy or ACL.",
                )
            )
    return findings


def public_access_block_off(aws):
    s3 = aws.client("s3")
    account = account_block(aws)
    findings = []
    for bucket in bucket_names(s3):
        block = active_block(s3, bucket, account)
        disabled = [name for name in BLOCK_SETTINGS if not block[name]]
        if disabled:
            findings.append(
                Finding(
                    check_id="S3-2",
                    severity="medium",
                    resource=bucket,
                    description="Block Public Access is not fully on, one wrong policy or ACL "
                    f"can make the bucket public. Disabled: {', '.join(disabled)}.",
                    fix="Turn on all four Block Public Access settings.",
                )
            )
    return findings


def no_encryption(aws):
    s3 = aws.client("s3")
    findings = []
    for bucket in bucket_names(s3):
        encryption = get_or_none(
            s3.get_bucket_encryption,
            "ServerSideEncryptionConfigurationNotFoundError",
            Bucket=bucket,
        )
        if encryption is None:
            findings.append(
                Finding(
                    check_id="S3-3",
                    severity="medium",
                    resource=bucket,
                    description="Default encryption is not set, files can be stored unencrypted.",
                    fix="Set default encryption to SSE-S3 or SSE-KMS.",
                )
            )
    return findings


def no_versioning(aws):
    s3 = aws.client("s3")
    findings = []
    for bucket in bucket_names(s3):
        if s3.get_bucket_versioning(Bucket=bucket).get("Status") != "Enabled":
            findings.append(
                Finding(
                    check_id="S3-4",
                    severity="low",
                    resource=bucket,
                    description="Versioning is off, deleted or overwritten files are lost.",
                    fix="Turn on versioning for the bucket.",
                )
            )
    return findings
