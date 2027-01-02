from aws_scanner.checks import iam, s3

CHECKS = [
    s3.public_bucket,
    s3.public_access_block_off,
    s3.no_encryption,
    s3.no_versioning,
    iam.user_without_mfa,
    iam.old_access_key,
    iam.admin_policy,
    iam.weak_password_policy,
]
