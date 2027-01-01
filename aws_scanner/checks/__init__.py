from aws_scanner.checks import s3

CHECKS = [
    s3.public_bucket,
    s3.public_access_block_off,
    s3.no_encryption,
    s3.no_versioning,
]
