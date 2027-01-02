import json
import sys
import urllib.request
from urllib.parse import urlparse

import boto3

DEFAULT_ENDPOINT = "http://127.0.0.1:5000"
REGION = "eu-central-1"


def check_endpoint(url):
    host = urlparse(url).hostname
    if host not in ("localhost", "127.0.0.1"):
        sys.exit(f"Stopped: {url} is not localhost. This script only works with local moto.")


def reset_moto(url):
    # this address exists only in moto, real AWS does not have it
    request = urllib.request.Request(f"{url}/moto-api/reset", method="POST")
    try:
        urllib.request.urlopen(request, timeout=10)
    except OSError as error:
        sys.exit(f"Stopped: no moto server at {url} ({error})")


def create_buckets(s3):
    location = {"LocationConstraint": REGION}

    s3.create_bucket(Bucket="company-public-files", CreateBucketConfiguration=location)
    s3.put_public_access_block(
        Bucket="company-public-files",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    public_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::company-public-files/*",
            }
        ],
    }
    s3.put_bucket_policy(Bucket="company-public-files", Policy=json.dumps(public_policy))

    s3.create_bucket(Bucket="company-private-files", CreateBucketConfiguration=location)
    s3.put_public_access_block(
        Bucket="company-private-files",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_encryption(
        Bucket="company-private-files",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_versioning(
        Bucket="company-private-files",
        VersioningConfiguration={"Status": "Enabled"},
    )


def create_users(iam):
    for name in ("user-without-mfa", "user-with-mfa"):
        iam.create_user(UserName=name)
        iam.create_login_profile(UserName=name, Password="Fake-password-123")

    device = iam.create_virtual_mfa_device(VirtualMFADeviceName="user-with-mfa")
    iam.enable_mfa_device(
        UserName="user-with-mfa",
        SerialNumber=device["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )


def create_policies(iam):
    policies = [
        ("everything-allowed", "*", "*"),
        ("read-private-files", "s3:GetObject", "arn:aws:s3:::company-private-files/*"),
    ]
    for name, action, resource in policies:
        document = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
        }
        iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(document))


def create_security_groups(ec2):
    groups = [
        ("ssh-open-to-world", "0.0.0.0/0"),
        ("ssh-office-only", "203.0.113.10/32"),
    ]
    for name, cidr in groups:
        group = ec2.create_security_group(GroupName=name, Description=f"SSH from {cidr}")
        ec2.authorize_security_group_ingress(
            GroupId=group["GroupId"],
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": cidr}],
                }
            ],
        )


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ENDPOINT
    check_endpoint(url)
    reset_moto(url)

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name=REGION,
    )
    create_buckets(session.client("s3", endpoint_url=url))
    iam = session.client("iam", endpoint_url=url)
    create_users(iam)
    create_policies(iam)
    create_security_groups(session.client("ec2", endpoint_url=url))

    print(f"Test account is ready at {url}")
    print("Bad:")
    print("  company-public-files, user-without-mfa, everything-allowed, ssh-open-to-world")
    print("Good:")
    print("  company-private-files, user-with-mfa, read-private-files, ssh-office-only")


if __name__ == "__main__":
    main()
