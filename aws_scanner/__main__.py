import argparse
import sys

from botocore.exceptions import BotoCoreError, ClientError

from aws_scanner.checks import CHECKS
from aws_scanner.connection import AwsConnection
from aws_scanner.runner import run_checks


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="aws_scanner",
        description="Find insecure settings in an AWS account. Read-only.",
    )
    parser.add_argument("--region", default="eu-central-1")
    parser.add_argument("--endpoint-url", help="moto address, for example http://127.0.0.1:5000")
    return parser.parse_args(argv)


def print_findings(findings):
    for finding in findings:
        print(f"[{finding.severity.upper()}] {finding.check_id} {finding.resource}")
        print(f"  Problem: {finding.description}")
        print(f"  Fix:     {finding.fix}")


def main(argv=None):
    args = parse_args(argv)
    aws = AwsConnection(args.region, args.endpoint_url)
    try:
        account = aws.account_id()
    except (BotoCoreError, ClientError) as error:
        print(f"Cannot connect to AWS: {error}", file=sys.stderr)
        return 2

    print(f"Account: {account}, region: {args.region}")
    findings, errors = run_checks(aws, CHECKS)
    print_findings(findings)
    print(f"Checks: {len(CHECKS)}, findings: {len(findings)}, errors: {len(errors)}")
    for error in errors:
        print(f"Check failed: {error}", file=sys.stderr)
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
