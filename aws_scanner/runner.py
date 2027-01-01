from botocore.exceptions import ClientError

from aws_scanner.finding import SEVERITIES


def run_checks(aws, checks):
    findings = []
    errors = []
    for check in checks:
        try:
            findings.extend(check(aws))
        except ClientError as error:
            # for example no permission: remember it and continue with other checks
            errors.append(f"{check.__name__}: {error}")

    findings.sort(key=lambda finding: SEVERITIES.index(finding.severity))
    return findings, errors
