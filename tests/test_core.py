import pytest
from botocore.exceptions import ClientError

from aws_scanner import __main__ as cli
from aws_scanner.connection import AwsConnection
from aws_scanner.finding import Finding
from aws_scanner.runner import run_checks


def make_finding(severity):
    return Finding("TEST-1", severity, "test-resource", "Something is wrong", "Fix it")


def low_check(aws):
    return [make_finding("low")]


def critical_check(aws):
    return [make_finding("critical")]


def denied_check(aws):
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no access"}}, "ListBuckets")


def test_unknown_severity_is_rejected():
    with pytest.raises(ValueError):
        make_finding("very bad")


def test_reading_is_allowed(aws):
    connection = AwsConnection("eu-central-1")

    assert connection.client("s3").list_buckets()["Buckets"] == []


def test_writing_is_blocked(aws):
    connection = AwsConnection("eu-central-1")

    with pytest.raises(PermissionError):
        connection.client("iam").create_user(UserName="new-user")

    assert aws.client("iam").list_users()["Users"] == []


def test_real_keys_are_not_sent_to_custom_address(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "my-real-key")
    connection = AwsConnection("eu-central-1", "http://127.0.0.1:5000")

    assert connection.session.get_credentials().access_key == "testing"


def test_serious_findings_go_first(aws):
    findings, errors = run_checks(aws, [low_check, critical_check])

    assert [finding.severity for finding in findings] == ["critical", "low"]
    assert errors == []


def test_failed_check_does_not_stop_others(aws):
    findings, errors = run_checks(aws, [denied_check, low_check])

    assert len(findings) == 1
    assert "denied_check" in errors[0]


def test_command_prints_findings(aws, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CHECKS", [critical_check])

    assert cli.main([]) == 0

    output = capsys.readouterr().out
    assert "[CRITICAL] TEST-1 test-resource" in output
    assert "findings: 1" in output


def test_failed_check_changes_exit_code(aws, monkeypatch):
    monkeypatch.setattr(cli, "CHECKS", [denied_check])

    assert cli.main([]) == 2
