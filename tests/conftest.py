import boto3
import pytest
from moto import mock_aws


@pytest.fixture
def aws(monkeypatch):
    # fake keys, so tests can never use a real account
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-central-1")
    with mock_aws():
        yield boto3.Session()
