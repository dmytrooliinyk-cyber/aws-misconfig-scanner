import re

import boto3

READ_ONLY = ("Describe", "Get", "List")


def block_writes(model, **kwargs):
    if not model.name.startswith(READ_ONLY):
        raise PermissionError(f"{model.name} is blocked, the scanner is read-only")


def remove_account_from_address(request, **kwargs):
    # boto3 asks 123456789012.127.0.0.1 for account settings, this address does not exist
    request.url = re.sub(r"//\d{12}\.", "//", request.url)


class AwsConnection:
    def __init__(self, region, endpoint_url=None):
        self.endpoint_url = endpoint_url
        if endpoint_url:
            # custom address means moto, so real keys are never sent there
            self.session = boto3.Session(
                aws_access_key_id="testing",
                aws_secret_access_key="testing",
                region_name=region,
            )
            self.session.events.register("before-sign.s3-control", remove_account_from_address)
        else:
            self.session = boto3.Session(region_name=region)
        self.session.events.register("before-parameter-build", block_writes)

    def client(self, service):
        return self.session.client(service, endpoint_url=self.endpoint_url)

    def account_id(self):
        return self.client("sts").get_caller_identity()["Account"]
