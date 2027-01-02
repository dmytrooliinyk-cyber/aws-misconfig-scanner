from botocore.exceptions import ClientError


def get_or_none(method, missing_code, **params):
    # AWS answers with an error when a setting does not exist
    try:
        return method(**params)
    except ClientError as error:
        if error.response["Error"]["Code"] == missing_code:
            return None
        raise
