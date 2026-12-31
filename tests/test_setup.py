def test_new_account_has_no_buckets(aws):
    s3 = aws.client("s3")

    assert s3.list_buckets()["Buckets"] == []


def test_created_bucket_is_visible(aws):
    s3 = aws.client("s3")
    s3.create_bucket(
        Bucket="my-test-bucket",
        CreateBucketConfiguration={"LocationConstraint": "eu-central-1"},
    )

    names = [bucket["Name"] for bucket in s3.list_buckets()["Buckets"]]

    assert names == ["my-test-bucket"]
