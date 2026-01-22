
import boto3
from botocore.exceptions import ClientError
import json

def get_s3_client():
    return boto3.client('s3')

def upload_encrypted_blob(bucket_name: str, object_key: str, metadata: dict, body_bytes: bytes):
    s3 = get_s3_client()
    try:
        s3.put_object(Bucket=bucket_name, Key=object_key, Body=body_bytes, Metadata=metadata)
        return True
    except ClientError as e:
        print('S3 upload error:', e)
        return False

def download_object(bucket_name: str, object_key: str) -> dict:
    s3 = get_s3_client()
    try:
        resp = s3.get_object(Bucket=bucket_name, Key=object_key)
        body = resp['Body'].read()
        metadata = resp.get('Metadata', {})
        return {'body': body, 'metadata': metadata}
    except ClientError as e:
        print('S3 download error:', e)
        return None
