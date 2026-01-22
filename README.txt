
Cybersec Project - Demo
-----------------------
This demo shows how to upload an encrypted image to AWS S3 and retrieve & decrypt it in a Flask app.

Requirements:
- Python 3.8+
- Install with: pip install -r requirements.txt
- You must configure AWS credentials in environment or via AWS CLI (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, region)

Files added:
- app.py : Flask webapp with upload & retrieve forms
- modules/crypto.py : AES-GCM encrypt/decrypt helpers
- modules/s3_helper.py : simple boto3 wrappers for upload/download
- modules/detector.py and modules/indexing.py remain from earlier
- requirements.txt

How to run locally (example):
1) Set AWS credentials and create an S3 bucket.
2) pip install -r requirements.txt
3) python app.py
4) Open http://localhost:5000 in browser. Upload image, specify bucket and object key and encryption password.
5) Click retrieve to download decrypted image.
