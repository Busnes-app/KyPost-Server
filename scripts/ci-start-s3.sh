#!/usr/bin/env bash
# Starts the disposable S3-compatible fixture (MinIO, the fork and digest ky-kubernetes' backup
# kit pins) on loopback, creates a versioned bucket, as hosted cells require, and an unversioned
# one the start probe must refuse, and exports KY_TEST_S3_* for later CI steps. Its credentials
# are not real.
set -euo pipefail
base=http://127.0.0.1:9000
user=kypost-ci pass=kypost-ci-secret-not-a-real-credential
auth=(--aws-sigv4 aws:amz:us-east-1:s3 --user "$user:$pass")
docker run -d --name kypost-s3 -p 127.0.0.1:9000:9000 -e MINIO_ROOT_USER="$user" -e MINIO_ROOT_PASSWORD="$pass" \
  pgsty/minio@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372 server /data >/dev/null
for _ in $(seq 60); do
  curl -fsS -o /dev/null "$base/minio/health/live" 2>/dev/null && break
  sleep 1
done
# Create the buckets through the S3 API, and be ready only once versioning reads back Enabled.
for bucket in kypost-ci kypost-ci-plain; do
  curl -fsS -o /dev/null -X PUT "${auth[@]}" "$base/$bucket"
done
curl -fsS -o /dev/null -X PUT "${auth[@]}" "$base/kypost-ci?versioning" \
  --data '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
if ! curl -fsS "${auth[@]}" "$base/kypost-ci?versioning" | grep -q '<Status>Enabled</Status>'; then
  docker logs kypost-s3
  exit 1
fi
{
  echo KY_TEST_S3_ENDPOINT=$base
  echo KY_TEST_S3_BUCKET=kypost-ci
  echo KY_TEST_S3_PLAIN_BUCKET=kypost-ci-plain
  echo KY_TEST_S3_ACCESS_KEY=$user
  echo KY_TEST_S3_SECRET_KEY=$pass
} >> "${GITHUB_ENV:?}"
