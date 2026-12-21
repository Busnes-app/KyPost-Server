#!/usr/bin/env bash
# Starts the disposable S3-compatible fixture (MinIO, the fork and digest ky-kubernetes' backup
# kit pins) on loopback, creates a versioned bucket, as hosted cells require, and an unversioned
# one the start probe must refuse, and exports KY_TEST_S3_* for later CI steps. Its credentials
# are not real.
set -euo pipefail
base=http://127.0.0.1:9000
user=kypost-ci pass=kypost-ci-secret-not-a-real-credential
auth=(--max-time 10 --aws-sigv4 aws:amz:us-east-1:s3 --user "$user:$pass")
# Docker Hub refuses GitHub-hosted runners intermittently: pull through Google's mirror
# (digest-pinned, same bytes as pgsty/minio on Docker Hub), retrying once after a pause.
image=mirror.gcr.io/pgsty/minio@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372
docker pull -q "$image" >/dev/null || { sleep 20; docker pull -q "$image" >/dev/null; }
docker run -d --name kypost-s3 -p 127.0.0.1:9000:9000 -e MINIO_ROOT_USER="$user" -e MINIO_ROOT_PASSWORD="$pass" \
  "$image" server /data >/dev/null
# In the pinned fork, /live and /ready can succeed before bucket metadata and IAM initialize.
if ! curl -fsS --connect-timeout 1 --max-time 2 --retry 60 --retry-all-errors --retry-delay 1 --retry-max-time 60 \
  -o /dev/null "$base/minio/health/cluster"; then
  printf 'MinIO did not become writable within the startup window.\n' >&2
  docker logs kypost-s3 >&2
  exit 1
fi
for bucket in kypost-ci kypost-ci-plain; do
  printf 'Creating S3 fixture bucket %s\n' "$bucket"
  curl -fsS -o /dev/null -X PUT "${auth[@]}" "$base/$bucket"
done
printf 'Enabling S3 fixture versioning\n'
curl -fsS -o /dev/null -X PUT "${auth[@]}" "$base/kypost-ci?versioning" \
  --data '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
printf 'Checking S3 fixture versioning\n'
if ! curl -fsS "${auth[@]}" "$base/kypost-ci?versioning" | grep -q '<Status>Enabled</Status>'; then
  printf 'MinIO did not report Enabled versioning.\n' >&2
  docker logs kypost-s3 >&2
  exit 1
fi
{
  echo KY_TEST_S3_ENDPOINT=$base
  echo KY_TEST_S3_BUCKET=kypost-ci
  echo KY_TEST_S3_PLAIN_BUCKET=kypost-ci-plain
  echo KY_TEST_S3_ACCESS_KEY=$user
  echo KY_TEST_S3_SECRET_KEY=$pass
} >> "${GITHUB_ENV:?}"
