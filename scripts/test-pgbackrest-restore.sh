#!/usr/bin/env bash
# Runs TestHostedRestoreToMailAgain on a throwaway PostgreSQL 18 whose backup and restore are
# real pgBackRest ones: scripts/test-pgbackrest-restore.sh (needs Docker and Go; never point it
# at a server that matters). The test calls it again with "backup" and "restore".
set -euo pipefail
name=${KYPOST_PGBACKREST_CONTAINER:-kypost-pgbackrest-$$}
in_pg() { docker exec -u postgres "$name" "$@"; }
stop() { in_pg pg_ctl -s -w -m fast stop; }
start() { in_pg pg_ctl -s -w -l /tmp/pg.log start; }
case ${1:-} in
backup)
	in_pg pgbackrest --stanza=t --type=full backup
	;;
restore)
	stop
	# As the runbook does: back to the moment of the backup, then a new timeline.
	in_pg pgbackrest --stanza=t --delta --type=immediate --target-action=promote restore
	start
	timeout 60 docker exec -u postgres "$name" sh -c 'until [ "$(psql -Atqc "SELECT pg_is_in_recovery()")" = f ]; do sleep 0.2; done'
	;;
"")
	docker build -q -t kypost-pgbackrest-test - >/dev/null <<'D'
FROM postgres:18
RUN apt-get update && apt-get install -y --no-install-recommends pgbackrest && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /repo && chown postgres /repo && printf '[global]\nrepo1-path=/repo\nrepo1-retention-full=1\nstart-fast=y\nlog-level-console=warn\n[t]\npg1-path=/pg\n' >/etc/pgbackrest.conf && install -d -o postgres -m 700 /pg
ENV PGDATA=/pg
D
	trap 'docker rm -fv "$name" >/dev/null 2>&1 || true' EXIT
	docker run -d --name "$name" --memory 2g -p 127.0.0.1::5432 --entrypoint sleep kypost-pgbackrest-test infinity >/dev/null
	in_pg initdb -A trust --locale=C -E UTF8 >/dev/null
	in_pg sh -c "printf '%s\n' \"listen_addresses='*'\" 'max_connections=200' 'archive_mode=on' \"archive_command='pgbackrest --stanza=t archive-push %p'\" >>/pg/postgresql.conf && echo 'host all all all trust' >>/pg/pg_hba.conf"
	start
	in_pg pgbackrest --stanza=t stanza-create
	in_pg createdb kypost
	port=$(docker port "$name" 5432/tcp | head -1)
	here=$(cd "$(dirname "$0")" && pwd)
	export KYPOST_PGBACKREST_CONTAINER=$name KYPOST_TEST_PGBACKREST=$here/test-pgbackrest-restore.sh
	export KYPOST_TEST_DATABASE_URL="postgres://postgres@$port/kypost?sslmode=disable"
	cd "$here/../backend"
	go test -count=1 -timeout 5m -v -run '^TestHostedRestoreToMailAgain$' ./internal/api
	;;
*)
	echo "usage: $0" >&2
	exit 2
	;;
esac
