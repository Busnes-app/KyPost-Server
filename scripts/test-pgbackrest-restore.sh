#!/usr/bin/env bash
# Runs the fence-restored-database tests on a throwaway PostgreSQL 18 whose backup and restore
# are real pgBackRest ones, as an ordinary role through PgBouncer with a login query, as a
# hosted cell does: scripts/test-pgbackrest-restore.sh (needs Docker and Go). The tests call it
# again with "backup" and "restore".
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
	timeout 60 docker exec -u postgres "$name" sh -c 'until psql -Atqc "SELECT pg_is_in_recovery()" | grep -qx f; do sleep 0.2; done'
	;;
"")
	docker build -q -t kypost-pgbackrest-test - >/dev/null <<'D'
FROM postgres:18
RUN apt-get update && apt-get install -y --no-install-recommends pgbackrest pgbouncer && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /repo && chown postgres /repo && printf '[global]\nrepo1-path=/repo\nrepo1-retention-full=1\nstart-fast=y\nlog-level-console=warn\n[t]\npg1-path=/pg\n' >/etc/pgbackrest.conf && install -d -o postgres -m 700 /pg
RUN printf '[pgbouncer]\nlisten_addr=*\nlisten_port=6432\nauth_type=scram-sha-256\nauth_user=bouncer\nauth_file=/etc/pgbouncer/userlist.txt\npool_mode=session\nignore_startup_parameters=extra_float_digits,options,idle_in_transaction_session_timeout,statement_timeout,lock_timeout\n[databases]\n*=host=127.0.0.1 pool_size=52 server_lifetime=1\n' >/etc/pgbouncer/pgbouncer.ini && echo '"bouncer" "test"' >/etc/pgbouncer/userlist.txt && chown -R postgres /etc/pgbouncer
ENV PGDATA=/pg
D
	trap 'docker rm -fv "$name" >/dev/null 2>&1 || true' EXIT
	docker run -d --name "$name" --memory 2g -p 127.0.0.1::6432 --entrypoint sleep kypost-pgbackrest-test infinity >/dev/null
	in_pg initdb -A trust --locale=C -E UTF8 >/dev/null
	in_pg sh -c "printf '%s\n' 'max_connections=200' 'archive_mode=on' \"archive_command='pgbackrest --stanza=t archive-push %p'\" >>/pg/postgresql.conf"
	start
	in_pg pgbackrest --stanza=t stanza-create
	in_pg psql -qc "CREATE ROLE bouncer LOGIN PASSWORD 'test' IN ROLE pg_read_all_data" -c "CREATE ROLE kypost LOGIN CREATEDB PASSWORD 'test' IN ROLE pg_signal_backend" -c 'CREATE DATABASE kypost OWNER kypost'
	docker exec -d -u postgres "$name" pgbouncer /etc/pgbouncer/pgbouncer.ini
	port=$(docker port "$name" 6432/tcp | head -1)
	here=$(cd "$(dirname "$0")" && pwd)
	export KYPOST_PGBACKREST_CONTAINER=$name KYPOST_TEST_PGBACKREST=$here/test-pgbackrest-restore.sh
	export KYPOST_TEST_DATABASE_URL="postgres://kypost:test@$port/kypost?sslmode=disable"
	cd "$here/../backend"
	KYPOST_TEST_PGBOUNCER=1 go test -count=1 -timeout 5m -v -run '^(TestSessionLimitsThroughPgBouncer|TestEveryClientOfAServerProcessStartsAlike)$' ./internal/dbbackend
	go test -count=1 -p 1 -timeout 5m -v -run '^(TestHostedRestoreToMailAgain|TestFenceRestoredCommand|TestNothingActsOnADatabaseRestoredUnderneath)$' ./internal/api ./internal/app
	;;
*)
	echo "usage: $0" >&2
	exit 2
	;;
esac
