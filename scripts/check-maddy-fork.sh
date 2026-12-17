#!/bin/sh
# check-maddy-fork.sh UPSTREAM_MADDY: the hosted MX runs Maddy built from the Busnes-app/maddy
# fork (KYPOST_MADDY_SHA256 from the release pins). Its pinned hash must equal both the upstream
# 0.9.5 release binary given here and the launcher's built-in hash, so the actual-Maddy proofs
# run against 0.9.5 (TestHostedMXWire, TestCrossCellMaddyOutage, ...) carry over to the fork.
# A fork whose hash differs fails here: re-run those proofs against it before pinning it.
set -eu
fork_commit=09a4c1dbe29fc71b338a5d4342386d2f20510974
upstream=${1:?usage: check-maddy-fork.sh UPSTREAM_MADDY_BINARY}
launcher=$(dirname "$0")/start-receiving.sh
builtin=$(sed -n 's/^qualified=\([0-9a-f]\{64\}\)$/\1/p' "$launcher")
release=$(sha256sum "$upstream" | cut -d ' ' -f 1)
fork=$(curl --fail --silent --show-error --location --retry 3 \
    "https://raw.githubusercontent.com/Busnes-app/maddy/$fork_commit/krotri/maddy.sha256")
[ -n "$builtin" ] && [ "$builtin" = "$release" ] \
    || { echo "launcher hash ${builtin:-missing} is not the 0.9.5 release's $release" >&2; exit 1; }
[ "$fork" = "$release" ] \
    || { echo "fork $fork_commit pins $fork, not the 0.9.5 release's $release; re-run the Maddy proofs against the fork" >&2; exit 1; }
echo "ok: fork $fork_commit, the 0.9.5 release and the launcher all pin sha256:$release"
