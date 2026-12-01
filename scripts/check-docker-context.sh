#!/usr/bin/env bash
# Fails if secrets reach the Docker build context.
#
# Usage: scripts/check-docker-context.sh <Dockerfile> [dir...]
#
# Copies the working tree (tracked and unignored files) to a scratch
# directory, plants dummy secrets at the root and in each <dir>, replaces
# <Dockerfile> there with `FROM scratch` + `COPY . /c/`, builds it with the
# repo's own ignore file and lists what arrived. Each <dir> must reach the
# context (so the probe is not passing on an empty context), and no planted
# file may. The checkout itself is never touched.
set -euo pipefail
export BUILDX_GIT_INFO=0

dockerfile=${1:?usage: $0 <Dockerfile> [dir...]}
shift
root=$(git rev-parse --show-toplevel)
ctx=$(mktemp -d)
tag=ctx-probe-$$-$RANDOM
trap 'docker rm -f "$tag" >/dev/null 2>&1; docker rmi -f "$tag" >/dev/null 2>&1; rm -rf "$ctx"' EXIT

git -C "$root" ls-files -z --cached --others --exclude-standard |
	tar -C "$root" --null -T - --ignore-failed-read -cf - 2>/dev/null |
	tar -xf - -C "$ctx"

mkdir -p "$ctx/.git" "$ctx/.claude"
echo planted >"$ctx/.git/planted-config"
echo planted >"$ctx/.claude/settings.local.json"
for d in . "$@"; do
	mkdir -p "$ctx/$d/secrets"
	for f in .env .env.local id_rsa.key tls.pem store.p12 secrets/x; do
		echo planted >"$ctx/$d/$f"
	done
done

printf 'FROM scratch\nCOPY . /c/\n' >"$ctx/$dockerfile"
docker build -q -t "$tag" -f "$ctx/$dockerfile" "$ctx" >/dev/null
docker create --name "$tag" "$tag" none >/dev/null
listing=$(docker export "$tag" | tar -t | grep '^c/' | sed 's|/$||')

fail=0
for d in "$@"; do
	grep -qx "c/${d%/}" <<<"$listing" || { echo "missing from context: $d" >&2; fail=1; }
done
leaked=$(grep -E '(^|/)(\.env|\.env\.local|id_rsa\.key|tls\.pem|store\.p12|secrets)$|(^|/)secrets/|^c/\.git/planted|^c/\.claude(/|$)' <<<"$listing" || true)
if [ -n "$leaked" ]; then
	echo "planted secrets reached the build context:" >&2
	echo "$leaked" >&2
	fail=1
fi
[ "$fail" = 0 ] && echo "build context clean: $(wc -l <<<"$listing") entries, no planted secret"
exit "$fail"
