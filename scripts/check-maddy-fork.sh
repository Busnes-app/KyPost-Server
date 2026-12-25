#!/bin/sh
# check-maddy-fork.sh UPSTREAM_MADDY: the hosted MX runs Maddy from the admitted kypost-maddy
# image, built from the Busnes-app/maddy fork. This pulls that image by digest, hashes the
# /maddy binary it actually ships, and requires that hash to equal the upstream 0.9.8 release
# binary given here and the launcher's built-in hash, so the actual-Maddy proofs run against
# 0.9.8 (TestHostedMXWire, TestCrossCellMaddyOutage, ...) cover the deployed bytes. It also
# verifies the image's GitHub SLSA attestation: built by the fork's krotri workflow from the
# pinned commit. Moving the pin means re-running the proofs if the hash differs.
# Needs docker, gh and GH_TOKEN (any token that can read public attestations).
set -eu
image=ghcr.io/busnes-app/kypost-maddy@sha256:79d78253e482fb46b24596b57590fefaf156c82ef6859bc7c73fcd95ea709d78
commit=0d2e1848a6fff14bbb548555da48275c703b7295
upstream=${1:?usage: check-maddy-fork.sh UPSTREAM_MADDY_BINARY}
launcher=$(dirname "$0")/start-receiving.sh
setup_script=$(dirname "$0")/setup-mail.sh
builtin=$(sed -n 's/^qualified=\([0-9a-f]\{64\}\)$/\1/p' "$launcher")
setup_hash=$(sed -n 's/.*== \([0-9a-f]\{64\}\) \]\].*/\1/p' "$setup_script")
release=$(sha256sum "$upstream" | cut -d ' ' -f 1)
work=$(mktemp -d)
container=
cleanup() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
docker pull -q "$image" >/dev/null
container=$(docker create "$image")
docker cp -q "$container:/maddy" "$work/maddy"
shipped=$(sha256sum "$work/maddy" | cut -d ' ' -f 1)
[ -n "$builtin" ] && [ "$builtin" = "$release" ] \
    || { echo "launcher hash ${builtin:-missing} is not the 0.9.8 release's $release" >&2; exit 1; }
[ -n "$setup_hash" ] && [ "$setup_hash" = "$builtin" ] \
    || { echo "setup-mail.sh hash ${setup_hash:-missing} differs from launcher hash $builtin" >&2; exit 1; }
[ "$shipped" = "$release" ] \
    || { echo "the admitted image ships sha256:$shipped, not the 0.9.8 release's $release; re-run the Maddy proofs against it" >&2; exit 1; }
gh attestation verify "oci://$image" --repo Busnes-app/maddy \
    --signer-workflow Busnes-app/maddy/.github/workflows/krotri.yml --source-ref refs/heads/krotri \
    --format json > "$work/attestation.json"
python3 -I - "$work/attestation.json" "$commit" <<'PY'
import json, sys
results = json.load(open(sys.argv[1]))
commits = {d.get("digest", {}).get("gitCommit")
           for r in results
           for d in r["verificationResult"]["statement"]["predicate"]["buildDefinition"]["resolvedDependencies"]}
sys.exit(0 if commits == {sys.argv[2]} else f"attested source commits {sorted(map(str, commits))}, want {sys.argv[2]}")
PY
echo "ok: $image ships sha256:$shipped, the 0.9.8 release and the launcher's hash, attested from Busnes-app/maddy $commit"
