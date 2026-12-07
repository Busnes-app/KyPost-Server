#!/usr/bin/env bash
# The suite end-to-end build tag (kye2e) and the private hosted build tag (kyhosted) open
# multi-tenant startup, so they may appear only in the gate files, docs and these checks, and no
# release path may pass build tags at all (hosted: ky-kubernetes docs/HOSTED-BUILD.md)
# (KyCalendar docs/superpowers/specs/2026-11-24-multi-tenant-e2e-design.md, Mechanism).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tag=kye2e
gates=(backend/internal/config/gate_release.go backend/internal/config/gate_kye2e.go backend/internal/config/gate_hosted.go)
fail=0

stray=$(git grep -l -i -e "$tag" -e kyhosted -- . ':!backend/internal/config/gate_release.go' ':!backend/internal/config/gate_kye2e.go' \
  ':!backend/internal/config/gate_hosted.go' ':!backend/internal/tenancy/relaycodes_kye2e.go' \
  ':!backend/internal/*/gate_release_test.go' ':!backend/internal/*/gate_kye2e_test.go' ':!backend/internal/*/gate_hosted_test.go' ':!*.md' ':!scripts/check-test-build-tag.sh' ':!scripts/check-release-image.sh' || true)
if [ -n "$stray" ]; then
  echo "::error::the $tag or kyhosted build tag appears outside the gate files:" >&2
  echo "$stray" >&2
  fail=1
fi

# A -tags (or GOFLAGS) in a release path would let a release build pass the tag without editing
# a gate file. git describe --tags is the only other use of the word there.
mapfile -t release < <(git ls-files -- Makefile '*Makefile' 'Dockerfile*' '*/Dockerfile*' 'docker-compose*.yml' \
  .github/workflows/ci.yml .github/workflows/release-image.yml .github/workflows/publish-main.yml .github/workflows/dependency-release.yml)
if found=$(grep -n -H -E -- '(^|[^[:alnum:]_])-{1,2}tags([=[:space:]"]|$)|GOFLAGS' "${release[@]}" | grep -v 'git describe'); then
  echo "::error::a release path passes build tags:" >&2
  echo "$found" >&2
  fail=1
fi

# The three gate files and the kye2e relay-code table exist and say what they must: the hosted
# build has neither the test relay codes nor a single-tenant mode.
{ grep -qx '//go:build !kye2e && !kyhosted' "${gates[0]}" && grep -qx 'const MultiTenantBuild = false' "${gates[0]}" &&
  grep -qx 'const HostedBuild = false' "${gates[0]}"; } ||
  { echo "::error::${gates[0]} must be //go:build !kye2e && !kyhosted with both constants false" >&2; fail=1; }
{ grep -qx '//go:build kye2e && !kyhosted' "${gates[1]}" && grep -qx 'const MultiTenantBuild = true' "${gates[1]}" &&
  grep -qx 'const HostedBuild = false' "${gates[1]}"; } ||
  { echo "::error::${gates[1]} must be //go:build kye2e && !kyhosted with MultiTenantBuild = true, HostedBuild = false" >&2; fail=1; }
{ grep -qx '//go:build kyhosted && !kye2e' "${gates[2]}" && grep -qx 'const MultiTenantBuild = true' "${gates[2]}" &&
  grep -qx 'const HostedBuild = true' "${gates[2]}"; } ||
  { echo "::error::${gates[2]} must be //go:build kyhosted && !kye2e with both constants true" >&2; fail=1; }
grep -qx '//go:build kye2e' backend/internal/tenancy/relaycodes_kye2e.go ||
  { echo "::error::backend/internal/tenancy/relaycodes_kye2e.go must be //go:build $tag" >&2; fail=1; }
# Every package whose tests depend on the build runs below in the test build.
for d in $(git grep -l -e MultiTenantBuild -e taggedBuild -- 'backend/*_test.go' | xargs -r -n1 dirname | sort -u); do
  case "$d" in backend/internal/config | backend/internal/tenancy | backend/internal/app | backend/internal/sso | backend/internal/sso/*) ;;
  *) echo "::error::$d has tests that depend on the build; add it to the tagged run below" >&2; fail=1 ;;
  esac
done
[ "$fail" -eq 0 ] || exit 1

# The packages whose tests depend on the build, complete, in the test build: each such test
# asserts the release refusal in a release build and the tagged behaviour here (the untagged
# CI legs run the release side).
cd backend
pkgs=(./internal/config/ ./internal/tenancy/ ./internal/app/ ./internal/sso/...)
go vet -tags "$tag" "${pkgs[@]}"
go test -count=1 -timeout 20m -tags "$tag" "${pkgs[@]}"

# The hosted build compiles, runs only multi with its own issuers, keeps the test relay codes out,
# and does not compile together with kye2e. The rest of sso's suite uses .test issuers, which
# the hosted build refuses by design.
go vet -tags kyhosted ./...
go test -count=1 -tags kyhosted ./internal/config/ ./internal/tenancy/
go test -count=1 -tags kyhosted -run '^(TestSSOSettingsStore|TestValidateIssuerURL)$' ./internal/sso/
go test -count=1 -tags kyhosted -run '^TestHostedBuild' ./internal/app/
go test -count=1 -tags kyhosted -run '^TestPushConfig$' ./internal/processor/
if out=$(go build -tags "$tag",kyhosted ./internal/config/ 2>&1); then
  echo "::error::kye2e and kyhosted together compiled; they must not" >&2; exit 1
fi
grep -q 'undefined: MultiTenantBuild' <<<"$out" || { echo "::error::kye2e,kyhosted failed for another reason:" >&2; echo "$out" >&2; exit 1; }
