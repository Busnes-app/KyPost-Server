#!/bin/sh
# Runs inside the backend dir. Each mutation must make its test fail.
set -u
m() { # name file from to test pkg
  cp "$2" "$2.bak"
  sed -i "s|$3|$4|" "$2"
  if cmp -s "$2" "$2.bak"; then echo "MUTATION $1: pattern not found"; mv "$2.bak" "$2"; return; fi
  if go test -count=1 -run "$5" "$6" >/tmp/mut.out 2>&1; then echo "MUTATION $1: SURVIVED"; else echo "MUTATION $1: killed"; grep -m2 -E -- '--- FAIL|_test.go' /tmp/mut.out; fi
  mv "$2.bak" "$2"
}
m org-share internal/dbbackend/pgdialect/slots.go 'if org != "" {' 'if false {' TestSlotsOrgShare ./internal/dbbackend/pgdialect
m busy-503 internal/api/pool_busy.go '\&\& b.busy() {' '\&\& false {' TestPoolBusyIs503 ./internal/api
m stmt-timeout internal/dbbackend/shared.go 'if err != nil || mode != config.TenancyMulti {' 'if true {' TestMultiTimeouts ./internal/dbbackend
m hosted-mx internal/app/receiving_config.go 'hosted := bindCodes != ""' 'hosted := false' TestReceivingTLSExitCodesAndHostedProfile ./internal/app
m org-records internal/ingress/fairness.go 'if held >= max(1, s.limits.Records/2) {' 'if false {' TestOrgShareOfTheBuffer ./internal/ingress
m org-bytes internal/ingress/fairness.go 'if over > 0 {' 'if false {' TestOrgShareOfTheBuffer ./internal/ingress
m expiry internal/ingress/fairness.go 'if s.orgOf == nil || now.Unix()' 'if true || now.Unix()' TestBufferExpiry ./internal/ingress
