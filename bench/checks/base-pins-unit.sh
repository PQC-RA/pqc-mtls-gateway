#!/usr/bin/env bash
# base-pins-unit.sh: tests of scripts/check-base-pins.sh. A tree whose three
# pins agree passes; each disagreement is refused and named; the one allowed
# exception (BASE_PINS_ALLOW_VERSION_LAG=1) excuses a version lag and nothing
# else.
#
# The cases run on a small tree made here (versions.env of this repository, a
# base.lock and an issue-cert.sh line written to match it), so that what they
# show does not depend on the state of the repository's own pins. Those are
# checked by scripts/check-base-pins.sh itself, a step of its own in checks.yml.
# Needs bash, grep and sed; nothing is pulled or started.
set -uo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
CHK="$repo/scripts/check-base-pins.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
check() { if eval "$2"; then echo "PASS  $1"; PASS=$((PASS+1)); else echo "FAIL  $1"; FAIL=$((FAIL+1)); return 1; fi; }
show() { echo "      check-base-pins.sh exited $(cat "$T/rc"); its output:"; sed 's/^/      | /' "$T/out"; }
run() { PINS_ROOT="$T/tree" "$CHK" > "$T/out" 2>&1; echo $? > "$T/rc"; }
rc() { cat "$T/rc"; }

D1=sha256:$(printf '1%.0s' $(seq 1 64)); D2=sha256:$(printf '2%.0s' $(seq 1 64)); D3=sha256:$(printf '3%.0s' $(seq 1 64))
ossl=$(sed -n 's/^OPENSSL_VERSION=//p' "$repo/docker/base/versions.env")
orv=$(sed -n 's/^OPENRESTY_VERSION=//p' "$repo/docker/base/versions.env")
[ -n "$ossl" ] && [ -n "$orv" ] || { echo "cannot read docker/base/versions.env"; exit 2; }

# fresh [OPENSSL-VERSION [OPENRESTY-VERSION [ISSUE-CERT-DIGEST]]]: a tree whose pins agree unless told otherwise
fresh() {
    rm -rf "$T/tree"; mkdir -p "$T/tree/docker/base" "$T/tree/scripts"
    cp "$repo/docker/base/versions.env" "$T/tree/docker/base/versions.env"
    cat > "$T/tree/base.lock" <<LOCK
{
  "image": "ghcr.io/example/pqc-mtls-openssl-base",
  "digest": "$D1",
  "openssl_version": "${1:-$ossl}",
  "openresty_image": "ghcr.io/example/pqc-mtls-openresty-base",
  "openresty_digest": "$D2",
  "openresty_version": "${2:-$orv}",
  "created": "2026-01-01T00:00:00Z"
}
LOCK
    # shellcheck disable=SC2016  # written literally, as the line stands in issue-cert.sh
    printf '    PQC_BASE_IMAGE="${PQC_BASE_IMAGE:-ghcr.io/example/pqc-mtls-openssl-base@%s}"\n' "${3:-$D1}" > "$T/tree/scripts/issue-cert.sh"
}

fresh; run
check "a tree whose pins agree passes" "[ $(rc) = 0 ] && grep -q '^base-pins OK' $T/out" || show

fresh 0.0.1; run
check "base.lock with another OpenSSL version is refused, both versions named" "[ $(rc) = 1 ] && grep -q 'OpenSSL:   base.lock 0.0.1, versions.env $ossl' $T/out" || show

fresh "" 0.0.2; run
check "base.lock with another OpenResty version is refused, both versions named" "[ $(rc) = 1 ] && grep -q 'OpenResty: base.lock 0.0.2, versions.env $orv' $T/out" || show

fresh 0.0.1; BASE_PINS_ALLOW_VERSION_LAG=1 run
check "with BASE_PINS_ALLOW_VERSION_LAG=1 the version lag is a notice" "[ $(rc) = 0 ] && grep -q '^NOTICE: base.lock names other versions' $T/out" || show

fresh "" "" "$D3"; run
check "issue-cert.sh with another digest is refused" "[ $(rc) = 1 ] && grep -q 'scripts/issue-cert.sh runs ghcr.io/example/pqc-mtls-openssl-base@$D3, base.lock names ghcr.io/example/pqc-mtls-openssl-base@$D1' $T/out" || show

fresh "" "" "$D3"; BASE_PINS_ALLOW_VERSION_LAG=1 run
check "BASE_PINS_ALLOW_VERSION_LAG=1 does not excuse issue-cert.sh" "[ $(rc) = 1 ] && grep -q 'scripts/issue-cert.sh runs' $T/out" || show

fresh; echo '# no default here' > "$T/tree/scripts/issue-cert.sh"; run
check "issue-cert.sh without a readable default is refused, not skipped" "[ $(rc) = 1 ] && grep -q 'no PQC_BASE_IMAGE=' $T/out" || show

fresh; sed -i.bak "s/$D2/sha256:abc/" "$T/tree/base.lock"; run
check "a digest that is not a sha256 digest is refused" "[ $(rc) = 1 ] && grep -q '\"openresty_digest\" is not a sha256 digest' $T/out" || show

fresh; sed -i.bak '/"openresty_digest"/d' "$T/tree/base.lock"; run
check "base.lock without openresty_digest is refused" "[ $(rc) = 1 ] && grep -q 'base.lock has no \"openresty_digest\"' $T/out" || show

fresh; echo "FROM ghcr.io/example/pqc-mtls-openresty-base@$D3" > "$T/tree/docker/base/Dockerfile"; run
check "another file naming a base image by another digest is refused and named" "[ $(rc) = 1 ] && grep -q 'docker/base/Dockerfile' $T/out" || show

fresh; rm "$T/tree/base.lock"; run
check "a tree without base.lock is refused" "[ $(rc) = 1 ] && grep -q 'base.lock is missing' $T/out" || show

echo "== result: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ] && [ "$PASS" = 11 ]
