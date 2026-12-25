#!/usr/bin/env bash
# check-base-pins.sh
# -----------------------------------------------------------------------------
# The published base images are named in three places. This checks that they
# say the same thing.
#
#   docker/base/versions.env   the versions a build compiles (the source of truth)
#   base.lock                  the published images, by digest, and the versions
#                              they were built from
#   scripts/issue-cert.sh      the image its Docker path runs when the host has
#                              no post-quantum OpenSSL, by digest
#
# Why it matters. scripts/fetch-base-image.sh and scripts/build-all.sh do not
# pull an image of base.lock when it names another version than versions.env;
# they compile it from source and say so in the build output. That is safe, the
# result has the right version, but nothing fails, so a base.lock left behind
# after a version bump stays behind, and a deployment without local copies of
# the images compiles them instead of pulling. And issue-cert.sh carries a
# digest of its own, which no version check can read: a digest has no version
# in it.
#
# Checked:
#   1. base.lock has the six fields its readers use, the two digests are
#      sha256 digests, the image names carry no tag or digest of their own
#   2. base.lock's openssl_version and openresty_version equal versions.env
#   3. the default PQC_BASE_IMAGE of scripts/issue-cert.sh is base.lock's
#      image@digest
#   4. no other file outside bench/ names one of the two base images by
#      another digest, written as image@sha256:...
#
# BASE_PINS_ALLOW_VERSION_LAG=1 turns a failure of check 2, and only of check 2,
# into a notice. It is for a change that moves versions.env: base-images.yml
# publishes the images for the new versions when that change reaches main, so
# base.lock can only follow it. .github/workflows/checks.yml sets the variable
# when the change under test touches docker/base/versions.env, and for nothing
# else; every other change is held to check 2, so CI stays red until the lock is
# refreshed.
#
# Not run by build-all.sh or deploy.sh, on purpose: a deployment must keep
# working from a tree whose lock is behind (it compiles). This is a gate for
# the repository, not for a host.
#
# PINS_ROOT: the tree to check (default: this repository). Used by
# bench/checks/base-pins-unit.sh.
# -----------------------------------------------------------------------------
set -euo pipefail

ROOT_DIR=${PINS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
LOCK="$ROOT_DIR/base.lock"
VERSIONS="$ROOT_DIR/docker/base/versions.env"
ISSUE="$ROOT_DIR/scripts/issue-cert.sh"

bad=0
err() { echo "ERROR: $*" >&2; bad=1; }

for f in "$LOCK" "$VERSIONS" "$ISSUE"; do
  [ -f "$f" ] || { echo "ERROR: ${f#"$ROOT_DIR"/} is missing" >&2; exit 1; }
done

# Read with sed, as fetch-base-image.sh and build-all.sh do (no jq on a build host).
lockval() { sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" "$LOCK" | head -1; }
envval() { sed -n "s/^$1=//p" "$VERSIONS" | head -1; }

image=$(lockval image);            digest=$(lockval digest)
or_image=$(lockval openresty_image); or_digest=$(lockval openresty_digest)
lock_ossl=$(lockval openssl_version); lock_or=$(lockval openresty_version)
env_ossl=$(envval OPENSSL_VERSION);   env_or=$(envval OPENRESTY_VERSION)

# ── 1. shape ─────────────────────────────────────────────────────────────────
for pair in "image=$image" "digest=$digest" "openssl_version=$lock_ossl" \
            "openresty_image=$or_image" "openresty_digest=$or_digest" "openresty_version=$lock_or"; do
  [ -n "${pair#*=}" ] || err "base.lock has no \"${pair%%=*}\""
done
for pair in "digest=$digest" "openresty_digest=$or_digest"; do
  [[ -z "${pair#*=}" || "${pair#*=}" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || err "base.lock \"${pair%%=*}\" is not a sha256 digest: ${pair#*=}"
done
for pair in "image=$image" "openresty_image=$or_image"; do
  v=${pair#*=}; last=${v##*/}
  [[ "$v" != *@* && "$last" != *:* ]] \
    || err "base.lock \"${pair%%=*}\" must be a bare image name, without tag or digest: ${pair#*=}"
done
[ -n "$env_ossl" ] || err "docker/base/versions.env has no OPENSSL_VERSION"
[ -n "$env_or" ]   || err "docker/base/versions.env has no OPENRESTY_VERSION"

# ── 2. versions ──────────────────────────────────────────────────────────────
lag=""
[ "$lock_ossl" = "$env_ossl" ] || lag="${lag}  OpenSSL:   base.lock $lock_ossl, versions.env $env_ossl"$'\n'
[ "$lock_or" = "$env_or" ]     || lag="${lag}  OpenResty: base.lock $lock_or, versions.env $env_or"$'\n'
if [ -n "$lag" ]; then
  if [ "${BASE_PINS_ALLOW_VERSION_LAG:-0}" = "1" ]; then
    echo "NOTICE: base.lock names other versions than docker/base/versions.env (allowed for this change):"
    printf '%s' "$lag"
    echo "  Builds from this tree compile the base images from source until base.lock is refreshed."
  else
    echo "ERROR: base.lock names other versions than docker/base/versions.env:" >&2
    printf '%s' "$lag" >&2
    echo "  Builds from this tree do not pull the published base images: they compile them" >&2
    echo "  from source. Copy base.lock from the deploy-locks branch (base-images.yml writes" >&2
    echo "  it there after each publish) and set the digest in scripts/issue-cert.sh to match." >&2
    bad=1
  fi
fi

# ── 3. issue-cert.sh ─────────────────────────────────────────────────────────
# shellcheck disable=SC2016  # the pattern is the script's own text, not an expansion
issue_default=$( { grep -oE 'PQC_BASE_IMAGE="\$\{PQC_BASE_IMAGE:-[^}]+\}"' "$ISSUE" || true; } | head -1 \
                | sed -E 's/^PQC_BASE_IMAGE="\$\{PQC_BASE_IMAGE:-//; s/\}"$//')
if [ -z "$issue_default" ]; then
  err "scripts/issue-cert.sh: no PQC_BASE_IMAGE=\"\${PQC_BASE_IMAGE:-<image>@<digest>}\" default found; this check cannot see which image its Docker path runs"
elif [ "$issue_default" != "$image@$digest" ]; then
  err "scripts/issue-cert.sh runs $issue_default, base.lock names $image@$digest"
fi

# ── 4. any other copy ────────────────────────────────────────────────────────
# bench/ is exempt, as in check-version-consistency.sh: its records name the
# images a measurement ran on. issue-cert.sh is check 3's.
EXCL=(--exclude-dir=.git --exclude-dir=bench --exclude-dir=node_modules --exclude=issue-cert.sh)
others=$( { grep -rhoE 'pqc-mtls-(openssl|openresty)-base@sha256:[0-9a-f]{64}' "$ROOT_DIR" "${EXCL[@]}" 2>/dev/null || true; } | sort -u)
while IFS= read -r ref; do
  [ -n "$ref" ] || continue
  case "$ref" in
    "${image##*/}@$digest"|"${or_image##*/}@$or_digest") ;;
    *) err "a file names ${ref}, which is not a digest of base.lock:"
       { grep -rlF "$ref" "$ROOT_DIR" "${EXCL[@]}" || true; } | sed "s#^$ROOT_DIR/#    - #" >&2 ;;
  esac
done <<< "$others"

if [ "$bad" -ne 0 ]; then
  echo "base image pins disagree (see above)." >&2
  exit 1
fi

echo "base-pins OK"
echo "  OpenSSL $lock_ossl    $image@$digest"
echo "  OpenResty $lock_or  $or_image@$or_digest"
echo "  scripts/issue-cert.sh runs the OpenSSL base of base.lock"
