#!/bin/sh
# CertGiver test runner. Everything runs in Docker; nothing is installed on the host.
#
# Usage: test/run.sh [unit] [api] [ui] [legacy]      (no arguments = all suites)
#
#   unit    browser-side key type detection (frontend/src/keycheck.ts) against OpenSSL-made keys
#   api     end-to-end REST API test (152 checks) + a real TLS 1.3 handshake with an issued
#           ML-DSA-87 chain and ML-KEM key exchange
#   ui      Playwright browser tests (pages, issuing, self-signed, post-quantum)
#   legacy  data with EC-P256 keys created by an older image must be kept but frozen (API + UI)
#
# Environment:
#   IMAGE         image under test (default certgiver:test, built from this checkout)
#   SKIP_BUILD=1  use IMAGE as is instead of building it
#   LEGACY_IMAGE  image that still accepts EC-P256 keys, for the legacy suite; if unset, it is built
#                 from git ref LEGACY_REF (default 43188dc). Without either, the suite is skipped.
#
# Logs and screenshots are written to test/.out/.
set -u
cd "$(dirname "$0")/.." || exit 1
REPO=$(pwd)
T=$REPO/test
OUT=$T/.out
SUITES=${*:-unit api ui legacy}
IMAGE=${IMAGE:-certgiver:test}
LEGACY_REF=${LEGACY_REF:-43188dc}
TOOLS=certgiver-test-tools:1
PLAYWRIGHT=certgiver-test-playwright:1.65.3
NET=certgiver-test-$$
USR="$(id -u):$(id -g)"
SUMMARY=""
FAILED=0

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
record() { # name status(0=pass, 1=fail, 2=skipped)
  case $2 in
    0) SUMMARY="$SUMMARY
  PASS  $1" ;;
    2) SUMMARY="$SUMMARY
  SKIP  $1" ;;
    *) SUMMARY="$SUMMARY
  FAIL  $1"; FAILED=1 ;;
  esac
}
cleanup() {
  docker ps -aq --filter "label=certgiver-test=$NET" | xargs -r docker rm -f >/dev/null
  docker volume ls -q --filter "label=certgiver-test=$NET" | xargs -r docker volume rm >/dev/null
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# start NAME IMAGE: (re)starts an instance on the volume NAME-data and prints the initial admin
# password (empty when the volume already holds users).
start() {
  docker rm -f "$1" >/dev/null 2>&1
  docker run -d --name "$1" --label "certgiver-test=$NET" --network "$NET" \
    --mount "type=volume,src=$1-data,dst=/data,volume-label=certgiver-test=$NET" \
    -e KEY_ENCRYPTION=AES256-GCM -e KEY_ENCRYPTION_PASSPHRASE=test-passphrase-0123456789 "$2" >/dev/null || return 1
  i=0
  until docker logs "$1" 2>&1 | grep -q "listening"; do
    i=$((i + 1))
    if [ $i -gt 60 ] || [ "$(docker inspect -f '{{.State.Running}}' "$1")" != true ]; then
      docker logs "$1" >&2
      return 1
    fi
    sleep 1
  done
  docker logs "$1" 2>&1 | sed -n 's/^\* password: \([A-Za-z0-9]*\).*/\1/p' | head -1
}

# tools LOGNAME SCRIPT [docker args...]: runs a shell test script in the tools image.
tools() {
  log=$OUT/$1.log; script=$2; shift 2
  docker run --rm --network "$NET" -v "$T":/t:ro "$@" "$TOOLS" sh "/t/$script" >"$log" 2>&1
  st=$?
  grep "^FAIL " "$log" | head -20
  tail -n 1 "$log"
  return $st
}

# ui SCRIPT URL: runs a Playwright test.
ui() {
  log=$OUT/ui-${1%.py}.log
  docker run --rm --network "$NET" -u "$USR" -e HOME=/tmp -e "BASE=$2" \
    -v "$T/ui":/tests:ro -v "$OUT/screenshots":/out -v "$OUT/fixtures":/fixtures:ro -w /tests \
    "$PLAYWRIGHT" python3 "$1" >"$log" 2>&1
  st=$?
  tail -n 3 "$log"
  return $st
}

mkdir -p "$OUT/fixtures" "$OUT/screenshots" "$OUT/state"
docker network create --label "certgiver-test=$NET" "$NET" >/dev/null || exit 1

say "Preparing images"
docker build -q -t "$TOOLS" - >/dev/null <<'EOF' || exit 1
FROM alpine:3.24
RUN apk add --no-cache curl jq openssl
EOF
case " $SUITES " in *" ui "* | *" legacy "*)
  docker build -q -t "$PLAYWRIGHT" - >/dev/null <<'EOF' || exit 1
FROM mcr.microsoft.com/playwright/python:v1.65.3-jammy
RUN pip install --no-cache-dir playwright==1.65.3
EOF
esac
if [ "${SKIP_BUILD:-}" != 1 ]; then
  echo "building $IMAGE"
  docker build -q -t "$IMAGE" "$REPO" >/dev/null || exit 1
fi
docker run --rm -u "$USR" -v "$OUT/fixtures":/fixtures -v "$T":/t:ro "$TOOLS" sh /t/fixtures.sh || exit 1

for suite in $SUITES; do
  case $suite in
  unit)
    say "unit: key type detection"
    docker run --rm -u "$USR" -v "$REPO":/repo:ro -v "$OUT/fixtures":/fixtures:ro -w /repo/test/unit \
      node:26-alpine node keycheck.test.ts /fixtures >"$OUT/unit.log" 2>&1
    st=$?; grep "^FAIL" "$OUT/unit.log"; tail -n 1 "$OUT/unit.log"
    record "unit: keycheck" $st
    ;;
  api)
    say "api: end-to-end REST API"
    n=$NET-api
    pw=$(start "$n" "$IMAGE") || { record "api: instance start" 1; continue; }
    tools api-e2e api/e2e.sh -e "BASE=https://$n:8443" -e "ADMIN_PW=$pw"; record "api: e2e" $?
    say "api: post-quantum TLS handshake"
    tools api-tls api/tls.sh -e "BASE=https://$n:8443"; record "api: ML-DSA/ML-KEM TLS handshake" $?
    ;;
  ui)
    say "ui: Playwright"
    n=$NET-ui
    pw=$(start "$n" "$IMAGE") || { record "ui: instance start" 1; continue; }
    docker run --rm --network "$NET" -v "$T":/t:ro -e "BASE=https://$n:8443" -e "ADMIN_PW=$pw" "$TOOLS" sh /t/ui/seed.sh ||
      { record "ui: seed" 1; continue; }
    for s in smoke.py selfsigned.py pq.py; do
      ui "$s" "https://$n:8443"; record "ui: $s" $?
    done
    ;;
  legacy)
    say "legacy: EC-P256 data from an older image"
    legacy=${LEGACY_IMAGE:-}
    if [ -z "$legacy" ] && git -C "$REPO" cat-file -e "$LEGACY_REF^{commit}" 2>/dev/null; then
      legacy=certgiver:legacy-$LEGACY_REF
      if ! docker image inspect "$legacy" >/dev/null 2>&1; then
        echo "building $legacy from git ref $LEGACY_REF"
        git -C "$REPO" archive "$LEGACY_REF" | docker build -q -t "$legacy" - >/dev/null || { record "legacy: build old image" 1; continue; }
      fi
    fi
    if [ -z "$legacy" ]; then
      echo "skipped: set LEGACY_IMAGE to an image that still accepts EC-P256 keys"
      record "legacy" 2; continue
    fi
    n=$NET-legacy
    rm -f "$OUT/state/ids"
    pw=$(start "$n" "$legacy") || { record "legacy: old instance start" 1; continue; }
    tools legacy-phase1 api/legacy.sh -u "$USR" -v "$OUT/state":/state -e PHASE=1 -e "BASE=https://$n:8443" -e "ADMIN_PW=$pw" ||
      { record "legacy: create old data" 1; continue; }
    start "$n" "$IMAGE" >/dev/null || { record "legacy: upgrade start" 1; continue; }
    ui weak.py "https://$n:8443"; record "legacy: ui weak.py" $?
    tools legacy-phase2 api/legacy.sh -u "$USR" -v "$OUT/state":/state -e PHASE=2 -e "BASE=https://$n:8443"
    record "legacy: frozen weak data (API)" $?
    ;;
  *) echo "unknown suite: $suite (use unit, api, ui, legacy)"; record "$suite" 1 ;;
  esac
done

say "Summary (logs and screenshots in test/.out/)"
printf '%s\n' "$SUMMARY"
exit $FAILED
