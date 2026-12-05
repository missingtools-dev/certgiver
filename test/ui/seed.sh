#!/bin/sh
# Prepares a fresh instance for the UI tests: sets the admin password and creates one classic and
# one post-quantum hierarchy (root + issuing CA each). Env: BASE, ADMIN_PW.
set -eu
set -o pipefail
J=/tmp/jar; c() { curl -sfk -b $J -c $J -H 'X-CertGiver: 1' -H 'Content-Type: application/json' "$@"; }
c -X POST "$BASE/api/auth/login" -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" >/dev/null
c -X POST "$BASE/api/auth/change-password" -d "{\"currentPassword\":\"$ADMIN_PW\",\"newPassword\":\"AdminPassword-123\"}" >/dev/null
c -X POST "$BASE/api/auth/login" -d '{"username":"admin","password":"AdminPassword-123"}' >/dev/null
ca() { # name keyType parentId|null days
  id=$(c -X POST "$BASE/api/cas" -d "{\"parentId\":$3,\"subject\":{\"commonName\":\"$1\"},\"days\":$4,\"key\":{\"source\":\"generate\",\"keyType\":\"$2\"}}" | jq -er .ca.id) ||
    { echo "seed: creating CA $1 failed" >&2; exit 1; }
  echo "$id"; }
R1=$(ca "Classic Root CA" EC-P384 null 3650); ca "Classic Issuing CA" EC-P384 "\"$R1\"" 1825 >/dev/null
R2=$(ca "PQ Root" ML-DSA-87 null 3650); ca "PQ Issuing" ML-DSA-87 "\"$R2\"" 1825 >/dev/null
echo "seeded: classic + post-quantum hierarchies"
