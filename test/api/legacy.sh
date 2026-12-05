#!/bin/sh
# Legacy-data test: data with EC-P256 keys is created by an older image (PHASE=1), then the current
# image must keep it but freeze it (PHASE=2). Env: BASE, PHASE, ADMIN_PW (phase 1); state in /state.
set -u
J=/tmp/jar; rm -f $J
fails=0
c() { # method path [json]
  if [ -n "${3:-}" ]; then
    curl -sk -b $J -c $J -X "$1" -H 'X-CertGiver: 1' -H 'Content-Type: application/json' -d "$3" -w '\n%{http_code}' "$BASE$2"
  else
    curl -sk -b $J -c $J -X "$1" -H 'X-CertGiver: 1' -w '\n%{http_code}' "$BASE$2"
  fi
}
check() { # name expected_status response
  st=$(printf '%s' "$3" | tail -n1); body=$(printf '%s' "$3" | sed '$d')
  if [ "$st" = "$2" ]; then echo "PASS $1 ($st)"; else echo "FAIL $1: got $st want $2: $body"; fails=$((fails+1)); fi
  printf '%s' "$body" > /tmp/last
}
body() { cat /tmp/last; }

weak() { body | jq -r .error | grep -q "$2" && echo "PASS   $1: message ok" || { echo "FAIL   $1: wrong message: $(body)"; fails=$((fails+1)); }; }
eq() { [ "$2" = "$3" ] && echo "PASS   $1" || { echo "FAIL   $1: got $2 want $3"; fails=$((fails+1)); }; }
leaf() { # ca keyjson cn
  c POST /api/cas/$1/certs "{\"subject\":{\"commonName\":\"$3\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":$2}"; }
if [ "$PHASE" = 1 ]; then
  check "login" 200 "$(c POST /api/auth/login "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")"
  check "change pw" 200 "$(c POST /api/auth/change-password "{\"currentPassword\":\"$ADMIN_PW\",\"newPassword\":\"AdminPassword-123\"}")"
  check "login2" 200 "$(c POST /api/auth/login '{"username":"admin","password":"AdminPassword-123"}')"
  check "P256 root" 201 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"Old P256 Root"},"days":3650,"key":{"source":"generate","keyType":"EC-P256"}}')"
  P256CA=$(body | jq -r .ca.id)
  check "P384 root" 201 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"New P384 Root"},"days":3650,"key":{"source":"generate","keyType":"EC-P384"}}')"
  P384CA=$(body | jq -r .ca.id)
  check "leaf under P256 CA" 201 "$(leaf $P256CA '{"source":"generate","keyType":"EC-P384"}' under.old)"
  check "P256 leaf under P384 CA" 201 "$(leaf $P384CA '{"source":"generate","keyType":"EC-P256"}' weakleaf.new)"
  check "standalone P256 key" 201 "$(c POST /api/keys '{"source":"generate","keyType":"EC-P256","name":"old-p256"}')"
  check "self-signed P256" 201 "$(leaf self-signed '{"source":"generate","keyType":"EC-P256"}' ss.old)"
  echo "$P256CA $P384CA" > /state/ids
else
  read P256CA P384CA < /state/ids
  check "login" 200 "$(c POST /api/auth/login '{"username":"admin","password":"AdminPassword-123"}')"
  check "list CAs" 200 "$(c GET /api/cas)"
  eq "P256 CA weakKey" "$(body | jq -r ".[] | select(.id==\"$P256CA\") | .weakKey")" true
  eq "P384 CA not weak" "$(body | jq -r ".[] | select(.id==\"$P384CA\") | .weakKey")" false
  check "list keys" 200 "$(c GET /api/keys)"
  eq "weak keys count" "$(body | jq '[.[] | select(.weakKey)] | length')" 4
  SPARE=$(body | jq -r '.[] | select(.name=="old-p256") | .id')
  check "issue under P256 CA blocked" 400 "$(leaf $P256CA '{"source":"generate","keyType":"EC-P384"}' blocked.old)"; weak "issue under P256 CA" "no longer considered secure"
  check "intermediate under P256 CA blocked" 400 "$(c POST /api/cas "{\"parentId\":\"$P256CA\",\"subject\":{\"commonName\":\"X\"},\"days\":100,\"key\":{\"source\":\"generate\",\"keyType\":\"EC-P384\"}}")"; weak "sub-CA" "no longer considered secure"
  check "leaf with stored P256 key blocked" 400 "$(leaf $P384CA "{\"source\":\"existing\",\"keyId\":\"$SPARE\"}" reuse.new)"; weak "existing key" "no longer considered secure"
  check "list certs" 200 "$(c GET /api/certs)"
  OLDLEAF=$(body | jq -r '.[] | select(.commonName=="under.old") | .serial')
  WL=$(body | jq -r '.[] | select(.commonName=="weakleaf.new") | .serial')
  SS=$(body | jq -r '.[] | select(.commonName=="ss.old") | .serial')
  eq "weak cert flagged" "$(body | jq -r '.[] | select(.commonName=="weakleaf.new") | .weakKey')" true
  check "renew weak leaf same key blocked" 400 "$(c POST /api/cas/$P384CA/certs/$WL/renew '{"days":30}')"; weak "renew same key" "Renew this certificate with a new key"
  check "renew weak leaf with new key" 201 "$(c POST /api/cas/$P384CA/certs/$WL/renew '{"days":30,"newKey":{"keyType":"EC-P384"}}')"
  eq "renewed key type" "$(body | jq -r .cert.keyType)" EC-P384
  check "renew weak self-signed same key blocked" 400 "$(c POST /api/cas/self-signed/certs/$SS/renew '{"days":30}')"
  check "revoke under P256 CA still works" 200 "$(c POST /api/cas/$P256CA/certs/$OLDLEAF/revoke '{"reason":"superseded"}')"
  check "CRL of P256 CA" 200 "$(c GET /api/cas/$P256CA/download/crl.pem)"
  echo "$(body)" | openssl crl -noout -text 2>/dev/null | grep -q "$OLDLEAF" && echo "PASS   CRL lists revoked serial" || { echo "FAIL   CRL missing serial"; fails=$((fails+1)); }
  check "download P256 CA cert" 200 "$(c GET /api/cas/$P256CA/download/cert.pem)"
  check "delete weak standalone key" 200 "$(c DELETE /api/keys/$SPARE)"
  echo | openssl s_client -connect ${BASE#https://} 2>/dev/null | openssl x509 -noout -text | grep -q "NIST CURVE: P-384" && echo "PASS   built-in TLS cert is P-384" || { echo "FAIL   TLS cert not P-384"; fails=$((fails+1)); }
fi
echo "FAILURES: $fails"
[ "$fails" -eq 0 ]
