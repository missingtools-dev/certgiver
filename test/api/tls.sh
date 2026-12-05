#!/bin/sh
# Real TLS 1.3 handshake with a CertGiver-issued post-quantum chain: an OpenSSL server presents an
# ML-DSA-87 certificate (issued under the "PQ Issuing" CA created by e2e.sh), the client verifies it
# against the PQ root and negotiates the X25519MLKEM768 hybrid key exchange. Env: BASE.
set -u
cd "$(mktemp -d)"
J=jar; c() { curl -sk -b $J -c $J -H 'X-CertGiver: 1' -H 'Content-Type: application/json' "$@"; }
fails=0
expect() { if grep -q "$2" hs.txt; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
c -X POST "$BASE/api/auth/login" -d '{"username":"admin","password":"AdminPassword-123"}' >/dev/null
INT=$(c "$BASE/api/cas" | jq -r '.[] | select(.name=="PQ Issuing") | .id')
ROOT=$(c "$BASE/api/cas" | jq -r '.[] | select(.name=="PQ Root") | .id')
[ -n "$INT" ] && [ -n "$ROOT" ] || { echo "FAIL PQ CAs from e2e.sh not found"; exit 1; }
c "$BASE/api/cas/$ROOT/download/cert.pem" > root.pem
c -X POST "$BASE/api/cas/$INT/certs" -d '{"subject":{"commonName":"web.pq.internal"},"sans":["web.pq.internal"],"includeCnInSans":false,"profile":"server","days":30,"key":{"source":"generate","keyType":"ML-DSA-87"}}' > r.json
jq -r .certificatePem r.json > cert.pem; jq -r .chainPem r.json > chain.pem; jq -r .privateKeyPem r.json > key.pem
openssl s_server -accept 4433 -cert cert.pem -cert_chain chain.pem -key key.pem -www -quiet >/dev/null 2>&1 &
SRV=$!; sleep 1
echo Q | openssl s_client -connect 127.0.0.1:4433 -servername web.pq.internal -verify_hostname web.pq.internal \
  -CAfile root.pem -verify_return_error -groups X25519MLKEM768 -brief > hs.txt 2>&1
kill $SRV 2>/dev/null
grep -E "Protocol|Signature type|Verification|group" hs.txt | sed 's/^/  /'
expect "TLS 1.3" "Protocol version: TLSv1.3"
expect "chain verified against PQ root" "Verification: OK"
expect "server authenticated with ML-DSA-87" "Signature type: mldsa87"
expect "hybrid ML-KEM key exchange" "Negotiated TLS1.3 group: X25519MLKEM768"
echo "FAILURES: $fails"
[ "$fails" -eq 0 ]
