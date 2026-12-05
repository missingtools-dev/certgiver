#!/bin/sh
# End-to-end API test against a freshly started CertGiver instance.
# Env: BASE (https://host:port), ADMIN_PW (initial admin password from the startup banner).
# Runs inside the test-tools image (curl, jq, openssl); started by test/run.sh.
set -u
J=/tmp/jar; rm -f $J
fails=0
fail() { echo "FAIL $1"; fails=$((fails+1)); }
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

check "csrf header required" 403 "$(curl -sk -X POST -w '\n%{http_code}' $BASE/api/auth/login -d '{}')"
check "bad login" 401 "$(c POST /api/auth/login '{"username":"admin","password":"nope"}')"
check "login" 200 "$(c POST /api/auth/login "{\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")"
check "forced pw change blocks api" 403 "$(c GET /api/cas)"
check "short pw rejected" 400 "$(c POST /api/auth/change-password "{\"currentPassword\":\"$ADMIN_PW\",\"newPassword\":\"short\"}")"
check "change pw" 200 "$(c POST /api/auth/change-password "{\"currentPassword\":\"$ADMIN_PW\",\"newPassword\":\"AdminPassword-123\"}")"
check "me" 200 "$(c GET /api/auth/me)"

# ---- Self-signed (no CA exists yet) ----
check "self-signed (generate, no CA)" 201 "$(c POST /api/cas/self-signed/certs '{"subject":{"commonName":"test.local"},"sans":["*.test.local","127.0.0.1"],"includeCnInSans":true,"profile":"server","days":30,"key":{"source":"generate","keyType":"EC-P384"},"pkcs12Password":"pw"}')"
SS1=$(body | jq -r .cert.serial); SSKEY=$(body | jq -r .cert.keyId)
[ "$(body | jq -r .chainPem)" = "" ] && echo "PASS self-signed has empty chain" || fail "self-signed has empty chain"
[ "$(body | jq -r .cert.selfSigned)" = "true" ] && echo "PASS selfSigned flag" || fail "selfSigned flag"
body | jq -r .certificatePem > /tmp/ss.crt; body | jq -r .privateKeyPem > /tmp/ss.key; body | jq -r .pkcs12Base64 | base64 -d > /tmp/ss.p12
openssl verify -CAfile /tmp/ss.crt /tmp/ss.crt >/dev/null && echo "PASS self-signed verifies against itself" || fail "self-signed verifies against itself"
[ "$(openssl x509 -in /tmp/ss.crt -noout -subject | cut -d= -f2-)" = "$(openssl x509 -in /tmp/ss.crt -noout -issuer | cut -d= -f2-)" ] && echo "PASS subject == issuer" || fail "subject == issuer"
openssl x509 -in /tmp/ss.crt -noout -ext basicConstraints,subjectAltName,authorityKeyIdentifier,crlDistributionPoints 2>&1 | tr -s ' \n' ' '; echo
[ "$(openssl x509 -in /tmp/ss.crt -noout -pubkey)" = "$(openssl pkey -in /tmp/ss.key -pubout)" ] && echo "PASS self-signed key matches" || fail "self-signed key matches"
openssl pkcs12 -in /tmp/ss.p12 -passin pass:pw -noout && echo "PASS self-signed p12 opens" || fail "self-signed p12 opens"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /tmp/sscsr.key -subj "/CN=x.local" -out /tmp/ss.csr 2>/dev/null
check "self-signed with CSR rejected" 400 "$(c POST /api/cas/self-signed/certs "{\"subject\":{\"commonName\":\"x.local\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/ss.csr)}}")"; body | jq -r .error
check "self-signed (existing key)" 201 "$(c POST /api/cas/self-signed/certs "{\"subject\":{\"commonName\":\"again.test.local\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server+client\",\"days\":10,\"key\":{\"source\":\"existing\",\"keyId\":\"$SSKEY\"}}")"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /tmp/ssp.key 2>/dev/null
check "self-signed (pasted RSA key)" 201 "$(c POST /api/cas/self-signed/certs "{\"subject\":{\"commonName\":\"rsa.test.local\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":10,\"key\":{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/ssp.key)}}")"
check "self-signed days > 3650 rejected" 400 "$(c POST /api/cas/self-signed/certs '{"subject":{"commonName":"x.local"},"sans":[],"includeCnInSans":true,"profile":"server","days":3651,"key":{"source":"generate","keyType":"EC-P384"}}')"
check "self-signed get" 200 "$(c GET /api/cas/self-signed/certs/$SS1)"
check "self-signed revoke rejected" 400 "$(c POST /api/cas/self-signed/certs/$SS1/revoke '{"reason":"keyCompromise"}')"
check "self-signed renew+revokeOld rejected" 400 "$(c POST /api/cas/self-signed/certs/$SS1/renew '{"days":60,"revokeOld":true}')"
check "self-signed renew (same key)" 201 "$(c POST /api/cas/self-signed/certs/$SS1/renew '{"days":60,"revokeOld":false}')"
body | jq -r .certificatePem > /tmp/ss2.crt
[ "$(openssl x509 -in /tmp/ss2.crt -noout -pubkey)" = "$(openssl pkey -in /tmp/ss.key -pubout)" ] && echo "PASS renewed self-signed keeps key" || fail "renewed self-signed keeps key"
check "self-signed renew (new key)" 201 "$(c POST /api/cas/self-signed/certs/$SS1/renew '{"days":60,"newKey":{"keyType":"RSA-3072"},"revokeOld":false}')"
check "self-signed chain.pem 404" 404 "$(c GET /api/cas/self-signed/certs/$SS1/download/chain.pem)"
check "self-signed fullchain.pem" 200 "$(c GET /api/cas/self-signed/certs/$SS1/download/fullchain.pem)"
check "self-signed cert.der" 200 "$(c GET /api/cas/self-signed/certs/$SS1/download/cert.der)"
check "list self-signed" 200 "$(c GET '/api/certs?caId=self-signed')"; echo "  self-signed count: $(body | jq length)"
check "no pseudo-CA in CA list" 200 "$(c GET /api/cas)"; [ "$(body | jq length)" = 0 ] && echo "PASS CA list still empty" || fail "CA list still empty"

# Root CA, generated key
check "create root" 201 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"Test Root CA","organization":"Acme / Org","country":"CZ"},"days":7300,"pathLen":null,"key":{"source":"generate","keyType":"EC-P384"}}')"
ROOT=$(body | jq -r .ca.id); body | jq -r .privateKeyPem | head -1
[ "$(body | jq -r .chainPem)" = "" ] && echo "PASS root create returns empty issuer chain" || { echo "FAIL root chainPem not empty"; fails=$((fails+1)); }
body | jq -r .certificatePem > /tmp/root.crt
check "root days > 7300 rejected" 400 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"X"},"days":7301,"key":{"source":"generate","keyType":"EC-P384"}}')"
check "RSA-2048 generation rejected" 400 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"X"},"days":100,"key":{"source":"generate","keyType":"RSA-2048"}}')"

# Intermediate with pasted encrypted key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes256 -pass pass:interpass -out /tmp/int.key 2>/dev/null
INTKEY=$(jq -Rs . < /tmp/int.key)
check "create intermediate (pasted enc key, wrong pass)" 400 "$(c POST /api/cas "{\"parentId\":\"$ROOT\",\"subject\":{\"commonName\":\"Test Issuing CA\"},\"days\":3650,\"pathLen\":0,\"key\":{\"source\":\"paste\",\"pem\":$INTKEY,\"passphrase\":\"wrong\"}}")"
check "create intermediate (pasted enc key)" 201 "$(c POST /api/cas "{\"parentId\":\"$ROOT\",\"subject\":{\"commonName\":\"Test Issuing CA\"},\"days\":3650,\"pathLen\":0,\"key\":{\"source\":\"paste\",\"pem\":$INTKEY,\"passphrase\":\"interpass\"}}")"
[ "$(body | jq -r .chainPem | grep -c 'BEGIN CERT')" = 1 ] && [ "$(body | jq -r .chainPem | openssl x509 -noout -fingerprint)" = "$(openssl x509 -in /tmp/root.crt -noout -fingerprint)" ] && echo "PASS intermediate chainPem is exactly the root" || { echo "FAIL intermediate chainPem"; fails=$((fails+1)); }
INT=$(body | jq -r .ca.id); [ "$(body | jq -r '.privateKeyPem // "none"')" = none ] && echo "PASS pasted key not returned" || fail "pasted key not returned"
check "sub-CA under pathlen 0 rejected" 400 "$(c POST /api/cas "{\"parentId\":\"$INT\",\"subject\":{\"commonName\":\"X\"},\"days\":100,\"key\":{\"source\":\"generate\",\"keyType\":\"EC-P384\"}}")"
check "intermediate longer than parent rejected" 400 "$(c POST /api/cas "{\"parentId\":\"$ROOT\",\"subject\":{\"commonName\":\"X\"},\"days\":7300,\"key\":{\"source\":\"generate\",\"keyType\":\"EC-P384\"}}")"

# Leaf: generated key, wildcard SAN, p12
check "issue leaf (generate)" 201 "$(c POST /api/cas/$INT/certs '{"subject":{"commonName":"app.example.internal"},"sans":["*.example.internal","10.1.2.3"],"includeCnInSans":true,"profile":"server","days":397,"key":{"source":"generate","keyType":"EC-P384"},"pkcs12Password":"p12pass"}')"
body | jq -r .certificatePem > /tmp/leaf.crt; body | jq -r .chainPem > /tmp/chain.pem; body | jq -r .privateKeyPem > /tmp/leaf.key
body | jq -r .pkcs12Base64 | base64 -d > /tmp/leaf.p12
S1=$(body | jq -r .cert.serial); LEAFKEY=$(body | jq -r .cert.keyId)
openssl verify -CAfile <(echo) /dev/null >/dev/null 2>&1
awk 'BEGIN{n=0} /BEGIN CERT/{n++} {print > "/tmp/ch" n ".pem"}' /tmp/chain.pem
openssl verify -CAfile /tmp/ch2.pem -untrusted /tmp/ch1.pem /tmp/leaf.crt && echo "PASS chain verifies" || fail "chain verifies"
openssl x509 -in /tmp/leaf.crt -noout -ext subjectAltName,extendedKeyUsage,crlDistributionPoints | tr -s ' \n' ' '; echo
[ "$(openssl x509 -in /tmp/leaf.crt -noout -pubkey)" = "$(openssl pkey -in /tmp/leaf.key -pubout)" ] && echo "PASS key matches cert" || fail "key matches cert"
openssl pkcs12 -in /tmp/leaf.p12 -passin pass:p12pass -noout && echo "PASS p12 opens" || fail "p12 opens"
check "leaf days > 3650 rejected" 400 "$(c POST /api/cas/$INT/certs '{"subject":{"commonName":"a.example.internal"},"sans":[],"includeCnInSans":true,"profile":"server","days":3651,"key":{"source":"generate","keyType":"EC-P384"}}')"
check "bad wildcard rejected" 400 "$(c POST /api/cas/$INT/certs '{"subject":{"commonName":"x"},"sans":["foo.*.example.com"],"includeCnInSans":false,"profile":"server","days":30,"key":{"source":"generate","keyType":"EC-P384"}}')"

# Leaf: existing key
check "issue leaf (existing key)" 201 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"app2.example.internal\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server+client\",\"days\":30,\"key\":{\"source\":\"existing\",\"keyId\":\"$LEAFKEY\"}}")"
[ "$(body | jq -r '.privateKeyPem // "none"')" = none ] && echo "PASS existing key not returned" || fail "existing key not returned"
# Leaf: CA key must be refused
CAKEY=$(c GET /api/cas/$INT | sed '$d' | jq -r .keyId)
check "CA key refused for leaf" 400 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"x.example.internal\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":{\"source\":\"existing\",\"keyId\":\"$CAKEY\"}}")"

# Leaf: CSR
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /tmp/csr.key -subj "/CN=csr.example.internal" -addext "subjectAltName=DNS:csr.example.internal,DNS:alt.example.internal" -out /tmp/a.csr 2>/dev/null
CSR=$(jq -Rs . < /tmp/a.csr)
check "parse csr" 200 "$(c POST /api/csr/parse "{\"csr\":$CSR}")"; body | jq -c .
check "issue leaf (csr)" 201 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"csr.example.internal\"},\"sans\":[\"alt.example.internal\"],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":90,\"key\":{\"source\":\"csr\",\"csr\":$CSR}}")"
S3=$(body | jq -r .cert.serial)

# Renew CSR cert (same key), revoke old
check "renew csr cert" 201 "$(c POST /api/cas/$INT/certs/$S3/renew '{"days":120,"revokeOld":true}')"
S4=$(body | jq -r .cert.serial)
check "old cert revoked" 200 "$(c GET /api/cas/$INT/certs/$S3)"; body | jq -c '{status,revocationReason,renewedTo}'
# Renew with new key
check "renew with new key" 201 "$(c POST /api/cas/$INT/certs/$S1/renew '{"days":200,"newKey":{"keyType":"RSA-3072"},"revokeOld":false}')"
body | jq -r '.privateKeyPem' | head -1
# Revoke
check "revoke" 200 "$(c POST /api/cas/$INT/certs/$S1/revoke '{"reason":"keyCompromise"}')"
check "revoke again 409" 409 "$(c POST /api/cas/$INT/certs/$S1/revoke '{"reason":"keyCompromise"}')"
curl -sk $BASE/crl/$INT.crl -o /tmp/int.crl && openssl crl -inform DER -in /tmp/int.crl -noout -text | grep -E 'Serial Number|Reason|CRL Number' -A1 | tr -s ' \n' ' '; echo

# Downloads
for f in cert.pem cert.der chain.pem crl.pem crl.der; do check "ca download $f" 200 "$(c GET /api/cas/$INT/download/$f)"; done
for f in cert.pem cert.der chain.pem fullchain.pem; do check "cert download $f" 200 "$(c GET /api/cas/$INT/certs/$S4/download/$f)"; done

# Keys
check "list keys" 200 "$(c GET /api/keys)"; body | jq -c '[.[] | {name,keyType,source,deletable,usedByCA,n:(.usage|length)}]'
check "key download disabled" 403 "$(c GET /api/keys/$LEAFKEY/download)"
check "delete used key 409" 409 "$(c DELETE /api/keys/$LEAFKEY)"
check "standalone key" 201 "$(c POST /api/keys '{"source":"generate","keyType":"EC-P384","name":"spare"}')"; SPARE=$(body | jq -r .key.id)
check "delete unused key" 200 "$(c DELETE /api/keys/$SPARE)"

# Import CA (external root + key)
openssl req -x509 -newkey rsa:3072 -nodes -keyout /tmp/ext.key -subj "/CN=External Root" -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out /tmp/ext.crt 2>/dev/null
check "import CA" 201 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/ext.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/ext.key)}}")"
check "import CA again 409" 409 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/ext.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/ext.key)}}")"
check "import mismatched key" 400 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/ext.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/csr.key)}}")"

# ---- key type policy: pasted/imported/CSR keys follow the generation rules ----
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/r2048.key 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out /tmp/p521.key 2>/dev/null
openssl genpkey -algorithm ED25519 -out /tmp/ed.key 2>/dev/null
for k in r2048 p521 ed; do
  check "paste $k key rejected" 400 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/$k.key)}")"; body | jq -r .error
done
check "paste RSA-4096 key accepted" 201 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 2>/dev/null | jq -Rs .)}")"
check "leaf with pasted P-521 rejected" 400 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"p521.example.internal\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/p521.key)}}")"
openssl req -new -key /tmp/r2048.key -subj "/CN=weak.example.internal" -out /tmp/weak.csr 2>/dev/null
check "CSR with RSA-2048 rejected" 400 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"weak.example.internal\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/weak.csr)}}")"
openssl req -x509 -key /tmp/r2048.key -subj "/CN=Weak External Root" -days 365 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out /tmp/weak.crt 2>/dev/null
check "import RSA-2048 CA rejected" 400 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/weak.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/r2048.key)}}")"
check "root CA with pasted Ed25519 rejected" 400 "$(c POST /api/cas "{\"parentId\":null,\"subject\":{\"commonName\":\"Ed Root\"},\"days\":365,\"key\":{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/ed.key)}}")"

# ---- weak algorithms (EC-P256, RSA-2048): rejected everywhere with the "no longer secure" message ----
weak() { body | jq -r .error | grep -q "no longer considered secure" && echo "PASS   $1: weak-key message" || { echo "FAIL   $1: wrong message: $(body)"; fails=$((fails+1)); }; }
generic() { body | jq -r .error | grep -q "not supported" && echo "PASS   $1: generic message" || { echo "FAIL   $1: wrong message: $(body)"; fails=$((fails+1)); }; }
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/p256.key 2>/dev/null
check "generate EC-P256 rejected" 400 "$(c POST /api/keys '{"source":"generate","keyType":"EC-P256"}')"; weak "generate EC-P256"
check "generate RSA-2048 rejected" 400 "$(c POST /api/keys '{"source":"generate","keyType":"RSA-2048"}')"; weak "generate RSA-2048"
check "paste P-256 key rejected" 400 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/p256.key)}")"; weak "paste P-256"; body | jq -r .error
check "paste RSA-2048 key rejected" 400 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/r2048.key)}")"; weak "paste RSA-2048"
check "paste P-521 key rejected" 400 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/p521.key)}")"; generic "paste P-521"
openssl req -new -key /tmp/p256.key -subj "/CN=p256.example.internal" -out /tmp/p256.csr 2>/dev/null
check "CSR with P-256 rejected" 400 "$(c POST /api/cas/$INT/certs "{\"subject\":{\"commonName\":\"p256.example.internal\"},\"sans\":[],\"includeCnInSans\":true,\"profile\":\"server\",\"days\":30,\"key\":{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/p256.csr)}}")"; weak "CSR P-256"
openssl req -x509 -key /tmp/p256.key -subj "/CN=P256 External Root" -days 365 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out /tmp/p256ca.crt 2>/dev/null
check "import P-256 CA rejected" 400 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/p256ca.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/p256.key)}}")"; weak "import P-256 CA"
check "settings key types" 200 "$(c GET /api/auth/me)"; [ "$(body | jq -c .settings.keyTypes)" = '["EC-P384","RSA-3072","RSA-4096","ML-DSA-87"]' ] && echo "PASS   keyTypes list" || { echo "FAIL   keyTypes: $(body | jq -c .settings.keyTypes)"; fails=$((fails+1)); }

# ---- post-quantum: ML-DSA-87, separate hierarchies ----
ok() { if eval "$2"; then echo "PASS   $1"; else echo "FAIL   $1"; fails=$((fails+1)); fi; }
msg() { body | jq -r .error | grep -q "$2" && echo "PASS   $1: message ok" || { echo "FAIL   $1: wrong message: $(body)"; fails=$((fails+1)); }; }
pqleaf() { # ca keyjson cn [extra]
  c POST /api/cas/$1/certs "{\"subject\":{\"commonName\":\"$3\"},\"sans\":[\"$3\"],\"includeCnInSans\":false,\"profile\":\"server\",\"days\":30,\"key\":$2${4:-}}"; }
check "PQ root" 201 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"PQ Root"},"days":3650,"key":{"source":"generate","keyType":"ML-DSA-87"}}')"
PQROOT=$(body | jq -r .ca.id); body | jq -r .certificatePem > /tmp/pqroot.crt
ok "PQ root key is seed-only PKCS#8 (<300 bytes)" '[ $(body | jq -r .privateKeyPem | wc -c) -lt 300 ]'
ok "PQ root signed with ML-DSA-87" 'openssl x509 -in /tmp/pqroot.crt -noout -text | grep -q "Signature Algorithm: ML-DSA-87"'
check "PQ intermediate" 201 "$(c POST /api/cas "{\"parentId\":\"$PQROOT\",\"subject\":{\"commonName\":\"PQ Issuing\"},\"days\":1825,\"key\":{\"source\":\"generate\",\"keyType\":\"ML-DSA-87\"}}")"
PQINT=$(body | jq -r .ca.id); body | jq -r .certificatePem > /tmp/pqint.crt
check "classic intermediate under PQ root rejected" 400 "$(c POST /api/cas "{\"parentId\":\"$PQROOT\",\"subject\":{\"commonName\":\"X\"},\"days\":100,\"key\":{\"source\":\"generate\",\"keyType\":\"EC-P384\"}}")"; msg "classic under PQ" "can only sign post-quantum"
check "PQ intermediate under classic root rejected" 400 "$(c POST /api/cas "{\"parentId\":\"$ROOT\",\"subject\":{\"commonName\":\"X\"},\"days\":100,\"key\":{\"source\":\"generate\",\"keyType\":\"ML-DSA-87\"}}")"; msg "PQ under classic" "cannot sign post-quantum"
check "PQ leaf" 201 "$(pqleaf $PQINT '{"source":"generate","keyType":"ML-DSA-87"}' pq.example.internal ',"pkcs12Password":"p12pass"')"
PQLEAF=$(body | jq -r .cert.serial); body | jq -r .certificatePem > /tmp/pqleaf.crt; body | jq -r .chainPem > /tmp/pqchain.pem
ok "PQ leaf key seed-only" '[ $(body | jq -r .privateKeyPem | wc -c) -lt 300 ]'
body | jq -r .pkcs12Base64 | base64 -d > /tmp/pq.p12
ok "PQ PKCS#12 readable by openssl" 'openssl pkcs12 -in /tmp/pq.p12 -passin pass:p12pass -nodes 2>/dev/null | grep -q "BEGIN PRIVATE KEY"'
ok "PQ chain verifies (root -> intermediate -> leaf)" 'openssl verify -CAfile /tmp/pqroot.crt -untrusted /tmp/pqchain.pem /tmp/pqleaf.crt'
ok "PQ leaf keyUsage digitalSignature only" 'openssl x509 -in /tmp/pqleaf.crt -noout -ext keyUsage | tail -1 | grep -qx "[[:space:]]*Digital Signature"'
ok "PQ leaf public key ML-DSA-87" 'openssl x509 -in /tmp/pqleaf.crt -noout -text | grep -q "Public Key Algorithm: ML-DSA-87"'
check "classic leaf under PQ CA rejected" 400 "$(pqleaf $PQINT '{"source":"generate","keyType":"EC-P384"}' mix1.example.internal)"; msg "EC leaf under PQ" "can only sign post-quantum"
check "PQ leaf under classic CA rejected" 400 "$(pqleaf $INT '{"source":"generate","keyType":"ML-DSA-87"}' mix2.example.internal)"; msg "PQ leaf under EC" "cannot sign post-quantum"
check "PQ self-signed" 201 "$(pqleaf self-signed '{"source":"generate","keyType":"ML-DSA-87"}' pqss.test.local)"
body | jq -r .certificatePem > /tmp/pqss.crt
ok "PQ self-signed verifies" 'openssl verify -CAfile /tmp/pqss.crt /tmp/pqss.crt'
openssl genpkey -algorithm ML-DSA-87 -out /tmp/pqcsr.key 2>/dev/null
openssl req -new -key /tmp/pqcsr.key -subj "/CN=pqcsr.example.internal" -out /tmp/pq.csr
check "parse PQ CSR" 200 "$(c POST /api/csr/parse "{\"csr\":$(jq -Rs . < /tmp/pq.csr)}")"; ok "CSR key type ML-DSA-87" '[ "$(body | jq -r .keyType)" = ML-DSA-87 ]'
check "PQ CSR signed" 201 "$(pqleaf $PQINT "{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/pq.csr)}" pqcsr.example.internal)"
check "PQ CSR under classic CA rejected" 400 "$(pqleaf $INT "{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/pq.csr)}" pqcsr.example.internal)"
openssl genpkey -algorithm ML-DSA-65 -out /tmp/mldsa65.key 2>/dev/null
openssl req -new -key /tmp/mldsa65.key -subj "/CN=m65" -out /tmp/m65.csr
check "ML-DSA-65 CSR rejected" 400 "$(pqleaf $PQINT "{\"source\":\"csr\",\"csr\":$(jq -Rs . < /tmp/m65.csr)}" m65.example.internal)"; msg "ML-DSA-65" "not supported"
check "ML-DSA-65 paste rejected" 400 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/mldsa65.key)}")"
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=priv-only -out /tmp/pqexp.key 2>/dev/null
check "paste expanded-only ML-DSA-87 key" 201 "$(c POST /api/keys "{\"source\":\"paste\",\"pem\":$(jq -Rs . < /tmp/pqexp.key),\"name\":\"pq-expanded\"}")"; PQKEY=$(body | jq -r .key.id)
check "leaf with stored PQ key" 201 "$(pqleaf $PQINT "{\"source\":\"existing\",\"keyId\":\"$PQKEY\"}" pqstored.example.internal)"
check "stored PQ key under classic CA rejected" 400 "$(pqleaf $INT "{\"source\":\"existing\",\"keyId\":\"$PQKEY\"}" pqstored2.example.internal)"
check "renew PQ leaf with classic key rejected" 400 "$(c POST /api/cas/$PQINT/certs/$PQLEAF/renew '{"days":30,"newKey":{"keyType":"EC-P384"}}')"
check "renew PQ leaf same key" 201 "$(c POST /api/cas/$PQINT/certs/$PQLEAF/renew '{"days":30}')"
check "renew PQ leaf new key" 201 "$(c POST /api/cas/$PQINT/certs/$PQLEAF/renew '{"days":30,"newKey":{"keyType":"ML-DSA-87"}}')"
check "revoke PQ leaf" 200 "$(c POST /api/cas/$PQINT/certs/$PQLEAF/revoke '{"reason":"keyCompromise"}')"
check "PQ CRL" 200 "$(c GET /api/cas/$PQINT/download/crl.pem)"; body > /tmp/pq.crl
ok "PQ CRL verifies and lists serial" 'openssl crl -in /tmp/pq.crl -CAfile /tmp/pqint.crt -noout -verify 2>&1 | grep -q "verify OK" && openssl crl -in /tmp/pq.crl -noout -text | grep -q "$PQLEAF"'
openssl genpkey -algorithm ML-DSA-87 -out /tmp/extpq.key 2>/dev/null
openssl req -x509 -key /tmp/extpq.key -subj "/CN=External PQ Root" -days 365 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out /tmp/extpq.crt 2>/dev/null
check "import PQ CA" 201 "$(c POST /api/cas/import "{\"certificatePem\":$(jq -Rs . < /tmp/extpq.crt),\"key\":{\"pem\":$(jq -Rs . < /tmp/extpq.key)}}")"; EXTPQ=$(body | jq -r .ca.id)
check "issue under imported PQ CA" 201 "$(pqleaf $EXTPQ '{"source":"generate","keyType":"ML-DSA-87"}' ext.pq.internal)"
check "list CAs with PQ" 200 "$(c GET /api/cas)"; ok "PQ CAs not flagged weak" '[ "$(body | jq "[.[] | select(.keyType==\"ML-DSA-87\" and .weakKey)] | length")" = 0 ]'

# Users / roles
check "create cert manager" 201 "$(c POST /api/users '{"username":"bob","password":"BobPassword-123","role":"cert_manager"}')"
check "cannot demote self" 403 "$(c PATCH /api/users/$(c GET /api/auth/me | sed '$d' | jq -r .user.id) '{"role":"cert_manager"}')"
cp $J /tmp/adminjar; rm -f $J
c POST /api/auth/login '{"username":"bob","password":"BobPassword-123"}' >/dev/null
c POST /api/auth/change-password '{"currentPassword":"BobPassword-123","newPassword":"BobPassword-456"}' >/dev/null
check "cm list cas" 200 "$(c GET /api/cas)"
check "cm cannot create CA" 403 "$(c POST /api/cas '{"parentId":null,"subject":{"commonName":"X"},"days":100,"key":{"source":"generate","keyType":"EC-P384"}}')"
check "cm cannot list users" 403 "$(c GET /api/users)"
check "cm issue cert" 201 "$(c POST /api/cas/$INT/certs '{"subject":{"commonName":"bob.example.internal"},"sans":[],"includeCnInSans":true,"profile":"server","days":30,"key":{"source":"generate","keyType":"EC-P384"}}')"
check "cm cannot download key" 403 "$(c GET /api/keys/$LEAFKEY/download)"
check "cm cannot delete CA" 403 "$(c DELETE /api/cas/$INT)"
check "cm issues self-signed" 201 "$(c POST /api/cas/self-signed/certs '{"subject":{"commonName":"bob.test.local"},"sans":[],"includeCnInSans":true,"profile":"server","days":7,"key":{"source":"generate","keyType":"EC-P384"}}')"
cp /tmp/adminjar $J

# Delete root cascades
check "delete root CA" 200 "$(c DELETE /api/cas/$ROOT)"; body | jq -c .
check "self-signed survive CA delete" 200 "$(c GET '/api/certs?caId=self-signed')"; echo "  self-signed count: $(body | jq length)"
check "keys after delete" 200 "$(c GET /api/keys)"; body | jq -c '[.[] | {name,deletable,n:(.usage|length)}]'
check "static index" 200 "$(curl -sk -w '\n%{http_code}' $BASE/some/spa/route)"
check "logout" 200 "$(c POST /api/auth/logout)"
check "after logout 401" 401 "$(c GET /api/cas)"
echo "FAILURES: $fails"
[ "$fails" -eq 0 ]
