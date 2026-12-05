#!/bin/sh
# Generates throw-away test keys and CSRs into /fixtures (never commit real keys).
# Runs inside the test-tools image; started by test/run.sh.
set -eu
cd /fixtures
[ -f .done ] && exit 0
q() { "$@" 2>/dev/null; }
for c in 256 384 521; do
  q openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-$c -out ec-p$c.key
  q openssl ec -in ec-p$c.key -out ec-p$c.sec1.key
  openssl req -new -key ec-p$c.key -subj /CN=x -out ec-p$c.csr
done
for b in 2048 3072 4096; do
  q openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:$b -out rsa-$b.p8.key
  q openssl rsa -in rsa-$b.p8.key -traditional -out rsa-$b.key
  openssl req -new -key rsa-$b.p8.key -subj /CN=x -out rsa-$b.csr
done
openssl genpkey -algorithm ED25519 -out ed25519.key
openssl pkey -in ec-p256.key -aes256 -passout pass:x -out ec-p256.encrypted.key
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out mldsa87.key
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=priv-only -out mldsa87.expanded.key
openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-priv -out mldsa87.both.key
openssl genpkey -algorithm ML-DSA-65 -out mldsa65.key
openssl genpkey -algorithm ML-DSA-44 -out mldsa44.key
openssl req -new -key mldsa87.key -subj /CN=x -out mldsa87.csr
openssl req -new -key mldsa65.key -subj /CN=x -out mldsa65.csr
chmod 644 ./*
touch .done
