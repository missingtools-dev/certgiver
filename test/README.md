# CertGiver tests

Everything runs in Docker. The only host requirements are Docker and a POSIX shell (plus `git`
for the legacy suite).

```sh
test/run.sh                 # all suites
test/run.sh api ui          # selected suites
SKIP_BUILD=1 IMAGE=certgiver:latest test/run.sh api   # test an existing image
```

The runner builds the image from this checkout, starts throw-away instances on a private Docker
network, and removes all containers, volumes and the network afterwards. Logs, screenshots and the
generated test keys are written to `test/.out/` (git-ignored). The exit code is non-zero if any
suite fails.

| Suite | What it checks |
|---|---|
| `unit` | Browser-side key type detection ([frontend/src/keycheck.ts](../frontend/src/keycheck.ts)) against keys and CSRs that OpenSSL generates in every common PEM encoding |
| `api` | [api/e2e.sh](api/e2e.sh): login and password rules, self-signed certificates, CA hierarchies, issuing/renewing/revoking, CRLs, downloads, key policy (weak and unsupported keys), ML-DSA-87 hierarchies, roles. [api/tls.sh](api/tls.sh): a real TLS 1.3 handshake with an issued ML-DSA-87 chain and X25519MLKEM768 key exchange |
| `ui` | Playwright in Chromium ([ui/](ui/)): every page renders, issuing through the form, self-signed flow, post-quantum key type filtering and mixing warnings |
| `legacy` | An older image creates data with EC-P256 keys; after upgrading, the current image must keep that data but freeze it (badges, blocked issuing, forced new key on renew, CRLs still working) |

The `legacy` suite needs an image that still accepts EC-P256 keys. It uses `LEGACY_IMAGE` if set,
otherwise it builds one from the git ref `LEGACY_REF` (default `43188dc`), and it is skipped when
neither is available.

Test keys are generated fresh by [fixtures.sh](fixtures.sh) on each run (cached in
`test/.out/fixtures/`); no key material is stored in the repository.
