# CertGiver – Private Certificate Authority

A small, self-hosted web application for running a **private certificate authority (CA) hierarchy** inside an organisation.

- Admins create, import and manage root and intermediate CAs; 
- Certificate managers issue TLS certificates signed by those CAs.

All key and certificate operations are performed with **OpenSSL**.

> **Version 1.0.0** · [MIT License](LICENSE) · API reference: [docs/API.md](docs/API.md) · [Security policy](SECURITY.md)
> · Source: [github.com/missingtools-dev/certgiver](https://github.com/missingtools-dev/certgiver) · Docker image: [missingtools/certgiver](https://hub.docker.com/r/missingtools/certgiver)


---

### Security note

Due to recent (though yet not completely clear) warnings and recommendations by NSA and related institutions and security/cloud providers, support for RSA-2048 and EC-P256 has been removed.

Classic cryptography minimum is now using P-384 or RSA-3072 (RSA-4096 would be recommended).

ML-DSA post-quantum keys are supported to generate certificates, accepting the caveat that the support for these across web servers and browsers might not yet be fully mature.

--- 


## Features

### Certificate authorities (Admin only)
- Manage **multiple root CAs**, each with an optional hierarchy of **intermediate CAs** (root → intermediate → … → leaf).
- **Create** a CA: minimum required information is Common Name and validity; optional fields are Organisation, Organisational Unit, Country, State, Locality, e-mail, and path-length constraint.
  - The CA private key can be **generated** (strong key types only) or **pasted** (own key, plain or passphrase-protected PEM).
  - Validity: 1 day up to **20 years** (7300 days), never beyond the issuing CA's expiry for intermediates.
- **Import** an existing CA: admin provides the CA certificate, its private key and (for intermediates) the chain. The key is verified to match the certificate.
- **Delete** a CA: removes the CA together with all intermediates and certificates issued beneath it (with explicit confirmation). There is no in-place "edit" of a CA – changing a CA means deleting it and creating a new one.
- Each CA publishes a downloadable **CRL** (certificate revocation list).

### Certificates (Admin and Cert manager)
- Issue TLS certificates under any selected CA (root or intermediate; intermediates recommended).
- Always allows a **Common Name (CN)** and **multiple Subject Alternative Names (SANs)** – DNS names (including **wildcards**, e.g. `*.example.internal`) and IP addresses.
- Certificate profile: **server** (default), **client**, or **server + client**.
- Validity: **1 – 3650 days**, capped at the issuing CA's expiry. The UI warns above 825 days (Apple platforms reject longer TLS server certificates).
- Private key source:
  - **generate** a new key,
  - **select** a previously stored key,
  - **paste** a key (plain or passphrase-protected PEM), or
  - **upload a CSR** – the key never leaves the requester's machine.
- **Renew:** issues a new certificate with the same subject/SANs/profile, reusing the same key by default (optionally a new key); optionally revokes the old one.
- **Revoke:** with a reason code; the CA's CRL is regenerated.
- Download formats: PEM certificate, chain, full chain (cert + chain), DER. PKCS#12 (`.pfx`) only during generation, when the key is available.

### Self-signed certificates (Admin and Cert manager)
For quick tests that don't need a trusted chain, any user can create a **self-signed** certificate. No CA needs to exist.
- Choose **"Self-signed (no CA – for testing)"** as the issuer on the Issue certificate page, or use the *Self-signed certificate* button on the CA and Certificates pages.
- Uses the same form as CA-signed certificates: CN, multiple SANs (including wildcards and IPs), profile, 1 – 3650 days validity, and key **generate / select stored / paste**. CSR signing isn't possible, because the certificate must be signed with its own private key.
- The certificate is an end-entity certificate (`CA:FALSE`) signed by its own key. It has no chain and no CRL distribution point.
- Self-signed certificates **can be renewed** (same key or a new one) but **cannot be revoked**, since no CA publishes a CRL for them.
- They appear in the certificate list under the pseudo-issuer **Self-signed**, are unaffected by CA deletion, and follow the same key rules (key usage tracking, download-once).

### Private keys
- Supported key types: **ECDSA P-384, RSA-3072, RSA-4096** and the post-quantum **ML-DSA-87** (default: ECDSA P-384). The same rule applies to every key: generated, pasted, imported with a CA, or contained in a CSR.
  - **ECDSA P-256 and RSA-2048 (or weaker) are no longer considered secure** and are rejected with an explicit warning. The web UI already warns while you paste an unencrypted key or CSR; the server enforces the rule in every case.
  - ECDSA P-521 and Ed25519 are rejected for compatibility: Chromium-based browsers (Chrome, Edge) do not accept them for TLS.
  - ML-DSA-44 and ML-DSA-65 are rejected: only the highest ML-DSA strength level is supported.
  - Existing CAs whose key is not one of these types therefore cannot be imported.
- **Keys created before this policy (e.g. P-256 from earlier versions) are kept but frozen.** They are marked *Insecure – deprecated* in the UI (`weakKey: true` in the API):
  - CAs with such a key can no longer issue certificates or sub-CAs, but they can still revoke, and their CRL is still refreshed and published.
  - Stored keys of such a type cannot be used for new certificates. Certificates using one can be renewed only with a new key.
  - Everything stays viewable and downloadable, and unused keys can be deleted.
- Keys used by a CA are never offered for, or accepted in, leaf certificates.
- Every key record holds:
  - **source** – `generated` (by the system) or `provided` (pasted by a user),
  - **usage** – every CA and certificate the key has been used with.
- A key with **no usage** can be deleted; a key **in use** cannot. When CAs/certificates are deleted, their usage entries are removed, so a key may become deletable again. Revoked certificates still count as usage.
- Keys are always downloaded in classic **PEM** format, decrypted.
- **Download policy:**
  - A system-generated key can be downloaded **exactly once – during the generation flow, by the user generating it**. After that it is only listed and selectable for new certificates.
  - Provided (pasted) keys are never downloadable by default.
  - If the container is started with `PRIVATE_KEY_DOWNLOADS=ADMIN_ONLY`, **Admins** may download **any** stored key at any time. Cert managers never can. Intended to be enabled temporarily by a sysadmin when needed.

### Post-quantum certificates (ML-DSA-87)
- **ML-DSA-87** (FIPS 204, the highest ML-DSA strength level and the one required by CNSA 2.0) is available for root CAs, intermediate CAs, certificates and self-signed certificates. Keys can be generated, pasted, imported with a CA, or supplied in a CSR.
- **Separate hierarchies:** a post-quantum CA signs only ML-DSA-87 keys (sub-CAs and certificates), and a classic CA signs only classic keys. A chain is only as strong as its weakest signature, so mixed chains are rejected. The UI only offers matching CAs, key types and stored keys, and it warns as soon as a pasted key or CSR doesn't match the selected CA.
- **Client support:** most browsers and TLS clients do not accept ML-DSA certificates yet. They work wherever both sides support ML-DSA, for example servers and clients built on OpenSSL 3.5 or later. How certificates are deployed (for example alongside a classic certificate) is up to the administrator.
- Certificates use the `digitalSignature` key usage only. CRLs from post-quantum CAs are signed with ML-DSA-87. PKCS#12 bundles are available but can only be read by recent tools.
- **Key format:** ML-DSA private keys are stored and downloaded as compact **seed-only** PKCS#8 (about 130 bytes instead of 6.7 KB), as recommended for ML-DSA in X.509. OpenSSL 3.5+ expands the key automatically when loading it. Pasted keys in other formats are converted to seed-only when they contain the seed. If a tool needs the expanded form:
  ```sh
  openssl pkey -in key.pem -provparam ml-dsa.output_formats=seed-priv -out key-full.pem
  ```
- CertGiver's own HTTPS listener already uses hybrid post-quantum key exchange (X25519MLKEM768 and the other ML-KEM hybrids) with clients that offer it. Its own certificate stays ECDSA P-384 so that reverse proxies can verify it.

### Users and roles
| Capability | Admin | Cert manager |
|---|:-:|:-:|
| Manage users and roles | ✅ | – |
| Create / import / delete root and intermediate CAs | ✅ | – |
| View all CAs and certificates | ✅ | ✅ |
| Download certificates, chains, CRLs | ✅ | ✅ |
| Issue, renew, revoke certificates | ✅ | ✅ |
| Create / renew self-signed certificates | ✅ | ✅ |
| Download a private key once, while generating it | ✅ | ✅ |
| Download stored private keys (only with `PRIVATE_KEY_DOWNLOADS=ADMIN_ONLY`) | ✅ | – |
| Delete unused private keys | ✅ | – |

- Local user accounts only (no SSO/LDAP).
- On first start (no users exist), an initial user **`admin`** is created with a random password **printed to the container console**. The admin must **change the password at first login**.
- Admins can create users, assign roles, reset passwords (forcing a change at next login) and disable users.
- Minimum password length: 12 characters. 5 failed logins lock that username for 5 minutes.
- Sessions expire after 30 minutes idle (12 hours max). They are kept in memory, so a container restart logs everyone out.

### Admin recovery
If all admin passwords are lost, start the container with `RECOVERY_ADMIN=true`. A temporary admin account **`recovery-admin`** is created and its generated password is printed to the console. Use it to reset the other admins, then restart **without** the variable – the recovery account is removed automatically.

---

## Architecture

```
Clients ──HTTPS──▶ Reverse proxy (org-provided, terminates public TLS)
                        │
                        │  HTTPS (re-encrypted – never plain HTTP)
                        ▼
                ┌──────────────────────────────┐
                │ CertGiver container          │
                │  • Go binary                 │
                │    – REST API (/api/…)       │
                │    – serves React SPA        │
                │  • openssl CLI               │
                └──────────────┬───────────────┘
                               │
                       Docker volume (/data)
                       mapped to a host path
```

- **Single container image**: a Go backend that serves the API and the compiled **React** frontend (embedded static files), plus the `openssl` binary.
- **Backend**: Go. All key generation, CSR handling, signing, revocation and CRL generation is done by invoking `openssl`. Decrypted key material is passed to OpenSSL via pipes/memory, never written to disk in plaintext (unless `KEY_ENCRYPTION=NONE`).
- **Frontend**: React single-page app.
- **Transport security**: the container listens **only on HTTPS** (default port `8443`). The reverse proxy must connect to it via HTTPS:
  - By default, a self-signed TLS certificate (ECDSA P-384) is generated on first start and persisted in `/data/tls/`. Its SHA-256 fingerprint is printed to the console so the proxy can be configured to trust/pin it. A built-in certificate from an earlier version that uses a P-256 key is replaced automatically at startup (re-pin the new fingerprint). A mounted certificate with a weak key is kept, and a warning is logged.
  - Alternatively, mount your own `server.crt`/`server.key` into `/data/tls/` (e.g. one issued by CertGiver itself).
- **Sessions**: secure, HttpOnly, SameSite=Strict session cookies.

---

## Storage

All persistent data lives in one Docker volume mounted at **`/data`**, bind-mountable to a host path. There is no database – structured data is stored as **JSON files**; certificates and keys as PEM files. All writes are atomic (write to temp file, then rename) and serialised inside the process.

```
/data
├── system.json                 # instance settings, encryption salt / mode marker
├── tls/
│   ├── server.crt              # HTTPS certificate of the container itself
│   └── server.key
├── users/
│   └── <user-id>.json          # username, role, password hash (argon2id), flags
├── keys/
│   └── <key-id>/
│       ├── key.json            # type, source (generated|provided), createdBy, createdAt,
│       │                       # downloaded flag, usage[], encryption mode
│       └── key.pem | key.pem.enc
└── cas/
    └── <ca-id>/
        ├── ca.json             # subject, parentId (null for roots), keyId, validity,
        │                       # imported|created, serial counter
        ├── ca.crt              # CA certificate (PEM)
        ├── chain.pem           # chain up to (and including) the root
        ├── crl.pem             # current CRL
        └── certs/
            └── <serial>/
                ├── cert.json   # CN, SANs, profile, keyId, status, revocation info, issuedBy
                └── cert.pem
└── selfsigned/
    └── <serial>/               # self-signed certificates (pseudo CA id "self-signed")
        ├── cert.json
        └── cert.pem
```

- Certificates and public data are always stored **unencrypted**.
- Private keys are stored according to `KEY_ENCRYPTION` (below).

### Encryption of private keys at rest
| `KEY_ENCRYPTION` | Behaviour |
|---|---|
| `NONE` | Private keys stored as plain PEM. |
| `AES256-GCM` | Keys encrypted locally with AES-256-GCM. The 256-bit key is derived from `KEY_ENCRYPTION_PASSPHRASE` using Argon2id with a salt stored in `system.json`. |
| `AWS-KMS` | Keys encrypted/decrypted via the AWS KMS `Encrypt` / `Decrypt` API (AWS SDK for Go) using the key in `KEY_ENCRYPTION_KMS_KEY_ARN`. The container's IAM role needs `kms:Encrypt` and `kms:Decrypt` on that key. (KMS accepts up to 4 KB per call; the largest supported key, RSA-4096 PEM, fits.) |

Each stored key records the mode it was encrypted with. The application refuses to start if stored keys don't match the configured mode/secret, rather than failing later at signing time.

---

## Configuration

| Variable | Values | Default | Purpose |
|---|---|---|---|
| `KEY_ENCRYPTION` | `NONE` \| `AES256-GCM` \| `AWS-KMS` | `NONE` | At-rest encryption of stored private keys. |
| `KEY_ENCRYPTION_PASSPHRASE` | string | – | Required when `KEY_ENCRYPTION=AES256-GCM`. Use a long random value. |
| `KEY_ENCRYPTION_KMS_KEY_ARN` | KMS key ARN | – | Required when `KEY_ENCRYPTION=AWS-KMS`. |
| `PRIVATE_KEY_DOWNLOADS` | `DISABLED` \| `ADMIN_ONLY` | `DISABLED` | `ADMIN_ONLY` lets Admins download any stored private key (decrypted PEM) at any time. |
| `RECOVERY_ADMIN` | `true` \| `false` | `false` | Creates a temporary `recovery-admin` account at startup (password printed to console). |
| `LISTEN_PORT` | port | `8443` | HTTPS port inside the container. |
| `CRL_BASE_URL` | URL | – | If set (e.g. `https://pki.example.internal`), issued certificates get a CRL distribution point `<CRL_BASE_URL>/crl/<ca-id>.crl`. That path is served **without authentication**; expose it through the reverse proxy. |
| `TLS_SANS` | comma list | – | Extra DNS names / IPs for the self-generated HTTPS certificate (used only when it is first created). |
| `LOG_LEVEL` | `info` \| `debug` | `info` | `debug` also logs every API request. |
| `DATA_DIR` | path | `/data` | Data directory inside the container. |

CRLs are valid for 30 days. They are regenerated on every revocation and automatically re-signed when fewer than 10 days remain.

Standard AWS SDK variables (e.g. `AWS_REGION`) apply when using `AWS-KMS`.

---

## Quick start

```bash
# The container runs as uid 10001; a bind-mounted host dir must be writable by it
sudo mkdir -p /srv/certgiver && sudo chown 10001:10001 /srv/certgiver && sudo chmod 700 /srv/certgiver

docker run -d --name certgiver \
  -p 8443:8443 \
  -v /srv/certgiver:/data \
  -e KEY_ENCRYPTION=AES256-GCM \
  -e KEY_ENCRYPTION_PASSPHRASE='change-me-to-a-long-random-secret' \
  missingtools/certgiver:latest

# Initial admin password and HTTPS certificate fingerprint
docker logs certgiver
```

Or use [docker-compose.yml](docker-compose.yml). Point your reverse proxy at `https://<host>:8443` with upstream TLS enabled. Then log in as `admin` with the printed password and set a new password.

Example nginx upstream config:

```nginx
location / {
    proxy_pass https://certgiver:8443;
    proxy_ssl_verify on;                                     # pin CertGiver's own certificate:
    proxy_ssl_trusted_certificate /etc/nginx/certgiver.crt;    # copy of /data/tls/server.crt
    proxy_ssl_name localhost;                                # or a name added via TLS_SANS
    proxy_set_header Host $host;
}
```

---

## Building and development

Everything builds inside Docker; no local Go or Node toolchain is needed.

```bash
git clone https://github.com/missingtools-dev/certgiver.git && cd certgiver
docker build -t certgiver:latest .     # multi-stage: node → go → alpine (+openssl)
```

To stamp a different version into the binary: `docker build --build-arg VERSION=1.0.1 -t certgiver:1.0.1 .`

| Path | Contents |
|---|---|
| `backend/cmd/certgiver` | entry point: startup checks, bootstrap/recovery admin, HTTPS server |
| `backend/internal/api` | HTTP handlers and business rules (users, keys, CAs, certificates, CRLs) |
| `backend/internal/pki` | `openssl` CLI wrapper; keys are passed only through pipes, never written in plaintext |
| `backend/internal/secret` | at-rest key encryption (none / AES-256-GCM with Argon2id / AWS KMS) |
| `backend/internal/store` | JSON/PEM file storage with atomic writes |
| `backend/internal/auth` | password hashing (Argon2id), sessions, login throttling |
| `frontend/` | React + TypeScript + MUI single-page app (Vite) |
| `docs/API.md` | REST API reference |

Frontend dev server (proxies `/api` to a running container on `https://localhost:8443`):

```bash
docker run --rm -it -u $(id -u):$(id -g) -e HOME=/tmp -v $PWD/frontend:/app -w /app --network host node:26-alpine sh -c 'npm ci && npm run dev'
```

---

## Security notes

- **Back up `/data` and the encryption secret separately.** Encrypted keys are unrecoverable without the passphrase / KMS key.
- Treat the `/data` host path as highly sensitive, especially with `KEY_ENCRYPTION=NONE`.
- Keep `PRIVATE_KEY_DOWNLOADS=DISABLED` except while a key actually needs to be retrieved.
- Prefer issuing leaf certificates from intermediate CAs and keeping root CAs for signing intermediates only.
- Distribute root CA certificates (never keys) to client trust stores via your normal device-management tooling.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

---

## Contributing

[Issues](https://github.com/missingtools-dev/certgiver/issues) and [pull requests](https://github.com/missingtools-dev/certgiver/pulls) are welcome. Please:
- open an issue first for larger changes, so the approach can be agreed before you write code,
- keep the "everything builds in Docker" approach: `docker build .` must succeed,
- run the test suite (`test/run.sh`, Docker only, see [test/README.md](test/README.md)) and add tests for new behaviour,
- update [README.md](README.md) and [docs/API.md](docs/API.md) when behaviour or the API changes,
- never include real private keys or certificates in issues, tests or examples.

Security problems go through [SECURITY.md](SECURITY.md), not public issues.

---

## License

CertGiver is released under the [MIT License](LICENSE).
Copyright (c) 2026 CertGiver contributors.

The Docker image also contains third-party software under its own licenses, including OpenSSL
(Apache-2.0), Alpine Linux packages, the AWS SDK for Go (Apache-2.0), React and MUI (MIT).
