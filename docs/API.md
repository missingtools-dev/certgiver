# CertGiver REST API

Base path: `/api`. All request/response bodies are JSON unless noted. Times are RFC 3339 strings.

## Conventions
- **Auth:** session cookie `certgiver_session` (Secure, HttpOnly, SameSite=Strict), set by `POST /api/auth/login`.
- **CSRF:** every non-GET request must send header `X-CertGiver: 1`; otherwise `403`.
- **Errors:** non-2xx responses carry `{"error": "human readable message"}`.
- `401` = not logged in / session expired. `403` with `{"error":"password_change_required"}` = user must change password first (only `/auth/me`, `/auth/change-password`, `/auth/logout` are allowed).
- Roles: `admin`, `cert_manager`.

## Shared types

```ts
type Role = "admin" | "cert_manager";
type KeyType = "EC-P384" | "RSA-3072" | "RSA-4096" | "ML-DSA-87";  // offered for generation
// The same four types are the only ones accepted for pasted keys, imported CAs and CSRs.
// Separate hierarchies: a CA with an ML-DSA-87 key signs only ML-DSA-87 keys, a classic CA only
// classic ones; mixing is rejected with 400. ML-DSA private keys are returned as seed-only PKCS#8.
// EC-P256 and RSA-2048 (or weaker) are rejected with: "<type> keys are no longer considered secure
// and are not accepted. Use EC-P384, RSA-3072 or RSA-4096."
// Records created by earlier versions with such keys carry weakKey: true and are frozen:
// no issuing/signing with them; a certificate with a weak key can only be renewed with newKey.

interface User { id: string; username: string; role: Role; disabled: boolean;
  mustChangePassword: boolean; isRecovery: boolean; createdAt: string; }

interface Subject { commonName: string; organization?: string; organizationalUnit?: string;
  country?: string; state?: string; locality?: string; email?: string; }

// How the private key for a new CA / certificate is obtained
type KeySpec =
  | { source: "generate"; keyType: KeyType; name?: string }
  | { source: "existing"; keyId: string }                       // certificates only
  | { source: "paste"; pem: string; passphrase?: string; name?: string }
  | { source: "csr"; csr: string };                             // certificates only

interface KeyUsage { kind: "ca" | "cert"; caId: string; serial?: string; label: string; at: string; }

interface KeyRecord { id: string; name: string; keyType: string; source: "generated" | "provided";
  createdAt: string; createdBy: string; usage: KeyUsage[]; deletable: boolean;
  usedByCA: boolean; publicKeyPem: string; fingerprint: string; /* SHA-256 of SPKI, hex */
  weakKey: boolean; /* insecure algorithm: cannot be used for new certificates */ }

interface CA { id: string; parentId: string | null; name: string; subject: Subject; subjectDn: string;
  issuerDn: string; keyId: string; keyType: string; origin: "created" | "imported";
  isRoot: boolean;            // self-signed
  notBefore: string; notAfter: string; serial: string; pathLen: number | null;
  certCount: number; childCount: number; createdAt: string; createdBy: string;
  fingerprint: string; crlUrl?: string;
  weakKey: boolean; /* insecure key: cannot issue certificates or sub-CAs; revocation/CRL still work */ }

type Profile = "server" | "client" | "server+client";
interface SAN { type: "DNS" | "IP"; value: string; }

interface Cert { caId: string; serial: string; commonName: string; subject: Subject; subjectDn: string;
  sans: SAN[]; profile: Profile; keyId: string | null; keySource: "generated"|"existing"|"provided"|"csr";
  keyType: string; notBefore: string; notAfter: string;
  status: "valid" | "revoked" | "expired"; revokedAt?: string; revocationReason?: string;
  createdAt: string; createdBy: string; renewedFrom?: string; renewedTo?: string; fingerprint: string;
  selfSigned: boolean; /* true when caId === "self-signed" */
  weakKey: boolean; /* insecure key: renew only with newKey */ }

// Returned whenever something was just issued. privateKeyPem is present ONLY if the key was
// generated in this request — this is the single chance to download it.
interface IssueResult { certificatePem: string; chainPem: string; privateKeyPem?: string;
  pkcs12Base64?: string; }
```

## Auth
| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/auth/login` | `{username, password}` | `{user: User}` |
| POST | `/auth/logout` | – | `{}` |
| GET | `/auth/me` | – | `{user: User, settings: Settings}` |
| POST | `/auth/change-password` | `{currentPassword, newPassword}` | `{user: User}` |

```ts
interface Settings { privateKeyDownloads: "DISABLED" | "ADMIN_ONLY"; keyEncryption: "NONE"|"AES256-GCM"|"AWS-KMS";
  keyTypes: KeyType[]; minPasswordLength: number; maxCertDays: number /*3650*/; maxCaDays: number /*7300*/;
  crlBaseUrl: string | null; }
```

## Users (admin only)
| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/users` | – | `User[]` |
| POST | `/users` | `{username, password, role}` | `User` (mustChangePassword = true) |
| PATCH | `/users/{id}` | `{role?, disabled?}` | `User` |
| POST | `/users/{id}/reset-password` | `{password}` | `User` (mustChangePassword = true) |
| DELETE | `/users/{id}` | – | `{}` |

The last enabled (non-recovery) admin cannot be demoted, disabled or deleted. Users cannot delete/disable themselves.

## Private keys
| Method | Path | Who | Body | Response |
|---|---|---|---|---|
| GET | `/keys` | all | – | `KeyRecord[]` |
| POST | `/keys` | all | `KeySpec` with source `generate` or `paste` | `{key: KeyRecord, privateKeyPem?: string}` |
| DELETE | `/keys/{id}` | admin | – | `{}` (409 if used) |
| GET | `/keys/{id}/download` | admin, only if `PRIVATE_KEY_DOWNLOADS=ADMIN_ONLY` | – | PEM file (`application/x-pem-file`) |

Keys used by any CA are never offered/accepted as `existing` keys for leaf certificates.

## Certificate authorities
| Method | Path | Who | Body | Response |
|---|---|---|---|---|
| GET | `/cas` | all | – | `CA[]` |
| GET | `/cas/{id}` | all | – | `CA` |
| POST | `/cas` | admin | `{parentId: string\|null, subject: Subject, days: number, pathLen: number\|null, key: KeySpec /*generate or paste*/}` | `{ca: CA, certificatePem, chainPem /* issuer chain only, "" for a root */, privateKeyPem?}` |
| POST | `/cas/import` | admin | `{certificatePem, chainPem?, key: {pem, passphrase?}, parentId?: string\|null}` | `{ca: CA}` |
| DELETE | `/cas/{id}` | admin | – | `{deletedCas: number, deletedCerts: number}` (cascades to sub-CAs and certs) |
| GET | `/cas/{id}/download/{file}` | all | – | file: `cert.pem`, `cert.der`, `chain.pem` (full chain: this CA + issuers up to root; for a root just the CA), `crl.pem`, `crl.der` |

Validity: `days` 1–7300, never beyond the parent CA's `notAfter`. `pathLen` null = unlimited.

## Certificates
| Method | Path | Who | Body | Response |
|---|---|---|---|---|
| GET | `/certs?caId=` | all | – | `Cert[]` (all CAs when caId omitted) |
| GET | `/cas/{caId}/certs/{serial}` | all | – | `Cert` |
| POST | `/cas/{caId}/certs` | all | `IssueRequest` | `{cert: Cert} & IssueResult` |
| POST | `/cas/{caId}/certs/{serial}/renew` | all | `RenewRequest` | `{cert: Cert} & IssueResult` |
| POST | `/cas/{caId}/certs/{serial}/revoke` | all | `{reason}` | `Cert` |
| GET | `/cas/{caId}/certs/{serial}/download/{file}` | all | – | `cert.pem`, `cert.der`, `chain.pem`, `fullchain.pem` |
| POST | `/csr/parse` | all | `{csr}` | `{subject: Subject, sans: SAN[], keyType: string}` |

```ts
interface IssueRequest { subject: Subject; sans: string[];      // DNS names (wildcards ok) or IPs, auto-detected
  includeCnInSans: boolean; profile: Profile; days: number /*1-3650*/; key: KeySpec;
  pkcs12Password?: string;  // if set and key is generated, a PKCS#12 bundle is returned too
}
interface RenewRequest { days: number; newKey?: { keyType: KeyType }; revokeOld: boolean; pkcs12Password?: string; }
```
### Self-signed certificates
Self-signed certificates use the reserved pseudo CA id **`self-signed`** in all certificate endpoints. No CA needs to exist, and both roles may use them:
- `POST /cas/self-signed/certs` takes an `IssueRequest`. The key source must be `generate`, `existing` or `paste`; `csr` returns 400. `chainPem` in the result is `""`.
- `GET /certs?caId=self-signed`, `GET /cas/self-signed/certs/{serial}` and `POST .../renew` work as usual. `revokeOld: true` returns 400.
- `POST .../revoke` returns 400, because there is no CRL.
- Downloads: `chain.pem` returns 404, and `fullchain.pem` returns the certificate alone.
- `/cas/self-signed` itself is not a CA and is not listed by `GET /cas`.

Revocation reasons: `unspecified`, `keyCompromise`, `caCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`.

## Public (no auth)
| Method | Path | Response |
|---|---|---|
| GET | `/crl/{caId}.crl` | DER CRL (used as CRL distribution point when `CRL_BASE_URL` is set) |
| GET | `/healthz` | `ok` |
