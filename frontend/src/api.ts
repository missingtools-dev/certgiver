// Typed client for the CertGiver REST API (see docs/API.md).

export type Role = "admin" | "cert_manager";
export type KeyType = "EC-P384" | "RSA-3072" | "RSA-4096" | "ML-DSA-87";

export interface User {
  id: string;
  username: string;
  role: Role;
  disabled: boolean;
  mustChangePassword: boolean;
  isRecovery: boolean;
  createdAt: string;
}

export interface Subject {
  commonName: string;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  state?: string;
  locality?: string;
  email?: string;
}

export type KeySpec =
  | { source: "generate"; keyType: KeyType; name?: string }
  | { source: "existing"; keyId: string }
  | { source: "paste"; pem: string; passphrase?: string; name?: string }
  | { source: "csr"; csr: string };

export interface KeyUsage {
  kind: "ca" | "cert";
  caId: string;
  serial?: string;
  label: string;
  at: string;
}

export interface KeyRecord {
  id: string;
  name: string;
  keyType: string;
  source: "generated" | "provided";
  createdAt: string;
  createdBy: string;
  usage: KeyUsage[];
  deletable: boolean;
  usedByCA: boolean;
  /** Insecure algorithm (e.g. EC-P256, RSA-2048): kept, but cannot be used for anything new. */
  weakKey: boolean;
  publicKeyPem: string;
  fingerprint: string;
}

export interface CA {
  id: string;
  parentId: string | null;
  name: string;
  subject: Subject;
  subjectDn: string;
  issuerDn: string;
  keyId: string;
  keyType: string;
  origin: "created" | "imported";
  isRoot: boolean;
  notBefore: string;
  notAfter: string;
  serial: string;
  pathLen: number | null;
  certCount: number;
  childCount: number;
  createdAt: string;
  createdBy: string;
  fingerprint: string;
  crlUrl?: string;
  /** Insecure key algorithm: can revoke and publish CRLs, but cannot issue. */
  weakKey: boolean;
}

export type Profile = "server" | "client" | "server+client";
export interface SAN {
  type: "DNS" | "IP";
  value: string;
}

export type CertStatus = "valid" | "revoked" | "expired";

export interface Cert {
  caId: string;
  serial: string;
  commonName: string;
  subject: Subject;
  subjectDn: string;
  sans: SAN[];
  profile: Profile;
  keyId: string | null;
  keySource: "generated" | "existing" | "provided" | "csr";
  keyType: string;
  notBefore: string;
  notAfter: string;
  status: CertStatus;
  revokedAt?: string;
  revocationReason?: string;
  createdAt: string;
  createdBy: string;
  renewedFrom?: string;
  renewedTo?: string;
  fingerprint: string;
  selfSigned: boolean;
  /** Insecure key algorithm: renew only with a new key. */
  weakKey: boolean;
}

/** Pseudo CA id under which self-signed certificates live. */
export const SELF_SIGNED = "self-signed";

export interface IssueResult {
  certificatePem: string;
  chainPem: string;
  privateKeyPem?: string;
  pkcs12Base64?: string;
}

export interface Settings {
  privateKeyDownloads: "DISABLED" | "ADMIN_ONLY";
  keyEncryption: "NONE" | "AES256-GCM" | "AWS-KMS";
  keyTypes: KeyType[];
  minPasswordLength: number;
  maxCertDays: number;
  maxCaDays: number;
  crlBaseUrl: string | null;
}

export interface IssueRequest {
  subject: Subject;
  sans: string[];
  includeCnInSans: boolean;
  profile: Profile;
  days: number;
  key: KeySpec;
  pkcs12Password?: string;
}

export interface RenewRequest {
  days: number;
  newKey?: { keyType: KeyType };
  revokeOld: boolean;
  pkcs12Password?: string;
}

export const REVOCATION_REASONS = [
  "unspecified",
  "keyCompromise",
  "caCompromise",
  "affiliationChanged",
  "superseded",
  "cessationOfOperation",
] as const;
export type RevocationReason = (typeof REVOCATION_REASONS)[number];

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function redirect(path: string) {
  if (window.location.pathname !== path) {
    window.location.assign(path);
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-CertGiver"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const msg =
      data && typeof data === "object" && "error" in data
        ? String((data as { error: unknown }).error)
        : `${res.status} ${res.statusText}`;
    const isAuthCall = path === "/auth/login" || path === "/auth/me";
    if (res.status === 401 && !isAuthCall) redirect("/login");
    if (res.status === 403 && msg === "password_change_required") redirect("/change-password");
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const api = {
  // auth
  login: (username: string, password: string) =>
    request<{ user: User }>("POST", "/auth/login", { username, password }),
  logout: () => request<object>("POST", "/auth/logout"),
  me: () => request<{ user: User; settings: Settings }>("GET", "/auth/me"),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ user: User }>("POST", "/auth/change-password", { currentPassword, newPassword }),

  // users
  listUsers: () => request<User[]>("GET", "/users"),
  createUser: (username: string, password: string, role: Role) =>
    request<User>("POST", "/users", { username, password, role }),
  updateUser: (id: string, patch: { role?: Role; disabled?: boolean }) =>
    request<User>("PATCH", `/users/${enc(id)}`, patch),
  resetPassword: (id: string, password: string) =>
    request<User>("POST", `/users/${enc(id)}/reset-password`, { password }),
  deleteUser: (id: string) => request<object>("DELETE", `/users/${enc(id)}`),

  // keys
  listKeys: () => request<KeyRecord[]>("GET", "/keys"),
  createKey: (spec: KeySpec) =>
    request<{ key: KeyRecord; privateKeyPem?: string }>("POST", "/keys", spec),
  deleteKey: (id: string) => request<object>("DELETE", `/keys/${enc(id)}`),
  keyDownloadUrl: (id: string) => `/api/keys/${enc(id)}/download`,

  // CAs
  listCAs: () => request<CA[]>("GET", "/cas"),
  getCA: (id: string) => request<CA>("GET", `/cas/${enc(id)}`),
  createCA: (body: {
    parentId: string | null;
    subject: Subject;
    days: number;
    pathLen: number | null;
    key: KeySpec;
  }) =>
    request<{ ca: CA; certificatePem: string; chainPem: string; privateKeyPem?: string }>(
      "POST",
      "/cas",
      body,
    ),
  importCA: (body: {
    certificatePem: string;
    chainPem?: string;
    key: { pem: string; passphrase?: string };
    parentId?: string | null;
  }) => request<{ ca: CA }>("POST", "/cas/import", body),
  deleteCA: (id: string) =>
    request<{ deletedCas: number; deletedCerts: number }>("DELETE", `/cas/${enc(id)}`),
  caDownloadUrl: (id: string, file: string) => `/api/cas/${enc(id)}/download/${file}`,

  // certs
  listCerts: (caId?: string) =>
    request<Cert[]>("GET", caId ? `/certs?caId=${enc(caId)}` : "/certs"),
  getCert: (caId: string, serial: string) =>
    request<Cert>("GET", `/cas/${enc(caId)}/certs/${enc(serial)}`),
  issueCert: (caId: string, body: IssueRequest) =>
    request<{ cert: Cert } & IssueResult>("POST", `/cas/${enc(caId)}/certs`, body),
  renewCert: (caId: string, serial: string, body: RenewRequest) =>
    request<{ cert: Cert } & IssueResult>(
      "POST",
      `/cas/${enc(caId)}/certs/${enc(serial)}/renew`,
      body,
    ),
  revokeCert: (caId: string, serial: string, reason: RevocationReason) =>
    request<Cert>("POST", `/cas/${enc(caId)}/certs/${enc(serial)}/revoke`, { reason }),
  certDownloadUrl: (caId: string, serial: string, file: string) =>
    `/api/cas/${enc(caId)}/certs/${enc(serial)}/download/${file}`,
  parseCsr: (csr: string) =>
    request<{ subject: Subject; sans: SAN[]; keyType: string }>("POST", "/csr/parse", { csr }),
};

function enc(s: string) {
  return encodeURIComponent(s);
}

export function errorMessage(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}
