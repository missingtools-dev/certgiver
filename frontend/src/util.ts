// Small helpers: downloads, formatting, validation.

export function downloadText(filename: string, text: string, mime = "application/x-pem-file") {
  downloadBlob(filename, new Blob([text], { type: mime }));
}

export function downloadBase64(filename: string, b64: string, mime = "application/x-pkcs12") {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  downloadBlob(filename, new Blob([bytes], { type: mime }));
}

export function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Turns a CN like "*.example.com" into a safe file stem "wildcard.example.com". */
export function fileStem(name: string): string {
  const s = name
    .trim()
    .replace(/^\*\./, "wildcard.")
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return s || "certificate";
}

export function fmtDate(iso?: string | null): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
}

export function fmtDateTime(iso?: string | null): string {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function daysUntil(iso: string): number {
  return Math.floor((new Date(iso).getTime() - Date.now()) / 86_400_000);
}

const IPV4 =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DNS_LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;

export function isIP(v: string): boolean {
  if (IPV4.test(v)) return true;
  // loose IPv6 check: hex groups and colons, at least two colons
  return /^[0-9A-Fa-f:.]+$/.test(v) && (v.match(/:/g) || []).length >= 2;
}

/** Returns an error message, or null if the value is an acceptable DNS name / wildcard / IP. */
export function validateSan(raw: string): string | null {
  const v = raw.trim();
  if (!v) return "Empty value";
  if (isIP(v)) return null;
  if (v.length > 253) return "Name too long";
  const labels = v.split(".");
  for (let i = 0; i < labels.length; i++) {
    const l = labels[i];
    if (l === "*") {
      if (i !== 0) return "Wildcard only allowed as the left-most label";
      if (labels.length < 3) return "Wildcard needs at least two labels after it (e.g. *.example.com)";
      continue;
    }
    if (l.includes("*")) return "Partial wildcards (e.g. ab*.example.com) are not allowed";
    if (!DNS_LABEL.test(l)) return `Invalid label "${l}"`;
  }
  return null;
}

export const PROFILE_LABELS: Record<string, string> = {
  server: "TLS server",
  client: "TLS client",
  "server+client": "TLS server + client",
};

export const REASON_LABELS: Record<string, string> = {
  unspecified: "Unspecified",
  keyCompromise: "Key compromise",
  caCompromise: "CA compromise",
  affiliationChanged: "Affiliation changed",
  superseded: "Superseded",
  cessationOfOperation: "Cessation of operation",
};
