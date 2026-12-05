// Client-side key type detection for pasted PEM (private keys and CSRs), used only to warn early.
// The server performs the authoritative check. Encrypted keys cannot be inspected here.

export const ALLOWED_KEY_TYPES_TEXT = "EC-P384, RSA-3072, RSA-4096 or ML-DSA-87";

const CURVES: Record<string, string> = {
  "2a8648ce3d030101": "EC-P192",
  "2b81040021": "EC-P224",
  "2a8648ce3d030107": "EC-P256",
  "2b81040022": "EC-P384",
  "2b81040023": "EC-P521",
};
const MLDSA: Record<string, string> = {
  "608648016503040311": "ML-DSA-44",
  "608648016503040312": "ML-DSA-65",
  "608648016503040313": "ML-DSA-87",
};
const OID_RSA = "2a864886f70d010101";
const OID_ED25519 = "2b6570";
const OID_ED448 = "2b6571";

const ALLOWED = new Set(["EC-P384", "RSA-3072", "RSA-4096", "ML-DSA-87"]);

/** Post-quantum (ML-DSA) signature key. */
export function isPostQuantum(t: string | undefined): boolean {
  return !!t && t.startsWith("ML-DSA-");
}

/** Separate hierarchies: post-quantum CAs sign only post-quantum keys, classic CAs only classic ones.
 * Mirrors the server rule; returns the error message or null. */
export function familyError(issuerKeyType: string | undefined, keyType: string): string | null {
  if (!issuerKeyType || isPostQuantum(issuerKeyType) === isPostQuantum(keyType)) return null;
  return isPostQuantum(issuerKeyType)
    ? `This is a post-quantum (${issuerKeyType}) CA: it can only sign ML-DSA-87 keys, not ${keyType}.`
    : `This is a classic (${issuerKeyType}) CA: it cannot sign post-quantum keys (${keyType}). Use a post-quantum CA.`;
}

/** Key types an issuer may sign (all of them when there is no issuer, e.g. self-signed or a root). */
export function keyTypesFor<T extends string>(issuerKeyType: string | undefined, all: T[]): T[] {
  return issuerKeyType ? all.filter((t) => !familyError(issuerKeyType, t)) : all;
}

/** True for key types that are no longer considered secure (RSA < 3072, EC below P-384). */
export function isWeakKeyType(t: string): boolean {
  if (t === "EC-P192" || t === "EC-P224" || t === "EC-P256") return true;
  const m = /^RSA-(\d+)$/.exec(t);
  return !!m && Number(m[1]) < 3072;
}

export type KeyCheck =
  | { status: "none" } // nothing to inspect (empty, encrypted, unrecognised)
  | { status: "ok"; keyType: string }
  | { status: "weak"; keyType: string; message: string }
  | { status: "unsupported"; keyType: string; message: string };

export function weakKeyMessage(t: string): string {
  return `${t} keys are no longer considered secure and are not accepted. Use ${ALLOWED_KEY_TYPES_TEXT}.`;
}

export function checkPemKey(pem: string): KeyCheck {
  const kt = detectKeyType(pem);
  if (!kt) return { status: "none" };
  if (ALLOWED.has(kt)) return { status: "ok", keyType: kt };
  if (isWeakKeyType(kt)) return { status: "weak", keyType: kt, message: weakKeyMessage(kt) };
  return {
    status: "unsupported",
    keyType: kt,
    message: `Key type ${kt} is not supported. Use ${ALLOWED_KEY_TYPES_TEXT}.`,
  };
}

/** Returns e.g. "EC-P256" or "RSA-2048", or null if it cannot be determined. */
export function detectKeyType(pem: string): string | null {
  const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem);
  if (!m) return null;
  const label = m[1];
  if (label === "ENCRYPTED PRIVATE KEY" || /Proc-Type:\s*4,ENCRYPTED/.test(m[2])) return null;
  if (!/PRIVATE KEY$|CERTIFICATE REQUEST$|^PUBLIC KEY$/.test(label)) return null;
  const b64 = m[2]
    .split(/\r?\n/)
    .filter((l) => !l.includes(":"))
    .join("")
    .replace(/\s+/g, "");
  let der: Uint8Array;
  try {
    der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
  const found = { oids: new Set<string>(), maxIntBits: 0 };
  try {
    walk(der, 0, der.length, found, 0);
  } catch {
    return null;
  }
  for (const oid of found.oids) if (CURVES[oid]) return CURVES[oid];
  for (const oid of found.oids) if (MLDSA[oid]) return MLDSA[oid];
  if (found.oids.has(OID_ED25519)) return "Ed25519";
  if (found.oids.has(OID_ED448)) return "Ed448";
  if ((found.oids.has(OID_RSA) || label === "RSA PRIVATE KEY") && found.maxIntBits > 0) {
    return `RSA-${found.maxIntBits}`;
  }
  return null;
}

type Found = { oids: Set<string>; maxIntBits: number };

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Parses DER TLVs in [start, end); throws if the bytes are not exactly a TLV sequence. */
function walk(d: Uint8Array, start: number, end: number, f: Found, depth: number): void {
  if (depth > 12) throw new Error("too deep");
  let p = start;
  while (p < end) {
    const tag = d[p++];
    if ((tag & 0x1f) === 0x1f) throw new Error("high tag");
    if (p >= end) throw new Error("truncated");
    let len = d[p++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error("bad length");
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + d[p++];
    }
    const cEnd = p + len;
    if (cEnd > end) throw new Error("overflow");
    const content = d.subarray(p, cEnd);
    if (tag & 0x20) {
      walk(d, p, cEnd, f, depth + 1); // constructed (SEQUENCE, SET, [n])
    } else if (tag === 0x06) {
      f.oids.add(hex(content));
    } else if (tag === 0x02) {
      let i = 0;
      while (i < content.length - 1 && content[i] === 0) i++;
      const bits = content.length - i > 0 ? (content.length - i - 1) * 8 + (32 - Math.clz32(content[i])) : 0;
      f.maxIntBits = Math.max(f.maxIntBits, bits);
    } else if (tag === 0x04 || tag === 0x03) {
      // OCTET STRING / BIT STRING may encapsulate DER (PKCS#8 key, SPKI key); try, ignore failure.
      const s = tag === 0x03 ? p + 1 : p;
      const snapshot = { oids: new Set(f.oids), maxIntBits: f.maxIntBits };
      try {
        if (s < cEnd) walk(d, s, cEnd, snapshot, depth + 1);
        f.oids = snapshot.oids;
        f.maxIntBits = snapshot.maxIntBits;
      } catch {
        /* opaque data */
      }
    }
    p = cEnd;
  }
}
