import { argon2idAsync } from "@noble/hashes/argon2.js";

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SECRET_KEY_PREFIX = "SPM2";
const SECRET_KEY_BYTES = 32; // 256-bit secret key (128-bit post-quantum security)
const SECRET_KEY_B32_LEN = 52; // ceil(256 / 5) = 52 chars (4 trailing padding bits = 0)

const WRAP_AAD = new TextEncoder().encode("stateless-pm-v1:wrap");
const WRAP_SALT_PREFIX = new TextEncoder().encode("stateless-pm-v1:wrap\0");
const WRAP_ARGON2_PARAMS = {
  m: 131072, // 128 MiB
  t: 3,
  p: 1,
  dkLen: 32,
} as const;

export interface WrappedSecretKey {
  v: 2;
  kdf: "argon2id";
  m: number;
  t: number;
  p: number;
  salt: string;
  iv: string;
  ct: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> | null {
  try {
    const bin = atob(b64);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(a.length + b.length));
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export function isWrappedSecretKey(value: unknown): value is WrappedSecretKey {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    v.v === 2 &&
    v.kdf === "argon2id" &&
    typeof v.m === "number" &&
    typeof v.t === "number" &&
    typeof v.p === "number" &&
    typeof v.salt === "string" &&
    typeof v.iv === "string" &&
    typeof v.ct === "string"
  );
}

function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";

  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD_ALPHABET[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += CROCKFORD_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return out;
}

function formatBase32Body(b32: string): string {
  // 13 uniform 4-char groups = 52 chars -> SPM2-XXXX-XXXX-...-XXXX
  const groups: string[] = [];
  for (let i = 0; i < b32.length; i += 4) {
    groups.push(b32.slice(i, i + 4));
  }
  return `${SECRET_KEY_PREFIX}-${groups.join("-")}`;
}

/**
 * Generates a cryptographically random 256-bit Secret Key formatted in
 * Crockford Base32: SPM2-XXXX-XXXX-... (13 groups of 4 chars)
 */
export function generateSecretKey(): string {
  const bytes = new Uint8Array(SECRET_KEY_BYTES);
  crypto.getRandomValues(bytes);
  try {
    return formatBase32Body(encodeBase32(bytes));
  } finally {
    bytes.fill(0);
  }
}

/**
 * Decodes a user-provided Secret Key into its raw 32-byte (256-bit) value.
 * Accepts flexible whitespace/hyphens and Crockford confusables (O->0, I/L->1).
 * Returns null if the key is invalid.
 */
export function decodeSecretKey(raw: string): Uint8Array | null {
  const cleaned = raw.trim().toUpperCase().replace(/[\s-]+/g, "");
  if (!cleaned.startsWith(SECRET_KEY_PREFIX)) return null;

  const bodyRaw = cleaned.slice(SECRET_KEY_PREFIX.length);
  if (bodyRaw.length !== SECRET_KEY_B32_LEN) return null;

  let bits = 0;
  let value = 0;
  const out = new Uint8Array(SECRET_KEY_BYTES);
  let outIdx = 0;

  for (let i = 0; i < bodyRaw.length; i++) {
    let ch = bodyRaw[i]!;
    if (ch === "O") ch = "0";
    else if (ch === "I" || ch === "L") ch = "1";

    const idx = CROCKFORD_ALPHABET.indexOf(ch);
    if (idx === -1) return null;

    value = (value << 5) | idx;
    bits += 5;

    if (bits >= 8) {
      if (outIdx >= SECRET_KEY_BYTES) return null;
      out[outIdx++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }

  // Remaining 4 padding bits must be zero for canonical encoding
  if (outIdx !== SECRET_KEY_BYTES || (value & ((1 << bits) - 1)) !== 0) {
    return null;
  }

  return out;
}

/**
 * Validates and formats a Secret Key into canonical SPM2-XXXX-... form.
 * Returns null if invalid.
 */
export function normalizeSecretKey(raw: string): string | null {
  const bytes = decodeSecretKey(raw);
  if (!bytes) return null;
  try {
    return formatBase32Body(encodeBase32(bytes));
  } finally {
    bytes.fill(0);
  }
}

/**
 * Masks a Secret Key for display while keeping the prefix and last 4 chars visible.
 */
export function maskSecretKey(key: string): string {
  const norm = normalizeSecretKey(key);
  if (!norm) return `${SECRET_KEY_PREFIX}-••••-••••-••••-••••-••••-••••`;
  return `${SECRET_KEY_PREFIX}-••••-••••-••••-••••-••••-${norm.slice(-4)}`;
}

/**
 * Encrypts a 256-bit Secret Key at rest with AES-256-GCM using a key derived
 * from the master password via Argon2id (128 MiB, t=3).
 */
export async function wrapSecretKey(
  rawSecretKey: string,
  masterPassword: string
): Promise<WrappedSecretKey> {
  const secretBytes = decodeSecretKey(rawSecretKey);
  if (!secretBytes) {
    throw new Error("Invalid Secret Key format.");
  }
  if (!masterPassword) {
    secretBytes.fill(0);
    throw new Error("Master password is required to encrypt the Secret Key.");
  }

  const salt = new Uint8Array(new ArrayBuffer(16));
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  let kekBytes: Uint8Array | null = null;
  try {
    const fullSalt = concatBytes(WRAP_SALT_PREFIX, salt);
    kekBytes = await argon2idAsync(
      masterPassword.normalize("NFC"),
      fullSalt,
      WRAP_ARGON2_PARAMS
    );
    const kekCopy = new Uint8Array(new ArrayBuffer(kekBytes.length));
    kekCopy.set(kekBytes);
    const aesKey = await crypto.subtle.importKey(
      "raw",
      kekCopy,
      { name: "AES-GCM" },
      false,
      ["encrypt"]
    );
    kekCopy.fill(0);

    const plaintext = new Uint8Array(new ArrayBuffer(secretBytes.length));
    plaintext.set(secretBytes);
    try {
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: WRAP_AAD },
        aesKey,
        plaintext
      );
      return {
        v: 2,
        kdf: "argon2id",
        m: WRAP_ARGON2_PARAMS.m,
        t: WRAP_ARGON2_PARAMS.t,
        p: WRAP_ARGON2_PARAMS.p,
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        ct: bytesToBase64(new Uint8Array(ciphertext)),
      };
    } finally {
      plaintext.fill(0);
    }
  } finally {
    secretBytes.fill(0);
    kekBytes?.fill(0);
  }
}

/**
 * Decrypts a wrapped Secret Key using the master password.
 * Returns the canonical SPM1-... string on success, or null if the master
 * password is wrong or the envelope is corrupted/tampered.
 */
export async function unwrapSecretKey(
  wrapped: WrappedSecretKey,
  masterPassword: string
): Promise<string | null> {
  if (!isWrappedSecretKey(wrapped) || !masterPassword) return null;
  if (
    !Number.isInteger(wrapped.m) ||
    wrapped.m < 16384 ||
    wrapped.m > 262144 ||
    !Number.isInteger(wrapped.t) ||
    wrapped.t < 1 ||
    wrapped.t > 16 ||
    !Number.isInteger(wrapped.p) ||
    wrapped.p < 1 ||
    wrapped.p > 4
  ) {
    return null;
  }

  const salt = base64ToBytes(wrapped.salt);
  const iv = base64ToBytes(wrapped.iv);
  const ct = base64ToBytes(wrapped.ct);
  if (!salt || salt.length !== 16 || !iv || iv.length !== 12 || !ct || ct.length < SECRET_KEY_BYTES + 16) {
    return null;
  }

  let kekBytes: Uint8Array | null = null;
  try {
    const fullSalt = concatBytes(WRAP_SALT_PREFIX, salt);
    kekBytes = await argon2idAsync(masterPassword.normalize("NFC"), fullSalt, {
      m: wrapped.m,
      t: wrapped.t,
      p: wrapped.p,
      dkLen: 32,
    });
    const kekCopy = new Uint8Array(new ArrayBuffer(kekBytes.length));
    kekCopy.set(kekBytes);
    const aesKey = await crypto.subtle.importKey(
      "raw",
      kekCopy,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    kekCopy.fill(0);

    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: WRAP_AAD },
      aesKey,
      ct
    );
    const plainBytes = new Uint8Array(plainBuf);
    try {
      if (plainBytes.length !== SECRET_KEY_BYTES) return null;
      return formatBase32Body(encodeBase32(plainBytes));
    } finally {
      plainBytes.fill(0);
    }
  } catch {
    return null;
  } finally {
    kekBytes?.fill(0);
  }
}
