import { argon2id, argon2idAsync } from "@noble/hashes/argon2.js";
import { normalizeSite } from "./domain.ts";
import { decodeSecretKey } from "./secretKey.ts";

export const SPEC_VERSION = "stateless-pm-v1";

export const CHARSETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digit: "0123456789",
  symbol: "!@#$%^&*()-_=+",
} as const;

export const ALL_CHARS =
  CHARSETS.lower + CHARSETS.upper + CHARSETS.digit + CHARSETS.symbol;

export const PASSWORD_LENGTH = 20;

export const ARGON2_PARAMS = {
  t: 2,
  m: 65536, // 64 MiB
  p: 1,
  dkLen: 32, // 256-bit seed -> 128-bit post-quantum security
} as const;

export const FINGERPRINT_ARGON2_PARAMS = {
  t: 1,
  m: 16384, // 16 MiB memory-hard fingerprint KDF (blocks fast SHA-256 oracle attacks)
  p: 1,
  dkLen: 16,
} as const;

const FINGERPRINT_SALT = `${SPEC_VERSION}:fp\0master-fingerprint`;

const FINGERPRINT_WORDS = [
  "acorn", "amber", "atlas", "birch", "blaze", "brook", "cedar", "cinder",
  "cliff", "cloud", "comet", "coral", "crest", "delta", "drift", "dusk",
  "ember", "falcon", "fern", "fjord", "flame", "flint", "frost", "glade",
  "glint", "grove", "haven", "hazel", "heron", "ivory", "jasper", "kestrel",
  "lagoon", "larch", "lotus", "lunar", "maple", "marsh", "meadow", "mist",
  "moss", "nebula", "nova", "oak", "onyx", "orbit", "otter", "pebble",
  "pine", "prism", "pulse", "quartz", "raven", "reef", "ridge", "river",
  "sage", "sierra", "solar", "spark", "spruce", "stone", "summit", "zephyr",
] as const;

const FINGERPRINT_COLORS = [
  "#60a5fa", // blue
  "#34d399", // emerald
  "#fbbf24", // amber
  "#c084fc", // purple
  "#fb7185", // rose
  "#22d3ee", // cyan
] as const;

export interface DeriveInput {
  masterPassword: string;
  site: string;
  login: string;
  counter: number;
  /** Optional 256-bit local Secret Key (SPM2-...) mixed via Argon2's native key (K) parameter. */
  secretKey?: string;
}

export interface FingerprintChip {
  word: string;
  color: string;
}

export interface MasterStrength {
  level: "weak" | "fair" | "strong";
  warning: string;
}

export function buildCanonicalSalt(
  site: string,
  login: string,
  counter: number
): string {
  const normSite = normalizeSite(site);
  const normLogin = login.trim().normalize("NFC");
  const safeCounter = Number.isInteger(counter) && counter >= 1 ? counter : 1;
  return `${SPEC_VERSION}\0${normSite}\0${normLogin}\0${safeCounter}`;
}

const COMMON_WEAK_TOKENS = [
  "password", "passphrase", "passcode", "qwerty", "qwertz", "azerty",
  "asdfgh", "zxcvbn", "letmein", "welcome", "admin", "administrator",
  "iloveyou", "monkey", "dragon", "football", "baseball", "master",
  "shadow", "sunshine", "princess", "superman", "batman", "trustno",
  "changeme", "secret", "login", "access", "default", "stateless",
] as const;

const KEYBOARD_ROWS = [
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1234567890",
  "`1234567890-=",
] as const;

function normalizeLeet(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/[1!|]/g, "i")
    .replace(/3/g, "e")
    .replace(/[@4]/g, "a")
    .replace(/[$5]/g, "s")
    .replace(/7/g, "t")
    .replace(/8/g, "b")
    .replace(/9/g, "g");
}

function hasSequentialRun(chars: string[], runLen = 4): boolean {
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < chars.length; i++) {
    const prev = chars[i - 1]!.toLowerCase().charCodeAt(0);
    const curr = chars[i]!.toLowerCase().charCodeAt(0);
    if (curr === prev + 1) {
      asc++;
      desc = 1;
    } else if (curr === prev - 1) {
      desc++;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= runLen || desc >= runLen) return true;
  }
  return false;
}

function hasKeyboardWalk(lower: string, runLen = 4): boolean {
  for (const row of KEYBOARD_ROWS) {
    const rev = row.split("").reverse().join("");
    for (let i = 0; i <= row.length - runLen; i++) {
      if (lower.includes(row.slice(i, i + runLen)) || lower.includes(rev.slice(i, i + runLen))) {
        return true;
      }
    }
  }
  return false;
}

function hasRepeatedChunk(lower: string): boolean {
  // Detects strings mostly composed of a repeated 2..6 char chunk (e.g. "abcabcabc", "passpasspass")
  const compact = lower.replace(/\s+/g, "");
  for (let size = 2; size <= 6; size++) {
    if (compact.length < size * 2) continue;
    const chunk = compact.slice(0, size);
    const repeated = chunk.repeat(Math.ceil(compact.length / size)).slice(0, compact.length);
    if (repeated === compact) return true;
  }
  return false;
}

/**
 * Estimates master passphrase strength to warn/block weak passphrases
 * that could be brute-forced offline if the browser profile is stolen.
 */
export function assessMasterStrength(masterPassword: string): MasterStrength {
  const normalized = masterPassword.normalize("NFC");
  const chars = Array.from(normalized);
  const len = chars.length;
  const lower = normalized.toLowerCase();
  const leet = normalizeLeet(normalized);

  let pool = 0;
  if (/[a-z]/.test(normalized)) pool += 26;
  if (/[A-Z]/.test(normalized)) pool += 26;
  if (/[0-9]/.test(normalized)) pool += 10;
  if (/\s/.test(normalized)) pool += 1;
  if (/[^a-zA-Z0-9\s]/.test(normalized)) pool += 32;

  const uniqueChars = new Set(chars).size;
  const entropyBits = pool > 0 ? len * Math.log2(pool) : 0;

  if (len < 12 || uniqueChars < 6 || entropyBits < 60) {
    return {
      level: "weak",
      warning: "Weak master password — use 14+ chars or a 4+ word passphrase",
    };
  }

  if (hasRepeatedChunk(lower) || uniqueChars / len < 0.35) {
    return {
      level: "weak",
      warning: "Weak master password — avoid repeated patterns or characters",
    };
  }

  // Strip common weak tokens and check if too little independent entropy remains
  let remainder = leet.replace(/[^a-z0-9]/g, "");
  for (const token of COMMON_WEAK_TOKENS) {
    if (remainder.includes(token)) {
      remainder = remainder.split(token).join("");
    }
  }
  const hadCommonToken = remainder.length < leet.replace(/[^a-z0-9]/g, "").length;
  if (hadCommonToken && remainder.length < 8) {
    return {
      level: "weak",
      warning: "Weak master password — contains a common password pattern",
    };
  }

  if ((hasSequentialRun(chars, 4) || hasKeyboardWalk(lower, 4)) && len < 18) {
    return {
      level: "weak",
      warning: "Weak master password — avoid keyboard walks or sequences (1234, qwerty)",
    };
  }

  if (len < 16 || entropyBits < 80 || hadCommonToken) {
    return {
      level: "fair",
      warning: "Fair master password — longer passphrases resist offline cracking better",
    };
  }
  return { level: "strong", warning: "" };
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]!);
  }
  return n;
}

/**
 * Deterministically maps a 256-bit seed into a 20-char password containing
 * at least one lowercase, uppercase, digit, and safe symbol, shuffled with Fisher-Yates.
 */
export function renderPasswordFromSeed(seed: Uint8Array): string {
  let entropy = bytesToBigInt(seed);

  const take = (pool: string): string => {
    const len = BigInt(pool.length);
    const idx = Number(entropy % len);
    entropy = entropy / len;
    return pool[idx]!;
  };

  const chars: string[] = [
    take(CHARSETS.lower),
    take(CHARSETS.upper),
    take(CHARSETS.digit),
    take(CHARSETS.symbol),
  ];

  while (chars.length < PASSWORD_LENGTH) {
    chars.push(take(ALL_CHARS));
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = Number(entropy % BigInt(i + 1));
    entropy = entropy / BigInt(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join("");
}

function chipsFromDigest(digest: Uint8Array): FingerprintChip[] {
  const chips: FingerprintChip[] = [];
  for (let i = 0; i < 3; i++) {
    const word = FINGERPRINT_WORDS[digest[i * 2]! % FINGERPRINT_WORDS.length]!;
    const color =
      FINGERPRINT_COLORS[digest[i * 2 + 1]! % FINGERPRINT_COLORS.length]!;
    chips.push({ word, color });
  }
  return chips;
}

function resolveSecretKeyBytes(secretKey?: string): Uint8Array | undefined {
  if (!secretKey) return undefined;
  const decoded = decodeSecretKey(secretKey);
  if (!decoded) {
    throw new Error("Invalid Secret Key format.");
  }
  return decoded;
}

/**
 * Computes a 3-word colored fingerprint using memory-hard Argon2id
 * so shoulder-surfing the chips cannot be used as a fast SHA-256 cracking oracle.
 */
export function getMasterFingerprint(
  masterPassword: string,
  secretKey?: string
): FingerprintChip[] {
  const keyBytes = resolveSecretKeyBytes(secretKey);
  const digest = argon2id(
    masterPassword.normalize("NFC"),
    FINGERPRINT_SALT,
    keyBytes ? { ...FINGERPRINT_ARGON2_PARAMS, key: keyBytes } : FINGERPRINT_ARGON2_PARAMS
  );
  try {
    return chipsFromDigest(digest);
  } finally {
    digest.fill(0);
    keyBytes?.fill(0);
  }
}

/**
 * Non-blocking Argon2id fingerprint for browser UI.
 */
export async function getMasterFingerprintAsync(
  masterPassword: string,
  secretKey?: string
): Promise<FingerprintChip[]> {
  const keyBytes = resolveSecretKeyBytes(secretKey);
  try {
    const digest = await argon2idAsync(
      masterPassword.normalize("NFC"),
      FINGERPRINT_SALT,
      keyBytes ? { ...FINGERPRINT_ARGON2_PARAMS, key: keyBytes } : FINGERPRINT_ARGON2_PARAMS
    );
    try {
      return chipsFromDigest(digest);
    } finally {
      digest.fill(0);
    }
  } finally {
    keyBytes?.fill(0);
  }
}

/**
 * Synchronous Argon2id derivation (useful for tests/CLI).
 */
export function derivePasswordSync(input: DeriveInput): string {
  const salt = buildCanonicalSalt(input.site, input.login, input.counter);
  const keyBytes = resolveSecretKeyBytes(input.secretKey);
  try {
    const seed = argon2id(
      input.masterPassword.normalize("NFC"),
      salt,
      keyBytes ? { ...ARGON2_PARAMS, key: keyBytes } : ARGON2_PARAMS
    );
    try {
      return renderPasswordFromSeed(seed);
    } finally {
      seed.fill(0);
    }
  } finally {
    keyBytes?.fill(0);
  }
}

/**
 * Non-blocking Argon2id derivation for browser UI (yields to event loop).
 */
export async function derivePasswordAsync(input: DeriveInput): Promise<string> {
  const salt = buildCanonicalSalt(input.site, input.login, input.counter);
  const keyBytes = resolveSecretKeyBytes(input.secretKey);
  try {
    const seed = await argon2idAsync(
      input.masterPassword.normalize("NFC"),
      salt,
      keyBytes ? { ...ARGON2_PARAMS, key: keyBytes } : ARGON2_PARAMS
    );
    try {
      return renderPasswordFromSeed(seed);
    } finally {
      seed.fill(0);
    }
  } finally {
    keyBytes?.fill(0);
  }
}
