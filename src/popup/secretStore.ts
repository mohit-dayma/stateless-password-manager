import {
  type WrappedSecretKey,
  isWrappedSecretKey,
  normalizeSecretKey,
  unwrapSecretKey,
  wrapSecretKey,
} from "../core/secretKey.ts";

const WRAPPED_STORAGE_KEY = "wrappedSecretKeyV2";

export type StoredKeyState =
  | { kind: "none" }
  | { kind: "wrapped"; envelope: WrappedSecretKey };

/**
 * Loads the device-local 256-bit Secret Key envelope from chrome.storage.local.
 */
export async function loadStoredKeyState(): Promise<StoredKeyState> {
  try {
    const data = await chrome.storage.local.get(WRAPPED_STORAGE_KEY);
    const wrapped = data[WRAPPED_STORAGE_KEY];
    if (isWrappedSecretKey(wrapped)) {
      return { kind: "wrapped", envelope: wrapped };
    }
    return { kind: "none" };
  } catch {
    return { kind: "none" };
  }
}

/**
 * Encrypts the 256-bit Secret Key with AES-256-GCM (derived from masterPassword
 * via Argon2id 128 MiB) and saves only the ciphertext envelope to chrome.storage.local.
 */
export async function saveEncryptedSecretKey(
  rawKey: string,
  masterPassword: string
): Promise<{ normalizedKey: string; envelope: WrappedSecretKey }> {
  const normalizedKey = normalizeSecretKey(rawKey);
  if (!normalizedKey) {
    throw new Error(
      "Invalid Secret Key. Expected format: SPM2-XXXX-XXXX-... (256-bit)"
    );
  }
  const envelope = await wrapSecretKey(normalizedKey, masterPassword);
  await chrome.storage.local.set({ [WRAPPED_STORAGE_KEY]: envelope });
  return { normalizedKey, envelope };
}

/**
 * Unwraps an encrypted Secret Key envelope using masterPassword.
 * Returns null if the master password is incorrect.
 */
export async function unlockStoredSecretKey(
  envelope: WrappedSecretKey,
  masterPassword: string
): Promise<string | null> {
  return unwrapSecretKey(envelope, masterPassword);
}
