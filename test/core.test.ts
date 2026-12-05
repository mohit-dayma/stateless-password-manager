import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CHARSETS,
  PASSWORD_LENGTH,
  assessMasterStrength,
  buildCanonicalSalt,
  derivePasswordAsync,
  derivePasswordSync,
  getMasterFingerprint,
  getMasterFingerprintAsync,
} from "../src/core/crypto.ts";
import {
  isInsecureHttpUrl,
  isPunycodeDomain,
  isSafeFormAction,
  normalizeSite,
} from "../src/core/domain.ts";
import {
  decodeSecretKey,
  generateSecretKey,
  isWrappedSecretKey,
  maskSecretKey,
  normalizeSecretKey,
  unwrapSecretKey,
  wrapSecretKey,
} from "../src/core/secretKey.ts";

describe("normalizeSite", () => {
  it("normalizes schemes, subdomains, ports, and paths", () => {
    assert.equal(normalizeSite("https://GitHub.com/login?next=/"), "github.com");
    assert.equal(normalizeSite("http://www.github.com:8443/settings"), "github.com");
    assert.equal(normalizeSite("accounts.login.google.com"), "google.com");
    assert.equal(normalizeSite("  Example.ORG.  "), "example.org");
  });

  it("handles two-part public suffixes including previously missing ccTLDs", () => {
    assert.equal(normalizeSite("https://login.bbc.co.uk/auth"), "bbc.co.uk");
    assert.equal(normalizeSite("portal.example.co.in"), "example.co.in");
    assert.equal(normalizeSite("https://bank.com.pk/login"), "bank.com.pk");
    assert.equal(normalizeSite("https://evil.com.pk/login"), "evil.com.pk");
    assert.equal(normalizeSite("https://app.co.il/signin"), "app.co.il");
  });

  it("isolates multi-tenant private public suffixes", () => {
    assert.equal(normalizeSite("https://attacker.vercel.app/login"), "attacker.vercel.app");
    assert.equal(normalizeSite("https://yourapp.vercel.app/login"), "yourapp.vercel.app");
    assert.equal(normalizeSite("https://sub.alice.github.io/"), "alice.github.io");
    assert.equal(normalizeSite("https://bob.github.io/"), "bob.github.io");
    assert.equal(normalizeSite("https://site.netlify.app/"), "site.netlify.app");
  });

  it("preserves localhost and IP addresses", () => {
    assert.equal(normalizeSite("http://localhost:3000/login"), "localhost");
    assert.equal(normalizeSite("http://127.0.0.1:8080/admin"), "127.0.0.1");
    assert.equal(normalizeSite("http://[::1]:5173/"), "[::1]");
  });

  it("detects Punycode IDN domains and insecure HTTP URLs", () => {
    assert.equal(isPunycodeDomain("https://g\u0456thub.com/login"), true);
    assert.equal(isPunycodeDomain("https://github.com/login"), false);

    assert.equal(isInsecureHttpUrl("http://github.com/login"), true);
    assert.equal(isInsecureHttpUrl("https://github.com/login"), false);
    assert.equal(isInsecureHttpUrl("http://localhost:3000/login"), false);
    assert.equal(isInsecureHttpUrl("http://127.0.0.1:8080/"), false);
  });

  it("validates form action URLs against cross-site and insecure targets", () => {
    const page = "https://login.github.com/signin";
    assert.equal(isSafeFormAction("", page), true);
    assert.equal(isSafeFormAction("/session", page), true);
    assert.equal(isSafeFormAction("https://github.com/session", page), true);
    assert.equal(isSafeFormAction("https://evil.com/steal", page), false);
    assert.equal(isSafeFormAction("http://github.com/session", page), false);
    assert.equal(isSafeFormAction("javascript:alert(1)", page), false);
    assert.equal(
      isSafeFormAction("https://bob.github.io/steal", "https://alice.github.io/login"),
      false
    );
    assert.equal(
      isSafeFormAction("http://localhost:3000/login", "http://localhost:3000/"),
      true
    );
  });
});

describe("crypto derivation", () => {
  it("builds null-separated canonical salt with spec version", () => {
    assert.equal(
      buildCanonicalSalt("https://Login.GitHub.com/", " mohit@example.com ", 2),
      "stateless-pm-v1\x00github.com\x00mohit@example.com\x002"
    );
  });

  it("normalizes Unicode NFC consistently for master password and login", () => {
    const nfc = "caf\u00e9-correct-horse-battery";
    const nfd = "cafe\u0301-correct-horse-battery";
    const pw1 = derivePasswordSync({
      masterPassword: nfc,
      site: "github.com",
      login: "jos\u00e9@example.com",
      counter: 1,
    });
    const pw2 = derivePasswordSync({
      masterPassword: nfd,
      site: "github.com",
      login: "jose\u0301@example.com",
      counter: 1,
    });
    assert.equal(pw1, pw2);
  });

  it("derives deterministic 20-char passwords matching sync and async", async () => {
    const input = {
      masterPassword: "correct-horse-battery-staple",
      site: "https://login.github.com/",
      login: "mohit@example.com",
      counter: 1,
    };

    const syncPw = derivePasswordSync(input);
    const asyncPw = await derivePasswordAsync({
      ...input,
      site: "github.com",
    });

    assert.equal(syncPw, asyncPw);
    assert.equal(syncPw.length, PASSWORD_LENGTH);
    assert.ok([...syncPw].some((c) => CHARSETS.lower.includes(c)), "has lowercase");
    assert.ok([...syncPw].some((c) => CHARSETS.upper.includes(c)), "has uppercase");
    assert.ok([...syncPw].some((c) => CHARSETS.digit.includes(c)), "has digit");
    assert.ok([...syncPw].some((c) => CHARSETS.symbol.includes(c)), "has symbol");
  });

  it("changes output completely when counter, site, or master changes", () => {
    const base = {
      masterPassword: "correct-horse-battery-staple",
      site: "github.com",
      login: "mohit@example.com",
      counter: 1,
    };

    const pw1 = derivePasswordSync(base);
    const pw2 = derivePasswordSync({ ...base, counter: 2 });
    const pw3 = derivePasswordSync({ ...base, site: "gitlab.com" });
    const pw4 = derivePasswordSync({ ...base, masterPassword: base.masterPassword + "!" });

    assert.notEqual(pw1, pw2);
    assert.notEqual(pw1, pw3);
    assert.notEqual(pw1, pw4);
  });

  it("produces deterministic Argon2id 3-word master fingerprints matching sync and async", async () => {
    const fp1 = getMasterFingerprint("correct-horse-battery-staple");
    const fp2 = await getMasterFingerprintAsync("correct-horse-battery-staple");
    const fp3 = getMasterFingerprint("correct-horse-battery-stapl3");

    assert.equal(fp1.length, 3);
    assert.deepEqual(fp1, fp2);
    assert.notDeepEqual(fp1, fp3);
  });

  it("assesses master password strength and catches common patterns", () => {
    assert.equal(assessMasterStrength("short").level, "weak");
    assert.equal(assessMasterStrength("aaaaaaaaaaaa").level, "weak");
    assert.equal(assessMasterStrength("Password1234!").level, "weak");
    assert.equal(assessMasterStrength("P@ssw0rd2026!").level, "weak");
    assert.equal(assessMasterStrength("Qwerty123456!").level, "weak");
    assert.equal(assessMasterStrength("abcabcabcabc").level, "weak");
    assert.equal(assessMasterStrength("correct-horse-battery-staple!").level, "strong");
  });

  it("generates, validates, normalizes, and masks 256-bit Secret Keys", () => {
    const key = generateSecretKey();
    assert.match(key, /^SPM2(-[0-9A-HJKMNP-TV-Z]{4}){13}$/);

    const raw = decodeSecretKey(key);
    assert.ok(raw);
    assert.equal(raw.length, 32);

    // Tolerates lowercase, missing hyphens, and Crockford confusables (O->0, I/L->1)
    const messy = key.toLowerCase().replace(/-/g, " ").replace(/0/g, "o").replace(/1/g, "l");
    assert.equal(normalizeSecretKey(messy), key);

    assert.equal(normalizeSecretKey("SPM2-INVALID"), null);
    assert.equal(decodeSecretKey("SPM1-00000-00000-00000-00000-000000"), null);

    const masked = maskSecretKey(key);
    assert.ok(masked.startsWith("SPM2-••••"));
    assert.ok(masked.endsWith(key.slice(-4)));
  });

  it("mixes Secret Key into Argon2id derivation and fingerprint", async () => {
    const key1 = generateSecretKey();
    const key2 = generateSecretKey();
    const base = {
      masterPassword: "correct-horse-battery-staple",
      site: "github.com",
      login: "mohit@example.com",
      counter: 1,
    };

    const pwNoKey = derivePasswordSync(base);
    const pwKey1Sync = derivePasswordSync({ ...base, secretKey: key1 });
    const pwKey1Async = await derivePasswordAsync({ ...base, secretKey: key1 });
    const pwKey2 = derivePasswordSync({ ...base, secretKey: key2 });

    assert.equal(pwKey1Sync, pwKey1Async);
    assert.notEqual(pwKey1Sync, pwNoKey);
    assert.notEqual(pwKey1Sync, pwKey2);

    const fp1 = getMasterFingerprint(base.masterPassword, key1);
    const fp1Async = await getMasterFingerprintAsync(base.masterPassword, key1);
    const fp2 = getMasterFingerprint(base.masterPassword, key2);
    assert.deepEqual(fp1, fp1Async);
    assert.notDeepEqual(fp1, fp2);
  });

  it("wraps and unwraps 256-bit Secret Key with AES-256-GCM + Argon2id (128 MiB)", async () => {
    const key = generateSecretKey();
    const masterNfc = "caf\u00e9-correct-horse-battery";
    const masterNfd = "cafe\u0301-correct-horse-battery";

    const wrapped = await wrapSecretKey(key, masterNfc);
    assert.equal(isWrappedSecretKey(wrapped), true);
    assert.equal(wrapped.v, 2);
    assert.equal(wrapped.kdf, "argon2id");
    assert.equal(wrapped.m, 131072);
    assert.equal(wrapped.t, 3);
    assert.ok(!JSON.stringify(wrapped).includes(key));

    // Unwraps with NFC-equivalent master password
    const unwrapped = await unwrapSecretKey(wrapped, masterNfd);
    assert.equal(unwrapped, key);

    // Wrong master password fails authentication
    const wrong = await unwrapSecretKey(wrapped, "wrong-master-password");
    assert.equal(wrong, null);

    // Tampered ciphertext fails AES-GCM authentication
    const tampered = { ...wrapped, ct: "A" + wrapped.ct.slice(1) };
    assert.equal(await unwrapSecretKey(tampered, masterNfc), null);
  });
});
