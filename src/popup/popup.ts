import {
  CHARSETS,
  assessMasterStrength,
  derivePasswordAsync,
  getMasterFingerprintAsync,
} from "../core/crypto.ts";
import { isPunycodeDomain, normalizeSite } from "../core/domain.ts";
import {
  generateSecretKey,
  maskSecretKey,
  normalizeSecretKey,
} from "../core/secretKey.ts";
import { fillActiveTabPassword, readActiveTabContext } from "./pageBridge.ts";
import {
  type StoredKeyState,
  loadStoredKeyState,
  saveEncryptedSecretKey,
  unlockStoredSecretKey,
} from "./secretStore.ts";

const keyBadgeBtn = document.getElementById("keyBadgeBtn") as HTMLButtonElement;
const setupView = document.getElementById("setupView") as HTMLElement;
const setupMasterInput = document.getElementById("setupMasterInput") as HTMLInputElement;
const setupStrengthHintEl = document.getElementById("setupStrengthHint") as HTMLDivElement;
const setupMasterConfirmInput = document.getElementById("setupMasterConfirmInput") as HTMLInputElement;
const setupMatchHintEl = document.getElementById("setupMatchHint") as HTMLDivElement;
const newKeyDisplay = document.getElementById("newKeyDisplay") as HTMLDivElement;
const regenKeyBtn = document.getElementById("regenKeyBtn") as HTMLButtonElement;
const copyNewKeyBtn = document.getElementById("copyNewKeyBtn") as HTMLButtonElement;
const backupConfirm = document.getElementById("backupConfirm") as HTMLInputElement;
const saveNewKeyBtn = document.getElementById("saveNewKeyBtn") as HTMLButtonElement;
const importKeyInput = document.getElementById("importKeyInput") as HTMLInputElement;
const importKeyBtn = document.getElementById("importKeyBtn") as HTMLButtonElement;
const setupErrorEl = document.getElementById("setupError") as HTMLDivElement;

const keyPanel = document.getElementById("keyPanel") as HTMLElement;
const savedKeyDisplay = document.getElementById("savedKeyDisplay") as HTMLDivElement;
const keyPanelMasterInput = document.getElementById("keyPanelMasterInput") as HTMLInputElement;
const toggleKeyRevealBtn = document.getElementById("toggleKeyRevealBtn") as HTMLButtonElement;
const copySavedKeyBtn = document.getElementById("copySavedKeyBtn") as HTMLButtonElement;
const closeKeyPanelBtn = document.getElementById("closeKeyPanelBtn") as HTMLButtonElement;
const replaceKeyInput = document.getElementById("replaceKeyInput") as HTMLInputElement;
const replaceKeyBtn = document.getElementById("replaceKeyBtn") as HTMLButtonElement;
const keyPanelStatus = document.getElementById("keyPanelStatus") as HTMLDivElement;

const mainView = document.getElementById("mainView") as HTMLDivElement;
const form = document.getElementById("pmForm") as HTMLFormElement;
const securityWarningEl = document.getElementById("securityWarning") as HTMLDivElement;
const siteEl = document.getElementById("site") as HTMLInputElement;
const siteHintEl = document.getElementById("siteHint") as HTMLSpanElement;
const loginEl = document.getElementById("login") as HTMLInputElement;
const loginHintEl = document.getElementById("loginHint") as HTMLSpanElement;
const masterEl = document.getElementById("master") as HTMLInputElement;
const strengthHintEl = document.getElementById("strengthHint") as HTMLDivElement;
const toggleMasterBtn = document.getElementById("toggleMaster") as HTMLButtonElement;
const decCounterBtn = document.getElementById("decCounter") as HTMLButtonElement;
const incCounterBtn = document.getElementById("incCounter") as HTMLButtonElement;
const counterValEl = document.getElementById("counterVal") as HTMLSpanElement;
const fingerprintBox = document.getElementById("fingerprintBox") as HTMLDivElement;
const fpChipsEl = document.getElementById("fpChips") as HTMLDivElement;
const fillBtn = document.getElementById("fillBtn") as HTMLButtonElement;
const copyBtn = document.getElementById("copyBtn") as HTMLButtonElement;
const resultBox = document.getElementById("resultBox") as HTMLElement;
const statusText = document.getElementById("statusText") as HTMLSpanElement;
const toggleRevealBtn = document.getElementById("toggleReveal") as HTMLButtonElement;
const pwPreviewEl = document.getElementById("pwPreview") as HTMLDivElement;

const CLIPBOARD_CLEAR_MS = 20_000;
const FINGERPRINT_DEBOUNCE_MS = 250;
const LOCKED_KEY_MASK = "SPM2-••••-••••-••••-••••-••••-••••";

let storedKeyState: StoredKeyState = { kind: "none" };
let activeSecretKey = "";
let unlockedForMaster = "";
let pendingNewKey = "";
let isSavedKeyRevealed = false;
let activeTabId: number | null = null;
let activeTabSite = "";
let activeTabInsecureHttp = false;
let hasPasswordField = false;
let counter = 1;
let lastDerivedPassword = "";
let isRevealed = false;
let isBusy = false;
let fpTimer: number | null = null;
let fpSeq = 0;

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function colorizePassword(pw: string): string {
  return Array.from(pw)
    .map((ch) => {
      let cls = "ch-lower";
      if (CHARSETS.upper.includes(ch)) cls = "ch-upper";
      else if (CHARSETS.digit.includes(ch)) cls = "ch-digit";
      else if (CHARSETS.symbol.includes(ch)) cls = "ch-sym";
      return `<span class="${cls}">${escapeHtml(ch)}</span>`;
    })
    .join("");
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function copySecretWithAutoClear(secret: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(secret);
    const expectedHash = await sha256Hex(secret);
    await chrome.runtime.sendMessage({
      type: "SCHEDULE_CLIPBOARD_CLEAR",
      expectedHash,
      delayMs: CLIPBOARD_CLEAR_MS,
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves the local 256-bit Secret Key using masterPassword.
 */
async function resolveUnlockedSecretKey(masterPassword: string): Promise<string | null> {
  if (!masterPassword) return null;
  if (activeSecretKey && unlockedForMaster === masterPassword) {
    return activeSecretKey;
  }

  if (storedKeyState.kind === "wrapped") {
    const key = await unlockStoredSecretKey(storedKeyState.envelope, masterPassword);
    if (!key) return null;
    activeSecretKey = key;
    unlockedForMaster = masterPassword;
    return key;
  }

  return null;
}

function canAutofillCurrentSite(): boolean {
  if (activeTabId === null || !hasPasswordField || activeTabInsecureHttp) {
    return false;
  }
  const currentSite = normalizeSite(siteEl.value);
  return Boolean(currentSite && activeTabSite && currentSite === activeTabSite);
}

function updateSecurityBannerAndButtons(): void {
  const currentSite = normalizeSite(siteEl.value);
  const warnings: string[] = [];

  if (activeTabInsecureHttp) {
    warnings.push("Insecure HTTP page — autofill disabled.");
  }
  if (currentSite && isPunycodeDomain(currentSite)) {
    warnings.push("IDN / Punycode domain detected — verify spelling carefully.");
  }
  if (
    activeTabSite &&
    currentSite &&
    currentSite !== activeTabSite &&
    hasPasswordField
  ) {
    warnings.push(`Site differs from active tab (${activeTabSite}) — autofill disabled.`);
  }

  if (warnings.length > 0) {
    securityWarningEl.textContent = warnings.join(" ");
    securityWarningEl.classList.remove("hidden");
  } else {
    securityWarningEl.textContent = "";
    securityWarningEl.classList.add("hidden");
  }

  if (!isBusy) {
    fillBtn.textContent = canAutofillCurrentSite() ? "Fill" : "Derive & Copy";
  }
}

function updateSiteHint(): void {
  const norm = normalizeSite(siteEl.value);
  siteHintEl.textContent = norm ? norm : "";
  updateSecurityBannerAndButtons();
}

function updateStrengthHint(): void {
  const master = masterEl.value;
  if (!master) {
    strengthHintEl.textContent = "";
    strengthHintEl.classList.add("hidden");
    strengthHintEl.classList.remove("weak");
    return;
  }
  const assessment = assessMasterStrength(master);
  if (assessment.warning) {
    strengthHintEl.textContent = assessment.warning;
    strengthHintEl.classList.remove("hidden");
    strengthHintEl.classList.toggle("weak", assessment.level === "weak");
  } else {
    strengthHintEl.textContent = "";
    strengthHintEl.classList.add("hidden");
    strengthHintEl.classList.remove("weak");
  }
}

function renderFingerprintChips(master: string, secretKey: string): void {
  const seq = ++fpSeq;
  fingerprintBox.classList.remove("hidden");
  fpChipsEl.innerHTML = `<span class="hint">computing...</span>`;

  void getMasterFingerprintAsync(master, secretKey).then((chips) => {
    if (seq !== fpSeq) return;
    fpChipsEl.innerHTML = chips
      .map(
        (c) =>
          `<span class="fp-chip"><span class="fp-dot" style="background:${c.color}"></span>${escapeHtml(c.word)}</span>`
      )
      .join("");
  });
}

function scheduleFingerprintUpdate(): void {
  updateStrengthHint();

  if (fpTimer !== null) {
    window.clearTimeout(fpTimer);
    fpTimer = null;
  }

  const master = masterEl.value;
  if (!master) {
    fpSeq++;
    fingerprintBox.classList.add("hidden");
    fpChipsEl.innerHTML = "";
    return;
  }

  // When the Secret Key is encrypted at rest and not yet unlocked in this popup
  // session, avoid running 64 MiB Argon2id on every keystroke; unlock happens on
  // Fill/Copy and verifies the master password via AES-GCM auth tag.
  if (!activeSecretKey || unlockedForMaster !== master) {
    fpSeq++;
    fingerprintBox.classList.add("hidden");
    fpChipsEl.innerHTML = "";
    return;
  }

  fpTimer = window.setTimeout(() => {
    fpTimer = null;
    renderFingerprintChips(master, activeSecretKey);
  }, FINGERPRINT_DEBOUNCE_MS);
}

function setBusy(busy: boolean, mode: "fill" | "copy" = "fill"): void {
  isBusy = busy;
  fillBtn.disabled = busy;
  copyBtn.disabled = busy;
  if (busy) {
    fillBtn.textContent =
      mode === "fill"
        ? "Deriving..."
        : canAutofillCurrentSite()
          ? "Fill"
          : "Derive & Copy";
    copyBtn.textContent = mode === "copy" ? "Deriving..." : "Copy";
  } else {
    fillBtn.textContent = canAutofillCurrentSite() ? "Fill" : "Derive & Copy";
    copyBtn.textContent = "Copy";
  }
}

function showStatus(message: string, isError = false): void {
  resultBox.classList.remove("hidden");
  statusText.textContent = message;
  statusText.classList.toggle("error", isError);
}

async function runDerivation(shouldFill: boolean): Promise<void> {
  if (isBusy) return;

  const site = normalizeSite(siteEl.value);
  const login = loginEl.value.trim();
  const masterPassword = masterEl.value;

  if (!site) {
    showStatus("Enter a site or domain first.", true);
    siteEl.focus();
    return;
  }
  if (!masterPassword) {
    showStatus("Enter your master password.", true);
    masterEl.focus();
    return;
  }

  const willFill = shouldFill && canAutofillCurrentSite();
  setBusy(true, willFill ? "fill" : "copy");
  lastDerivedPassword = "";
  pwPreviewEl.classList.add("hidden");
  pwPreviewEl.innerHTML = "";
  isRevealed = false;
  toggleRevealBtn.textContent = "Reveal";

  try {
    const secretKey = await resolveUnlockedSecretKey(masterPassword);
    if (!secretKey) {
      showStatus(
        "Incorrect master password — could not unlock local Secret Key.",
        true
      );
      masterEl.focus();
      masterEl.select();
      return;
    }

    renderFingerprintChips(masterPassword, secretKey);

    const password = await derivePasswordAsync({
      masterPassword,
      site,
      login,
      counter,
      secretKey,
    });
    lastDerivedPassword = password;

    if (willFill) {
      const fillResult = await fillActiveTabPassword(activeTabId, site, password);
      if (fillResult.blockedReason) {
        showStatus(fillResult.blockedReason, true);
        return;
      }
      if (fillResult.filled > 0) {
        showStatus(
          `Filled ${fillResult.filled} password field${fillResult.filled > 1 ? "s" : ""} (clipboard untouched)`
        );
        return;
      }
      showStatus("No visible password field found — click Copy if needed.", true);
      return;
    }

    const copied = await copySecretWithAutoClear(password);
    if (copied) {
      showStatus("Copied 20-char password (auto-clears in 20s)");
    } else {
      isRevealed = true;
      pwPreviewEl.innerHTML = colorizePassword(password);
      pwPreviewEl.classList.remove("hidden");
      toggleRevealBtn.textContent = "Hide";
      showStatus("Derived (click password to copy)");
    }
  } catch (err) {
    showStatus(
      err instanceof Error ? err.message : "Failed to derive password.",
      true
    );
  } finally {
    setBusy(false);
  }
}

siteEl.addEventListener("input", updateSiteHint);
masterEl.addEventListener("input", scheduleFingerprintUpdate);

decCounterBtn.addEventListener("click", () => {
  if (counter > 1) {
    counter--;
    counterValEl.textContent = String(counter);
  }
});

incCounterBtn.addEventListener("click", () => {
  counter++;
  counterValEl.textContent = String(counter);
});

toggleMasterBtn.addEventListener("click", () => {
  const isHidden = masterEl.type === "password";
  masterEl.type = isHidden ? "text" : "password";
  toggleMasterBtn.textContent = isHidden ? "Hide" : "Show";
  masterEl.focus();
});

toggleRevealBtn.addEventListener("click", () => {
  if (!lastDerivedPassword) return;
  isRevealed = !isRevealed;
  if (isRevealed) {
    pwPreviewEl.innerHTML = colorizePassword(lastDerivedPassword);
    pwPreviewEl.classList.remove("hidden");
    toggleRevealBtn.textContent = "Hide";
  } else {
    pwPreviewEl.innerHTML = "";
    pwPreviewEl.classList.add("hidden");
    toggleRevealBtn.textContent = "Reveal";
  }
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  void runDerivation(true);
});

copyBtn.addEventListener("click", () => {
  void runDerivation(false);
});

function focusFirstEmptyField(): void {
  if (!siteEl.value) {
    siteEl.focus();
  } else if (!loginEl.value) {
    loginEl.focus();
  } else {
    masterEl.focus();
  }
}

function getSetupMasterError(): string | null {
  const master = setupMasterInput.value;
  const confirm = setupMasterConfirmInput.value;
  if (!master) return "Enter a Master Password first.";
  const assessment = assessMasterStrength(master);
  if (assessment.level === "weak") {
    return assessment.warning || "Master password is too weak.";
  }
  if (master !== confirm) {
    return "Master passwords do not match.";
  }
  return null;
}

function updateSetupMasterFeedback(): void {
  const master = setupMasterInput.value;
  const confirm = setupMasterConfirmInput.value;

  if (!master) {
    setupStrengthHintEl.textContent = "";
    setupStrengthHintEl.classList.add("hidden");
    setupStrengthHintEl.classList.remove("weak");
  } else {
    const assessment = assessMasterStrength(master);
    if (assessment.warning) {
      setupStrengthHintEl.textContent = assessment.warning;
      setupStrengthHintEl.classList.remove("hidden");
      setupStrengthHintEl.classList.toggle("weak", assessment.level === "weak");
    } else {
      setupStrengthHintEl.textContent = "";
      setupStrengthHintEl.classList.add("hidden");
      setupStrengthHintEl.classList.remove("weak");
    }
  }

  if (confirm && master !== confirm) {
    setupMatchHintEl.textContent = "Master passwords do not match.";
    setupMatchHintEl.classList.remove("hidden");
  } else {
    setupMatchHintEl.textContent = "";
    setupMatchHintEl.classList.add("hidden");
  }

  saveNewKeyBtn.disabled = !backupConfirm.checked || getSetupMasterError() !== null;
}

function showSetupView(): void {
  pendingNewKey = generateSecretKey();
  newKeyDisplay.textContent = pendingNewKey;
  setupMasterInput.value = "";
  setupMasterConfirmInput.value = "";
  setupStrengthHintEl.textContent = "";
  setupStrengthHintEl.classList.add("hidden");
  setupMatchHintEl.textContent = "";
  setupMatchHintEl.classList.add("hidden");
  backupConfirm.checked = false;
  saveNewKeyBtn.disabled = true;
  setupErrorEl.classList.add("hidden");
  setupView.classList.remove("hidden");
  mainView.classList.add("hidden");
  keyPanel.classList.add("hidden");
  keyBadgeBtn.classList.add("hidden");
  setupMasterInput.focus();
}

function showMainView(): void {
  setupView.classList.add("hidden");
  keyPanel.classList.add("hidden");
  mainView.classList.remove("hidden");
  keyBadgeBtn.classList.remove("hidden");
  isSavedKeyRevealed = false;
  savedKeyDisplay.textContent = activeSecretKey
    ? maskSecretKey(activeSecretKey)
    : LOCKED_KEY_MASK;
  toggleKeyRevealBtn.textContent = "Reveal";
  updateSecurityBannerAndButtons();
  focusFirstEmptyField();
}

function showSetupError(msg: string): void {
  setupErrorEl.textContent = msg;
  setupErrorEl.classList.remove("hidden");
}

function showKeyPanelStatus(msg: string, isError = false): void {
  keyPanelStatus.textContent = msg;
  keyPanelStatus.classList.toggle("error", isError);
  keyPanelStatus.classList.remove("hidden");
}

setupMasterInput.addEventListener("input", updateSetupMasterFeedback);
setupMasterConfirmInput.addEventListener("input", updateSetupMasterFeedback);

regenKeyBtn.addEventListener("click", () => {
  pendingNewKey = generateSecretKey();
  newKeyDisplay.textContent = pendingNewKey;
  backupConfirm.checked = false;
  updateSetupMasterFeedback();
  setupErrorEl.classList.add("hidden");
});

copyNewKeyBtn.addEventListener("click", () => {
  if (!pendingNewKey) return;
  void copySecretWithAutoClear(pendingNewKey).then((ok) => {
    if (!ok) return;
    copyNewKeyBtn.textContent = "Copied (20s)";
    window.setTimeout(() => {
      copyNewKeyBtn.textContent = "Copy";
    }, 1500);
  });
});

backupConfirm.addEventListener("change", updateSetupMasterFeedback);

saveNewKeyBtn.addEventListener("click", () => {
  const err = getSetupMasterError();
  if (err) {
    showSetupError(err);
    return;
  }
  const master = setupMasterInput.value;
  if (!pendingNewKey || !backupConfirm.checked) return;
  saveNewKeyBtn.disabled = true;
  saveNewKeyBtn.textContent = "Encrypting...";
  void saveEncryptedSecretKey(pendingNewKey, master)
    .then(({ normalizedKey, envelope }) => {
      storedKeyState = { kind: "wrapped", envelope };
      activeSecretKey = normalizedKey;
      unlockedForMaster = master;
      pendingNewKey = "";
      newKeyDisplay.textContent = "";
      setupMasterInput.value = "";
      setupMasterConfirmInput.value = "";
      showMainView();
    })
    .catch((err) => {
      showSetupError(err instanceof Error ? err.message : "Failed to save key.");
    })
    .finally(() => {
      saveNewKeyBtn.textContent = "Encrypt & Save Secret Key";
      updateSetupMasterFeedback();
    });
});

importKeyBtn.addEventListener("click", () => {
  const masterErr = getSetupMasterError();
  if (masterErr) {
    showSetupError(masterErr);
    if (!setupMasterInput.value || assessMasterStrength(setupMasterInput.value).level === "weak") {
      setupMasterInput.focus();
    } else {
      setupMasterConfirmInput.focus();
    }
    return;
  }
  const master = setupMasterInput.value;
  const normalized = normalizeSecretKey(importKeyInput.value);
  if (!normalized) {
    showSetupError(
      "Invalid Secret Key. Expected SPM2-XXXX-XXXX-... (256-bit)"
    );
    importKeyInput.focus();
    return;
  }
  importKeyBtn.disabled = true;
  importKeyBtn.textContent = "Encrypting...";
  void saveEncryptedSecretKey(normalized, master)
    .then(({ normalizedKey, envelope }) => {
      storedKeyState = { kind: "wrapped", envelope };
      activeSecretKey = normalizedKey;
      unlockedForMaster = master;
      importKeyInput.value = "";
      pendingNewKey = "";
      newKeyDisplay.textContent = "";
      setupMasterInput.value = "";
      setupMasterConfirmInput.value = "";
      showMainView();
    })
    .catch((err) => {
      showSetupError(
        err instanceof Error ? err.message : "Failed to import key."
      );
    })
    .finally(() => {
      importKeyBtn.disabled = false;
      importKeyBtn.textContent = "Import";
    });
});

function getKeyPanelMasterPassword(): string {
  return keyPanelMasterInput.value || masterEl.value;
}

keyBadgeBtn.addEventListener("click", () => {
  const isOpening = keyPanel.classList.contains("hidden");
  keyPanel.classList.toggle("hidden", !isOpening);
  keyPanelStatus.classList.add("hidden");
  if (isOpening) {
    isSavedKeyRevealed = false;
    savedKeyDisplay.textContent = activeSecretKey
      ? maskSecretKey(activeSecretKey)
      : LOCKED_KEY_MASK;
    toggleKeyRevealBtn.textContent = "Reveal";
    keyPanelMasterInput.value = "";
    replaceKeyInput.value = "";
    if (!activeSecretKey && !masterEl.value) {
      keyPanelMasterInput.focus();
    }
  }
});

closeKeyPanelBtn.addEventListener("click", () => {
  keyPanel.classList.add("hidden");
  isSavedKeyRevealed = false;
  savedKeyDisplay.textContent = activeSecretKey
    ? maskSecretKey(activeSecretKey)
    : LOCKED_KEY_MASK;
  toggleKeyRevealBtn.textContent = "Reveal";
  keyPanelMasterInput.value = "";
  replaceKeyInput.value = "";
});

toggleKeyRevealBtn.addEventListener("click", () => {
  if (isSavedKeyRevealed) {
    isSavedKeyRevealed = false;
    savedKeyDisplay.textContent = activeSecretKey
      ? maskSecretKey(activeSecretKey)
      : LOCKED_KEY_MASK;
    toggleKeyRevealBtn.textContent = "Reveal";
    return;
  }

  const master = getKeyPanelMasterPassword();
  if (!master) {
    showKeyPanelStatus("Enter your master password to reveal the Secret Key.", true);
    keyPanelMasterInput.focus();
    return;
  }

  toggleKeyRevealBtn.disabled = true;
  void resolveUnlockedSecretKey(master)
    .then((key) => {
      if (!key) {
        showKeyPanelStatus("Incorrect master password.", true);
        keyPanelMasterInput.focus();
        return;
      }
      isSavedKeyRevealed = true;
      savedKeyDisplay.textContent = key;
      toggleKeyRevealBtn.textContent = "Hide";
      keyPanelStatus.classList.add("hidden");
    })
    .finally(() => {
      toggleKeyRevealBtn.disabled = false;
    });
});

copySavedKeyBtn.addEventListener("click", () => {
  const master = getKeyPanelMasterPassword();
  if (!master) {
    showKeyPanelStatus("Enter your master password to copy the Secret Key.", true);
    keyPanelMasterInput.focus();
    return;
  }

  copySavedKeyBtn.disabled = true;
  void resolveUnlockedSecretKey(master)
    .then(async (key) => {
      if (!key) {
        showKeyPanelStatus("Incorrect master password.", true);
        keyPanelMasterInput.focus();
        return;
      }
      const ok = await copySecretWithAutoClear(key);
      if (ok) {
        showKeyPanelStatus("Copied Secret Key (auto-clears in 20s)");
      } else {
        showKeyPanelStatus("Failed to copy Secret Key", true);
      }
    })
    .finally(() => {
      copySavedKeyBtn.disabled = false;
    });
});

replaceKeyBtn.addEventListener("click", () => {
  const master = getKeyPanelMasterPassword();
  if (!master) {
    showKeyPanelStatus("Enter your current master password to verify and replace the key.", true);
    keyPanelMasterInput.focus();
    return;
  }
  const normalized = normalizeSecretKey(replaceKeyInput.value);
  if (!normalized) {
    showKeyPanelStatus("Invalid key format (expected SPM2-...)", true);
    replaceKeyInput.focus();
    return;
  }
  replaceKeyBtn.disabled = true;
  void resolveUnlockedSecretKey(master)
    .then((existingKey) => {
      if (!existingKey) {
        showKeyPanelStatus(
          "Incorrect current master password — key replacement blocked.",
          true
        );
        keyPanelMasterInput.focus();
        return null;
      }
      return saveEncryptedSecretKey(normalized, master);
    })
    .then((saved) => {
      if (!saved) return;
      const { normalizedKey, envelope } = saved;
      storedKeyState = { kind: "wrapped", envelope };
      activeSecretKey = normalizedKey;
      unlockedForMaster = master;
      replaceKeyInput.value = "";
      keyPanelMasterInput.value = "";
      isSavedKeyRevealed = false;
      savedKeyDisplay.textContent = maskSecretKey(activeSecretKey);
      toggleKeyRevealBtn.textContent = "Reveal";
      showKeyPanelStatus("Secret Key verified, encrypted & updated");
      if (masterEl.value === master) {
        renderFingerprintChips(master, activeSecretKey);
      }
    })
    .catch((err) => {
      showKeyPanelStatus(
        err instanceof Error ? err.message : "Failed to save key.",
        true
      );
    })
    .finally(() => {
      replaceKeyBtn.disabled = false;
    });
});

// Clear sensitive DOM/memory references when popup closes
window.addEventListener("pagehide", () => {
  if (fpTimer !== null) window.clearTimeout(fpTimer);
  storedKeyState = { kind: "none" };
  activeSecretKey = "";
  unlockedForMaster = "";
  pendingNewKey = "";
  masterEl.value = "";
  setupMasterInput.value = "";
  setupMasterConfirmInput.value = "";
  keyPanelMasterInput.value = "";
  lastDerivedPassword = "";
  pwPreviewEl.innerHTML = "";
  savedKeyDisplay.textContent = "";
  newKeyDisplay.textContent = "";
});

async function init(): Promise<void> {
  const [keyState, ctx] = await Promise.all([
    loadStoredKeyState(),
    readActiveTabContext(),
  ]);

  storedKeyState = keyState;
  activeTabId = ctx.tabId;
  activeTabInsecureHttp = ctx.isInsecureHttp;
  hasPasswordField = ctx.hasPasswordField;

  const norm = normalizeSite(ctx.url);
  if (
    norm &&
    !ctx.url.startsWith("chrome://") &&
    !ctx.url.startsWith("chrome-extension://")
  ) {
    activeTabSite = norm;
    siteEl.value = norm;
    let hostLabel = "auto-detected";
    try {
      const host = new URL(ctx.url).hostname.toLowerCase();
      if (host && host !== norm) {
        hostLabel = `from ${host}`;
      }
    } catch {
      // ignore
    }
    siteHintEl.textContent = hostLabel;
  }

  if (ctx.detectedLogin) {
    loginEl.value = ctx.detectedLogin;
    loginHintEl.textContent = "from page";
  }

  if (keyState.kind === "none") {
    showSetupView();
    return;
  }

  showMainView();
}

void init();
