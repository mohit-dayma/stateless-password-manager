import { isInsecureHttpUrl, normalizeSite } from "../core/domain.ts";

export interface PageContext {
  tabId: number | null;
  url: string;
  detectedLogin: string;
  hasPasswordField: boolean;
  isInsecureHttp: boolean;
}

export interface FillResult {
  filled: number;
  blockedReason?: string;
}

/**
 * Injected into the active tab to detect any already-typed username/email
 * and whether a visible password field is present. Never reads password fields.
 */
function injectedDetectPageState(): {
  detectedLogin: string;
  hasPasswordField: boolean;
} {
  const isVisible = (el: HTMLElement): boolean => {
    if (
      typeof el.checkVisibility === "function" &&
      !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    ) {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      parseFloat(style.opacity) < 0.1
    ) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return false;
    if (
      rect.bottom <= 0 ||
      rect.right <= 0 ||
      rect.top >= window.innerHeight ||
      rect.left >= window.innerWidth
    ) {
      return false;
    }
    const cx = Math.min(window.innerWidth - 1, Math.max(0, rect.left + rect.width / 2));
    const cy = Math.min(window.innerHeight - 1, Math.max(0, rect.top + rect.height / 2));
    const topEl = document.elementFromPoint(cx, cy);
    if (!topEl) return false;
    if (topEl !== el && !el.contains(topEl)) {
      const label = topEl.closest("label");
      if (!label || label.control !== el) {
        return false;
      }
    }
    return true;
  };

  const inputs = Array.from(document.querySelectorAll<HTMLInputElement>("input"));
  const passwordInputs = inputs.filter(
    (el) => el.type === "password" && !el.disabled && !el.readOnly && isVisible(el)
  );

  const loginHintRe = /(email|e-mail|user|login|account|identifier|phone)/i;
  let detectedLogin = "";

  for (const el of inputs) {
    if (el.disabled || el.readOnly || !isVisible(el)) continue;
    const type = (el.type || "text").toLowerCase();
    if (type !== "email" && type !== "text" && type !== "tel") continue;

    const val = el.value.trim();
    if (!val) continue;

    const meta = [
      el.autocomplete,
      el.name,
      el.id,
      el.placeholder,
      el.getAttribute("aria-label") ?? "",
    ].join(" ");

    if (type === "email" || loginHintRe.test(meta)) {
      detectedLogin = val;
      break;
    }
  }

  return {
    detectedLogin,
    hasPasswordField: passwordInputs.length > 0,
  };
}

/**
 * Injected into the active tab to fill strictly visible, on-screen password inputs
 * after verifying the page's live origin and form action target.
 * Returns:
 *   >= 0 : number of fields filled
 *   -1   : page origin changed during derivation
 *   -2   : form action / formaction targets an insecure or cross-site URL
 */
function injectedFillPassword(
  password: string,
  expectedOrigin: string,
  expectedSite: string
): number {
  if (window.location.origin !== expectedOrigin) {
    return -1;
  }

  const isLoopbackHost = (host: string): boolean =>
    host === "localhost" || host === "127.0.0.1" || host === "[::1]";

  const isSafeAction = (rawAction: string | null): boolean => {
    try {
      const trimmed = rawAction ? rawAction.trim() : "";
      const resolved = new URL(trimmed || window.location.href, window.location.href);
      const host = resolved.hostname.toLowerCase().replace(/\.+$/, "");
      if (resolved.protocol !== "https:") {
        if (resolved.protocol !== "http:" || !isLoopbackHost(host)) {
          return false;
        }
      }
      const normExpected = expectedSite.toLowerCase();
      if (!normExpected) return false;
      if (host === normExpected) return true;
      const isIpOrLoopback =
        isLoopbackHost(normExpected) ||
        /^\d{1,3}(\.\d{1,3}){3}$/.test(normExpected) ||
        normExpected.includes(":");
      return !isIpOrLoopback && host.endsWith(`.${normExpected}`);
    } catch {
      return false;
    }
  };

  const isVisible = (el: HTMLElement): boolean => {
    if (
      typeof el.checkVisibility === "function" &&
      !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    ) {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      parseFloat(style.opacity) < 0.1
    ) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return false;
    if (
      rect.bottom <= 0 ||
      rect.right <= 0 ||
      rect.top >= window.innerHeight ||
      rect.left >= window.innerWidth
    ) {
      return false;
    }
    const cx = Math.min(window.innerWidth - 1, Math.max(0, rect.left + rect.width / 2));
    const cy = Math.min(window.innerHeight - 1, Math.max(0, rect.top + rect.height / 2));
    const topEl = document.elementFromPoint(cx, cy);
    if (!topEl) return false;
    if (topEl !== el && !el.contains(topEl)) {
      const label = topEl.closest("label");
      if (!label || label.control !== el) {
        return false;
      }
    }
    return true;
  };

  const setNativeValue = (el: HTMLInputElement, value: string): void => {
    const proto = Object.getPrototypeOf(el) as HTMLInputElement;
    const desc =
      Object.getOwnPropertyDescriptor(proto, "value") ??
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (desc?.set) {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const visiblePasswords = Array.from(
    document.querySelectorAll<HTMLInputElement>('input[type="password"]')
  ).filter((el) => !el.disabled && !el.readOnly && isVisible(el));

  if (visiblePasswords.length === 0) return 0;

  // Scope autofill to the focused password input's form (or first visible form),
  // capped at 2 fields (password + confirm) so decoy inputs elsewhere are never filled.
  const active = document.activeElement;
  const primary =
    visiblePasswords.find((el) => el === active) ?? visiblePasswords[0]!;
  const targetForm = primary.form;

  // Block autofill if the form or any of its submit controls targets an insecure or cross-site URL
  if (targetForm) {
    if (!isSafeAction(targetForm.getAttribute("action"))) {
      return -2;
    }
    const formActionControls = targetForm.querySelectorAll<HTMLElement>("[formaction]");
    for (const ctrl of Array.from(formActionControls)) {
      if (!isSafeAction(ctrl.getAttribute("formaction"))) {
        return -2;
      }
    }
  }

  const targets = (
    targetForm
      ? visiblePasswords.filter((el) => el.form === targetForm)
      : [primary]
  ).slice(0, 2);

  for (const el of targets) {
    el.focus();
    setNativeValue(el, password);
  }

  return targets.length;
}

export async function readActiveTabContext(): Promise<PageContext> {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url) {
      return {
        tabId: null,
        url: "",
        detectedLogin: "",
        hasPasswordField: false,
        isInsecureHttp: false,
      };
    }

    const insecure = isInsecureHttpUrl(tab.url);
    const canScript =
      tab.url.startsWith("http://") || tab.url.startsWith("https://");
    if (!canScript) {
      return {
        tabId: tab.id,
        url: tab.url,
        detectedLogin: "",
        hasPasswordField: false,
        isInsecureHttp: insecure,
      };
    }

    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: injectedDetectPageState,
      });
      const data = results[0]?.result;
      return {
        tabId: tab.id,
        url: tab.url,
        detectedLogin: data?.detectedLogin ?? "",
        hasPasswordField: data?.hasPasswordField ?? false,
        isInsecureHttp: insecure,
      };
    } catch {
      return {
        tabId: tab.id,
        url: tab.url,
        detectedLogin: "",
        hasPasswordField: false,
        isInsecureHttp: insecure,
      };
    }
  } catch {
    return {
      tabId: null,
      url: "",
      detectedLogin: "",
      hasPasswordField: false,
      isInsecureHttp: false,
    };
  }
}

export async function fillActiveTabPassword(
  tabId: number | null,
  expectedSite: string,
  password: string
): Promise<FillResult> {
  if (tabId === null) {
    return { filled: 0, blockedReason: "No active tab available to autofill." };
  }

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || tab.id !== tabId || !tab.url) {
      return {
        filled: 0,
        blockedReason: "Active tab changed — refused to autofill.",
      };
    }

    if (isInsecureHttpUrl(tab.url)) {
      return {
        filled: 0,
        blockedReason: "Blocked autofill on insecure HTTP page.",
      };
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(tab.url);
    } catch {
      return { filled: 0, blockedReason: "Tab URL is not fillable." };
    }

    if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
      return { filled: 0, blockedReason: "Tab URL is not fillable." };
    }

    const tabSite = normalizeSite(tab.url);
    const targetSite = normalizeSite(expectedSite);
    if (!tabSite || tabSite !== targetSite) {
      return {
        filled: 0,
        blockedReason: `Blocked autofill: tab is "${tabSite || "unknown"}", not "${targetSite}".`,
      };
    }

    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: injectedFillPassword,
      args: [password, parsedUrl.origin, tabSite],
    });
    const filled = results[0]?.result ?? 0;
    if (filled === -1) {
      return {
        filled: 0,
        blockedReason: "Page navigated during derivation — refused to autofill.",
      };
    }
    if (filled === -2) {
      return {
        filled: 0,
        blockedReason:
          "Blocked autofill: form submits to an insecure or cross-site URL.",
      };
    }
    return { filled };
  } catch {
    return { filled: 0, blockedReason: "Could not access active tab." };
  }
}
