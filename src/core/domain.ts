import { parse } from "tldts";

function isIpAddress(host: string): boolean {
  // IPv4 or bracketed/colon IPv6
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(":")) return true;
  return false;
}

/**
 * Normalizes a URL or hostname into a canonical registrable domain (eTLD+1)
 * using the full Public Suffix List (including private multi-tenant domains
 * like github.io, vercel.app, netlify.app, pages.dev, etc.) so:
 * - login.github.com, www.github.com, https://GitHub.com/login -> "github.com"
 * - app1.vercel.app and app2.vercel.app stay isolated ("app1.vercel.app" vs "app2.vercel.app")
 * - bank.com.pk and evil.com.pk stay isolated ("bank.com.pk" vs "evil.com.pk")
 */
export function normalizeSite(raw: string): string {
  let s = raw.trim().normalize("NFC").toLowerCase();
  if (!s) return "";

  // Strip scheme if present
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  // Strip userinfo if present (user:pass@host)
  const atIdx = s.indexOf("@");
  if (atIdx !== -1 && (s.indexOf("/") === -1 || atIdx < s.indexOf("/"))) {
    s = s.slice(atIdx + 1);
  }
  // Strip path, query, fragment
  s = s.split(/[/?#]/)[0] ?? "";

  // Handle IPv6 like [::1]:8080
  if (s.startsWith("[")) {
    const endBracket = s.indexOf("]");
    return endBracket !== -1 ? s.slice(0, endBracket + 1) : s;
  }

  // Strip port
  s = s.replace(/:\d+$/, "");
  // Strip trailing dots
  s = s.replace(/\.+$/, "");

  if (!s || s === "localhost" || isIpAddress(s)) {
    return s;
  }

  // Convert IDN/Unicode hostnames to canonical ASCII Punycode via URL parser
  let host = s;
  try {
    host = new URL(`https://${s}`).hostname;
  } catch {
    host = s;
  }

  if (!host || host === "localhost" || isIpAddress(host)) {
    return host;
  }

  const parsed = parse(host, {
    allowPrivateDomains: true,
    allowIcannDomains: true,
  });

  if (parsed.isIp) {
    return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  }

  return parsed.domain ?? parsed.hostname ?? host;
}

/**
 * Returns true if the URL uses plaintext HTTP on a non-loopback host.
 */
export function isInsecureHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:") return false;
    const host = parsed.hostname.toLowerCase();
    return host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]";
  } catch {
    return false;
  }
}

/**
 * Returns true if the normalized domain contains Punycode (IDN homograph risk).
 */
export function isPunycodeDomain(site: string): boolean {
  return normalizeSite(site)
    .split(".")
    .some((label) => label.startsWith("xn--"));
}

/**
 * Returns true if a form action URL (relative or absolute) submits safely
 * over HTTPS (or loopback HTTP) to the same registrable site as pageUrl.
 */
export function isSafeFormAction(actionRaw: string | null | undefined, pageUrl: string): boolean {
  try {
    const base = new URL(pageUrl);
    const resolved = new URL(actionRaw && actionRaw.trim() ? actionRaw.trim() : base.href, base.href);
    if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
      return false;
    }
    if (isInsecureHttpUrl(resolved.href)) {
      return false;
    }
    const pageSite = normalizeSite(base.href);
    const actionSite = normalizeSite(resolved.href);
    return Boolean(pageSite && actionSite && pageSite === actionSite);
  } catch {
    return false;
  }
}
