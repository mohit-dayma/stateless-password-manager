# Stateless PM (Chromium Extension)

A zero-storage, post-quantum-safe deterministic password manager for Chromium browsers (Chrome, Brave, Edge, Arc, Vivaldi).

- **Zero vault / Zero cloud:** No password database, no cloud sync, no network requests. Stores only a single device-local **256-bit Secret Key** (`SPM2-...`) in `chrome.storage.local` — encrypted at rest with **AES-256-GCM** (key derived from your Master Password via Argon2id, `128 MiB`, `t = 3`) — and mixed into Argon2id's native `key` (pepper) parameter.
- **Post-quantum-safe KDF:** Uses **Argon2id** (`m = 64 MiB`, `t = 2`, `p = 1`, `dkLen = 32 bytes` = 256-bit seed → 128-bit post-quantum seed security against Grover's algorithm; 256-bit Secret Key → 128-bit post-quantum key security; rendered 20-char password has ~122 bits of classical entropy).
- **Fixed password rules:** Always 20 characters guaranteed to include lowercase (`a-z`), uppercase (`A-Z`), digits (`0-9`), and universal-safe symbols (`!@#$%^&*()-_=+`).
- **Auto-detect, hardened autofill & background clipboard clear:** Auto-detects the active tab's normalized domain (e.g. `login.github.com` → `github.com`), blocks autofill on insecure HTTP, cross-site/insecure `<form action>`, or occluded/hidden inputs, and auto-clears copied passwords and Secret Keys after 20s in a background service worker even after the popup closes.

## Build & Load in Chromium

```bash
npm install
npm run build
```

Then in Chrome / Brave / Chromium:
1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select the `dist/` folder
4. Press `Ctrl+Shift+L` (or click the toolbar icon) on any login page (customizable at `chrome://extensions/shortcuts`)

## Development

```bash
npm run typecheck
npm test
npm run build
```

## Algorithm Spec (`stateless-pm-v1`)

Any future CLI or mobile client implementing this exact spec will produce identical passwords:

1. **Canonical salt:** `UTF8("stateless-pm-v1\0" + normalizeSite(site) + "\0" + login.trim() + "\0" + counter)`
2. **KDF:** `Argon2id(password = UTF8(NFC(master)), salt, key = 32-byte decoded Secret Key, m = 65536, t = 2, p = 1, dkLen = 32)`
3. **Render:** Convert 32-byte seed to big-endian unsigned integer `entropy`. Draw 1 char each from `lower`, `upper`, `digit`, `symbol` via `divmod`, then 16 chars from the combined 76-char pool, then Fisher-Yates shuffle the 20 characters using the remaining `entropy`.
4. **Master fingerprint:** `Argon2id(password = UTF8(NFC(master)), salt = "stateless-pm-v1:fp\0master-fingerprint", m = 16384, t = 1, p = 1, dkLen = 16)` mapped to 3 `(word, color)` chips.
