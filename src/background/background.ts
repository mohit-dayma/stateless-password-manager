const ALARM_NAME = "stateless-pm-clear-clipboard";
const SESSION_KEY = "pendingClipboardClear";
const OFFSCREEN_PATH = "offscreen.html";

interface PendingClear {
  expectedHash: string;
  dueAt: number;
}

interface ScheduleMessage {
  type: "SCHEDULE_CLIPBOARD_CLEAR";
  expectedHash: string;
  delayMs: number;
}

let activeTimer: ReturnType<typeof setTimeout> | null = null;
let creatingOffscreen: Promise<void> | null = null;

async function ensureOffscreenDocument(): Promise<void> {
  const existingContexts = await chrome.runtime.getContexts({
    contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
    documentUrls: [chrome.runtime.getURL(OFFSCREEN_PATH)],
  });
  if (existingContexts.length > 0) return;

  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }

  creatingOffscreen = chrome.offscreen.createDocument({
    url: OFFSCREEN_PATH,
    reasons: [chrome.offscreen.Reason.CLIPBOARD],
    justification: "Auto-clear copied password or secret key after timeout.",
  });
  try {
    await creatingOffscreen;
  } finally {
    creatingOffscreen = null;
  }
}

async function closeOffscreenDocument(): Promise<void> {
  try {
    await chrome.offscreen.closeDocument();
  } catch {
    // Already closed
  }
}

async function runClipboardClear(expectedHash: string): Promise<void> {
  try {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      type: "OFFSCREEN_CLEAR_CLIPBOARD",
      expectedHash,
    });
  } catch {
    // Best-effort clipboard clear
  } finally {
    await closeOffscreenDocument();
  }
}

async function executePendingClear(): Promise<void> {
  if (activeTimer !== null) {
    clearTimeout(activeTimer);
    activeTimer = null;
  }
  await chrome.alarms.clear(ALARM_NAME);

  const data = await chrome.storage.session.get(SESSION_KEY);
  const pending = data[SESSION_KEY] as PendingClear | undefined;
  if (!pending?.expectedHash) return;

  await chrome.storage.session.remove(SESSION_KEY);
  await runClipboardClear(pending.expectedHash);
}

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  const msg = message as Partial<ScheduleMessage> | null;
  if (
    msg?.type === "SCHEDULE_CLIPBOARD_CLEAR" &&
    typeof msg.expectedHash === "string" &&
    msg.expectedHash.length === 64
  ) {
    const delayMs =
      typeof msg.delayMs === "number" && msg.delayMs >= 1000 && msg.delayMs <= 120_000
        ? msg.delayMs
        : 20_000;

    if (activeTimer !== null) {
      clearTimeout(activeTimer);
      activeTimer = null;
    }

    const pending: PendingClear = {
      expectedHash: msg.expectedHash,
      dueAt: Date.now() + delayMs,
    };

    void chrome.storage.session
      .set({ [SESSION_KEY]: pending })
      .then(() => {
        // Primary in-memory timer (fires accurately at 20s while SW stays alive)
        activeTimer = setTimeout(() => {
          void executePendingClear();
        }, delayMs);

        // Backup alarm in case the MV3 service worker is suspended before delayMs
        return chrome.alarms.create(ALARM_NAME, {
          delayInMinutes: Math.max(0.5, delayMs / 60_000),
        });
      })
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));

    return true;
  }
  return false;
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    void executePendingClear();
  }
});
