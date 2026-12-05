interface ClearClipboardMessage {
  type: "OFFSCREEN_CLEAR_CLIPBOARD";
  expectedHash: string;
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function readClipboardViaExecCommand(): string {
  const el = document.getElementById("clip") as HTMLTextAreaElement | null;
  if (!el) return "";
  el.value = "";
  el.focus();
  el.select();
  document.execCommand("paste");
  const text = el.value;
  el.value = "";
  return text;
}

function writeClipboardViaExecCommand(text: string): boolean {
  let handled = false;
  const onCopy = (e: ClipboardEvent): void => {
    e.preventDefault();
    e.clipboardData?.setData("text/plain", text);
    handled = true;
  };
  document.addEventListener("copy", onCopy, { once: true });
  try {
    const el = document.getElementById("clip") as HTMLTextAreaElement | null;
    if (el) {
      el.value = text || " ";
      el.focus();
      el.select();
    }
    document.execCommand("copy");
    if (el) {
      el.value = "";
    }
  } finally {
    if (!handled) {
      document.removeEventListener("copy", onCopy);
    }
  }
  return handled;
}

async function writeClipboardBestEffort(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to execCommand in unfocused offscreen document
  }
  return writeClipboardViaExecCommand(text);
}

async function isStillHoldingSecret(expectedHash: string): Promise<boolean> {
  const after = readClipboardViaExecCommand();
  if (!after) return false;
  return (await sha256Hex(after)) === expectedHash;
}

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  const msg = message as Partial<ClearClipboardMessage> | null;
  if (
    msg?.type !== "OFFSCREEN_CLEAR_CLIPBOARD" ||
    typeof msg.expectedHash !== "string"
  ) {
    return false;
  }

  void (async () => {
    try {
      const current = readClipboardViaExecCommand();
      if (!current) {
        sendResponse({ cleared: false });
        return;
      }
      const currentHash = await sha256Hex(current);
      if (currentHash !== msg.expectedHash) {
        sendResponse({ cleared: false });
        return;
      }

      await writeClipboardBestEffort("");
      if (!(await isStillHoldingSecret(msg.expectedHash))) {
        sendResponse({ cleared: true });
        return;
      }

      // Some OS/clipboard stacks ignore empty-string writes; overwrite with a single space
      await writeClipboardBestEffort(" ");
      const cleared = !(await isStillHoldingSecret(msg.expectedHash));
      sendResponse({ cleared });
    } catch {
      sendResponse({ cleared: false });
    }
  })();

  return true;
});
