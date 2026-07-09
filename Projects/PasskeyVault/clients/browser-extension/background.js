// PasskeyVault WebExtension - background service worker
// Communicates with native Tauri app via chrome.runtime.sendNativeMessage
// No JS crypto in browser — all crypto delegated to native messaging

const API_BASE = "http://localhost:8010";

async function nativeMessage(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage("com.passkeyvault.app", msg, (resp) => {
      resolve(resp);
    });
  });
}

chrome.runtime.onInstalled.addListener(() => {
  console.log("[PasskeyVault] Extension installed");
});

chrome.action.onClicked.addListener(async (tab) => {
  // Open vault popup
  chrome.windows.create({
    url: "popup.html",
    type: "popup",
    width: 400,
    height: 500,
  });
});

// Handle messages from content script
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "GET_CREDS_FOR_URL") {
    handleCredentialFetch(msg.url).then(sendResponse);
    return true;
  }
  if (msg.type === "SAVE_CREDS") {
    handleCredentialSave(msg).then(sendResponse);
    return true;
  }
});

async function handleCredentialFetch(url) {
  try {
    const stored = await chrome.storage.local.get(["session_token", "vault_cache"]);
    if (!stored.session_token) return { error: "not_logged_in" };
    const resp = await fetch(`${API_BASE}/vault`, {
      headers: { Authorization: `Bearer ${stored.session_token}` },
    });
    if (!resp.ok) return { error: "fetch_failed" };
    // Delegate decryption to native app
    const nativeResult = await nativeMessage({ action: "decrypt_vault", url, vault: await resp.json() });
    return nativeResult;
  } catch (e) {
    return { error: e.message };
  }
}

async function handleCredentialSave(data) {
  try {
    const stored = await chrome.storage.local.get("session_token");
    if (!stored.session_token) return { error: "not_logged_in" };
    return await nativeMessage({ action: "save_entry", data, token: stored.session_token });
  } catch (e) {
    return { error: e.message };
  }
}
