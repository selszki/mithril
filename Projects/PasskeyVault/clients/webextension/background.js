// PasskeyVault WebExtension — Background Service Worker
// Handles native messaging with desktop app + event routing

const API_BASE = 'http://localhost:8010'
let cachedToken = null

// ── Native messaging via Tauri ──────────────────────────────────────
async function nativeCommand(cmd, payload) {
  if (typeof window !== 'undefined' && window.__TAURI__) {
    const { invoke } = window.__TAURI__
    return invoke('plugin:passkeyvault|command', { cmd, payload })
  }
  // Fallback: direct API call (dev mode)
  return apiCall(cmd, payload)
}

// ── API fallback ─────────────────────────────────────────────────────
async function apiCall(endpoint, body = {}) {
  const headers = { 'Content-Type': 'application/json' }
  if (cachedToken) headers['Authorization'] = `Bearer ${cachedToken}`
  const r = await fetch(`${API_BASE}${endpoint}`, { method: 'POST', headers, body: JSON.stringify(body) })
  const data = await r.json()
  if (r.ok) return data
  throw new Error(data.detail || `API error ${r.status}`)
}

// ── Auto-fill: on credentials.requested from content script ──────────
browser.runtime.onMessage.addListener((msg, sender) => {
  if (msg.type === 'CREDENTIALS_NEEDED') {
    const { url, frameUrl } = msg
    lookupCredentials(url).then(creds => {
      browser.tabs.sendMessage(sender.tab.id, { type: 'CREDENTIALS_FOUND', creds })
    }).catch(() => {
      browser.tabs.sendMessage(sender.tab.id, { type: 'CREDENTIALS_FOUND', creds: [] })
    })
    return true
  }
  if (msg.type === 'TOTP_NEEDED') {
    const { entryId } = msg
    getTotp(entryId).then(totp => {
      browser.tabs.sendMessage(sender.tab.id, { type: 'TOTP_GENERATED', entryId, totp })
    })
    return true
  }
  if (msg.type === 'SET_TOKEN') {
    cachedToken = msg.token
    return true
  }
})

async function lookupCredentials(url) {
  try {
    const data = await apiCall('/vault')
    // Client decrypts — extension just passes encrypted blob to content script
    return data
  } catch {
    return []
  }
}

async function getTotp(entryId) {
  // TOTP is decrypted client-side; extension never sees plaintext
  return null
}

// ── Auto-lock on browser close ──────────────────────────────────────
browser.runtime.onStartup.addListener(() => { cachedToken = null })
browser.runtime.onInstalled.addListener(() => { cachedToken = null })

// ── Context menu: Lock vault ──────────────────────────────────────────
browser.contextMenus?.create({
  id: 'lock-vault',
  title: '🔒 Lock PasskeyVault',
  contexts: ['browser_action'],
})
browser.contextMenus?.onClicked.addListener(() => { cachedToken = null })
