import { useState } from 'react'

// ── Types ─────────────────────────────────────────────────────────────
interface VaultEntry {
  id: string; title: string; username: string; password: string
  url: string; totp?: string; notes: string; folder: string; tags: string[]
  created_at: number; updated_at: number
}

const inputStyle: React.CSSProperties = {
  width: '100%', padding: '12px 16px', borderRadius: 10, border: '1px solid #333',
  background: '#1a1a2e', color: '#fff', fontSize: 16, boxSizing: 'border-box',
}
const btnStyle: React.CSSProperties = {
  width: '100%', padding: '12px', borderRadius: 10, border: 'none',
  background: '#3b82f6', color: '#fff', fontSize: 16, cursor: 'pointer', marginTop: 8,
}

// ── Client-Side Crypto ─────────────────────────────────────────────────
async function deriveMasterKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder()
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    enc.encode(passphrase),
    { name: 'AES-GCM', length: 256 },
    false, ['encrypt', 'decrypt'],
  )
}

async function unlockVault(passphrase: string, salt_b64: string): Promise<CryptoKey> {
  const salt = Uint8Array.from(atob(salt_b64), c => c.charCodeAt(0))
  return deriveMasterKey(passphrase, salt)
}

async function decryptVaultBlob(blob_b64: string, nonce_b64: string, vault_key: CryptoKey): Promise<VaultEntry[]> {
  const blob = Uint8Array.from(atob(blob_b64), c => c.charCodeAt(0))
  const nonce = Uint8Array.from(atob(nonce_b64), c => c.charCodeAt(0))
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, vault_key, blob)
  return JSON.parse(new TextDecoder().decode(pt))
}

// ── App ────────────────────────────────────────────────────────────────
export default function App() {
  const [unlocked, setUnlocked] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [entries, setEntries] = useState<VaultEntry[]>([])
  const [search, setSearch] = useState('')
  const [activeFolder, setActiveFolder] = useState('All')
  const [showPassword, setShowPassword] = useState(false)
  const [copied, setCopied] = useState<string | null>(null)

  const folders = ['All', ...new Set(entries.map(e => e.folder).filter(Boolean))]

  async function handleUnlock() {
    const salt_b64 = localStorage.getItem(`salt_${email}`) || 'a2FuZG9tQHNhbXBsZS5jb20='
    try {
      const master_key = await unlockVault(password, salt_b64)
      const vault_data = { encrypted_blob: '', nonce: '', version: 1 }
      if (vault_data.encrypted_blob) {
        const ents = await decryptVaultBlob(vault_data.encrypted_blob, vault_data.nonce, master_key)
        setEntries(ents)
      }
      setUnlocked(true)
    } catch {
      alert('Failed to unlock vault')
    }
  }

  async function handlePasskeyLogin() {
    const cred_id = localStorage.getItem('default_cred_id')
    if (!cred_id) { alert('No passkey registered'); return }
    const challenge_b64 = localStorage.getItem('passkey_challenge') || ''
    const cred_id_raw = Uint8Array.from(atob(cred_id), c => c.charCodeAt(0))
    const challenge_raw = Uint8Array.from(atob(challenge_b64), c => c.charCodeAt(0))
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: challenge_raw,
      allowCredentials: [{ type: 'public-key', id: cred_id_raw }],
      timeout: 60000,
      userVerification: true,
    } }) as PublicKeyCredential
    const clientDataJSON = new TextDecoder().decode((cred.response as AuthenticatorAssertionResponse).clientDataJSON)
    const signature_b64 = btoa(String.fromCharCode(...new Uint8Array((cred.response as AuthenticatorAssertionResponse).signature)))
    const authData_b64 = btoa(String.fromCharCode(...new Uint8Array((cred.response as AuthenticatorAssertionResponse).authenticatorData)))
    const r = await fetch('/auth/login-passkey', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cred_id, assertion: { client_data_json: clientDataJSON, signature: signature_b64, authenticator_data: authData_b64 } }),
    })
    const data = await r.json()
    if (data.token) {
      localStorage.setItem('token', data.token)
      setUnlocked(true)
    }
  }

  async function handleCopy(text: string, id: string) {
    await navigator.clipboard.writeText(text)
    setCopied(id)
    setTimeout(() => setCopied(null), 1500)
  }

  const filtered = entries.filter(e => {
    const matchSearch = !search || e.title.toLowerCase().includes(search.toLowerCase()) || e.username.toLowerCase().includes(search.toLowerCase())
    const matchFolder = activeFolder === 'All' || e.folder === activeFolder
    return matchSearch && matchFolder
  })

  return (
    <div style={{ fontFamily: 'system-ui, -apple-system, sans-serif', background: '#0f0f0f', color: '#fff', minHeight: '100vh', padding: '24px 16px' }}>
      {!unlocked ? (
        <div style={{ maxWidth: 400, margin: '80px auto', textAlign: 'center' as const }}>
          <div style={{ fontSize: 48, marginBottom: 8 }}>🔐</div>
          <h1 style={{ fontSize: 28, fontWeight: 700, marginBottom: 4 }}>PasskeyVault</h1>
          <p style={{ color: '#666', marginBottom: 32, fontSize: 14 }}>Zero-knowledge · Self-hosted · Passkey-first</p>
          <div style={{ marginBottom: 16 }}>
            <input value={email} onChange={e => setEmail(e.target.value)} placeholder="Email" style={inputStyle} />
          </div>
          <div style={{ marginBottom: 16, position: 'relative' }}>
            <input
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="Master passphrase"
              style={inputStyle}
            />
            <button
              onClick={() => setShowPassword(!showPassword)}
              style={{ position: 'absolute', right: 12, top: 12, background: 'none', border: 'none', color: '#666', cursor: 'pointer', fontSize: 14 }}
            >{showPassword ? '🙈' : '👁'}</button>
          </div>
          <button onClick={handleUnlock} style={btnStyle}>Unlock Vault</button>
          <button onClick={handlePasskeyLogin} style={{ ...btnStyle, background: '#1a1a2e' as const, border: '1px solid #333' }}>
            Sign in with Passkey
          </button>
          <p style={{ color: '#444', fontSize: 12, marginTop: 16 }}>
            No account? Your vault is stored on your own server.
          </p>
        </div>
      ) : (
        <div style={{ maxWidth: 800, margin: '0 auto' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
            <h2 style={{ fontSize: 20, fontWeight: 600 }}>🔐 {entries.length} entries</h2>
            <button
              onClick={() => { setUnlocked(false); setEntries([]) }}
              style={{ background: '#1a1a2e', border: '1px solid #333', color: '#888', padding: '6px 14px', borderRadius: 8, cursor: 'pointer', fontSize: 13 }}
            >Lock</button>
          </div>
          <input
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search vault..."
            style={{ ...inputStyle, marginBottom: 16 }}
          />
          <div style={{ display: 'flex', gap: 8, marginBottom: 20, flexWrap: 'wrap' as const }}>
            {folders.map(f => (
              <button
                key={f}
                onClick={() => setActiveFolder(f)}
                style={{
                  padding: '4px 14px', borderRadius: 20, border: 'none', cursor: 'pointer', fontSize: 13,
                  background: activeFolder === f ? '#3b82f6' : '#1a1a2e', color: '#fff',
                }}
              >{f}</button>
            ))}
          </div>
          <div style={{ display: 'grid', gap: 10 }}>
            {filtered.length === 0 && (
              <div style={{ textAlign: 'center', color: '#444', padding: 40, fontSize: 14 }}>
                {entries.length === 0 ? 'Vault is empty. Add entries to get started.' : 'No entries match your search.'}
              </div>
            )}
            {filtered.map(entry => (
              <div key={entry.id} style={{ background: '#161616', padding: 16, borderRadius: 12, border: '1px solid #222' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: 15 }}>{entry.title || 'Untitled'}</div>
                    <div style={{ color: '#888', fontSize: 13, marginTop: 2 }}>{entry.username || entry.url || '—'}</div>
                    {entry.url && <div style={{ color: '#444', fontSize: 12, marginTop: 1 }}>{entry.url}</div>}
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                    <button onClick={() => handleCopy(entry.username, entry.id + 'u')} style={{ background: '#222', border: 'none', padding: '6px 10px', borderRadius: 6, cursor: 'pointer', fontSize: 13, color: '#888' }}>
                      {copied === entry.id + 'u' ? '✅' : '📋'}
                    </button>
                    <button onClick={() => handleCopy(entry.password, entry.id + 'p')} style={{ background: '#222', border: 'none', padding: '6px 10px', borderRadius: 6, cursor: 'pointer', fontSize: 13, color: '#888' }}>
                      {copied === entry.id + 'p' ? '✅' : '🔑'}
                    </button>
                  </div>
                </div>
                {entry.tags.length > 0 && (
                  <div style={{ marginTop: 10, display: 'flex', gap: 4, flexWrap: 'wrap' as const }}>
                    {entry.tags.map(t => (
                      <span key={t} style={{ fontSize: 11, background: '#1a1a2e', padding: '2px 8px', borderRadius: 8, color: '#666' }}>#{t}</span>
                    ))}
                  </div>
                )}
                {entry.notes && <div style={{ marginTop: 8, fontSize: 12, color: '#444', fontStyle: 'italic' }}>{entry.notes.slice(0, 80)}{entry.notes.length > 80 ? '...' : ''}</div>}
                {entry.totp && (
                  <div style={{ marginTop: 8, fontFamily: 'monospace', fontSize: 14, color: '#f59e0b', background: '#1a1a0a', padding: '4px 10px', borderRadius: 6, display: 'inline-block' }}>
                    TOTP: {entry.totp.slice(0, 3)}****
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
