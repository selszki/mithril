# ThreatScan — 5-Layer Pre-Execution File Scanner

> Before you run it, scan it. ThreatScan runs files through 5 independent security layers before execution is allowed — combining VirusTotal, ClamAV, AST structural analysis, LLM intent screening, and YARA rules.

## Architecture

```
Agent file drop → ThreatScan API → 5 scan layers → verdict
                                                 ├── Layer 1: VirusTotal (hash lookup, no upload)
                                                 ├── Layer 2: ClamAV (signature scan)
                                                 ├── Layer 3: AST (structural pattern analysis)
                                                 ├── Layer 4: LLM (intent/behavioral screen)
                                                 └── Layer 5: YARA (binary/packed detection)
                                     clean → auto-approve
                                     suspicious → Telegram alert w/ review
                                     dangerous → block + quarantine
```

## Products
- **GhostOut** — Privacy erasure (data broker removal)
- **CodeHunter** — Bug bounty research platform
- **RedFlag** — Real-time threat exposure monitoring
- **Sentinel** — Privacy-first SIEM
- **CipherGate** — MPC crypto inheritance
- **PasskeyVault** — Zero-knowledge password manager
- **ThreatScan** — 5-layer pre-execution file scanner ← you
- **IronGate** — Gateway-level threat monitoring (planned)

---

## Layers

| Layer | Method | What it catches |
|-------|--------|-----------------|
| **VirusTotal** | SHA-256 hash lookup | Known malware, suspicious files flagged by 70+ AV engines |
| **ClamAV** | Signature scan | Trojan, ransomware, worm signatures |
| **AST** | Regex + lightweight AST parse | Command injection, obfuscation, dangerous API calls |
| **LLM** | LiteLLM intent analysis | Social engineering, privilege escalation, data exfiltration |
| **YARA** | Rule matching | Packed binaries, exploit payloads, APT indicators |

## Verdict Weights

| Layer | Weight |
|------|--------|
| VirusTotal | 30% |
| ClamAV | 25% |
| AST | 20% |
| LLM | 15% |
| YARA | 10% |

## Setup

```bash
pip install -r requirements.txt
export VT_API_KEY=your_key
export LITELLM_BASE_URL=http://litellm:4000
export LITELLM_API_KEY=your_key
python -m api.main
# API at http://localhost:8765
```

## API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `POST /scan` | Upload | Upload + scan file through all 5 layers |
| `GET /scan/hash/{sha256}` | Hash check | VT lookup by hash (no upload) |
| `POST /scan/batch` | Batch | Check multiple hashes at once |
| `GET /scan/status/{scan_id}` | Status | Poll scan progress |
| `GET /health` | Health | Service status + available layers |

## Running Tests

```bash
PYTHONPATH=src pytest tests/ -v
```

## MITHRIL Ethos

- **Sovereignty first** — You control your scanner, your rules, your thresholds
- **Defense in depth** — 5 independent layers, no single point of failure
- **Open by default** — YARA rules and AST patterns are easily extensible
- **Self-hostable** — Runs on your own infrastructure, no telemetry to third parties

## Architecture Note

Layer 4 (LLM) requires a LiteLLM endpoint. Layer 5 (YARA) requires `.yar` rule files in `rules/` — the scanner gracefully passes through if no rules are deployed. Configure via environment variables — no hardcoded secrets.