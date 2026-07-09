#!/usr/bin/env python3
"""
Local LLM Engine — CodeHunter Offline Mode
Uses Ollama for local inference: report generation, plausibility checks, trust scoring.
Supports any Ollama model (llama3.3, mistral, codellama, etc.)
"""
import os, json
from typing import Optional

OLLAMA_BASE = os.environ.get("OLLAMA_BASE", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.3")
OLLAMA_EMBED_MODEL = os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text")
USE_LOCAL = os.environ.get("USE_LOCAL_LLM", "false").lower() == "true"
LOCAL_EMBED = os.environ.get("USE_LOCAL_EMBED", "false").lower() == "true"


def complete(prompt: str, model: Optional[str] = None, temperature: float = 0.2, max_tokens: int = 1024) -> str:
    """Send a completion request to Ollama. Falls back to LiteLLM if USE_LOCAL_LLM=false."""
    if not USE_LOCAL:
        return _litellm_fallback(prompt, model or OLLAMA_MODEL)
    try:
        import requests
        r = requests.post(
            f"{OLLAMA_BASE}/api/generate",
            json={"model": model or OLLAMA_MODEL, "prompt": prompt, "temperature": temperature, "num_predict": max_tokens, "stream": False},
            timeout=120,
        )
        r.raise_for_status()
        return r.json().get("response", "").strip()
    except Exception as e:
        print(f"[Ollama] complete failed ({e}) — falling back to LiteLLM")
        return _litellm_fallback(prompt, model or OLLAMA_MODEL)


def _litellm_fallback(prompt: str, model: str) -> str:
    try:
        import requests
        api_key = os.environ.get("LLM_API_KEY", os.environ.get("OPENAI_API_KEY", ""))
        base = os.environ.get("LITELLM_API_BASE", "https://api.litellm.net")
        r = requests.post(
            f"{base}/message",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": "claude-3-5-sonnet", "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
            timeout=45,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    except Exception as e:
        print(f"[LiteLLM] fallback failed: {e}")
        return ""


def embed(texts: list[str]) -> list[list[float]]:
    """Get embeddings via Ollama nomic-embed-text (1536-dim) or BGE-M3 via local HTTP server."""
    if LOCAL_EMBED:
        return _ollama_embed(texts)
    return _bge_m3_embed(texts)


def _ollama_embed(texts: list[str]) -> list[list[float]]:
    try:
        import requests
        vectors = []
        for text in texts:
            r = requests.post(f"{OLLAMA_BASE}/api/embeddings", json={"model": OLLAMA_EMBED_MODEL, "prompt": text}, timeout=30)
            r.raise_for_status()
            vectors.append(r.json().get("embedding", []))
        return vectors
    except Exception as e:
        print(f"[Ollama Embed] failed: {e}")
        return [[0.0] * 1536 for _ in texts]


def _bge_m3_embed(texts: list[str]) -> list[list[float]]:
    try:
        import requests
        api_key = os.environ.get("BGE_API_KEY", "")
        r = requests.post(
            f"{os.environ.get('BGE_EMBED_URL', 'http://localhost:8080')}/embed",
            json={"text": texts[0] if len(texts) == 1 else texts},
            timeout=30,
            headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
        )
        if r.status_code == 200:
            data = r.json()
            if isinstance(data.get("embedding"), list):
                return [data["embedding"]]
            return data.get("embeddings", [[0.0] * 1024])
    except Exception as e:
        print(f"[BGE-M3] embed failed: {e}")
    return [[0.0] * 1024 for _ in texts]


def ollama_health() -> dict:
    try:
        import requests
        r = requests.get(f"{OLLAMA_BASE}/api/tags", timeout=5)
        models = [m["name"] for m in r.json().get("models", [])]
        return {"status": "ok", "available_models": models, "active_model": OLLAMA_MODEL}
    except Exception as e:
        return {"status": f"unreachable: {e}", "available_models": [], "active_model": OLLAMA_MODEL}


def pull_model(model: str) -> dict:
    try:
        import requests, threading
        def _pull():
            requests.post(f"{OLLAMA_BASE}/api/pull", json={"name": model}, timeout=7200)
        threading.Thread(target=_pull, daemon=True).start()
        return {"status": "pull_started", "model": model}
    except Exception as e:
        return {"status": f"failed: {e}"}


def generate_report_locally(snippet: str, title: str, severity: str, cwe_id: str, language: str, **kwargs) -> str:
    prompt = f"""You are a senior security researcher. Write a complete bug bounty report in markdown.
Title: {title}
Severity: {severity}
Language: {language}
CWE: {cwe_id}
Snippet:
```
{snippet}
```
Include all of: Summary, Vulnerability Details, Proof of Concept, Impact, Remediation, References.
Output ONLY the markdown report. No preamble."""
    return complete(prompt, temperature=0.2, max_tokens=1024)


def plausibility_check_locally(snippet: str, title: str, severity: str, cwe_id: str) -> tuple[float, str]:
    prompt = f"""You are a security researcher evaluating a community-submitted bug bounty finding.
Title: {title}
Severity: {severity}
CWE: {cwe_id}
Code snippet:
```
{snippet}
```
Evaluate: Does this finding's description match the code? Is the severity consistent with the CWE?
Is the claim plausible, specific, and actionable? Rate: PLAUSIBLE, UNCERTAIN, or IMPROBABLE.
Give a 1-2 sentence explanation and confidence score from 0.0 to 1.0."""
    result = complete(prompt, temperature=0.1, max_tokens=200)
    score, verdict = 0.5, "UNCERTAIN"
    for line in result.split("\n"):
        if "PLAUSIBLE" in line.upper():
            verdict = "PLAUSIBLE"; score = 0.8
        elif "IMPROBABLE" in line.upper():
            verdict = "IMPROBABLE"; score = 0.2
        elif "UNCERTAIN" in line.upper():
            verdict = "UNCERTAIN"; score = 0.5
    return score, verdict


if __name__ == "__main__":
    h = ollama_health()
    print(f"Ollama: {h['status']}")
    print(f"Available models: {h['available_models']}")
    print(f"USE_LOCAL={USE_LOCAL}, LOCAL_EMBED={LOCAL_EMBED}")
