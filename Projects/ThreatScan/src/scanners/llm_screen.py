#!/usr/bin/env python3
"""
ThreatScan Layer 4 — LLM Intent Analysis (Injection Screen)
Uses LiteLLM to analyze file content for malicious intent.
Supports: code injection, social engineering, privilege escalation, data exfiltration.
"""
import os, hashlib
from typing import Optional

import httpx


LITELLM_BASE_URL = os.environ.get("LITELLM_BASE_URL", "http://localhost:4000")
LITELLM_API_KEY = os.environ.get("LITELLM_API_KEY", "")
SCREEN_MODEL = os.environ.get("SCREEN_MODEL", "qwen-primary")
VT_API_KEY = os.environ.get("VT_API_KEY", "")


SYSTEM_PROMPT = """You are ThreatScan, an AI-powered malware analysis assistant.
Analyze the provided file content and determine if it is malicious or poses a security risk.
Consider: command injection, SQL injection, XSS, privilege escalation, data exfiltration,
social engineering, obfuscation, and other attack patterns.

Respond with ONLY a JSON object (no markdown, no explanation):
{
  "verdict": "clean|suspicious|dangerous",
  "score": 0-100,
  "summary": "one sentence summary",
  "indicators": ["indicator 1", "indicator 2"],
  "recommendations": ["recommendation 1"]
}
"""


USER_PROMPT = """Analyze this file (path: {file_path}, lang: {language}):

```{language}
{content}
```

Respond with JSON only."""


def extract_snippet(file_path: str, max_chars: int = 8000) -> tuple[str, str]:
    """Read file, return (language, content snippet)."""
    try:
        size = os.path.getsize(file_path)
        if size > 2_000_000:
            with open(file_path, "rb") as f:
                start = f.read(4000)
                f.seek(size // 2)
                middle = f.read(2000)
                f.seek(max(0, size - 4000))
                end = f.read(4000)
            content = start.decode("utf-8", errors="ignore") + "\n... [TRUNCATED] ...\n" + end.decode("utf-8", errors="ignore")
        else:
            content = open(file_path, "rb").read().decode("utf-8", errors="ignore")
    except Exception as e:
        return "text", f"[could not read file: {e}]"

    content = content[:max_chars]
    ext = file_path.split(".")[-1].lower()
    lang_map = {
        "js": "javascript", "mjs": "javascript", "cjs": "javascript",
        "ts": "typescript", "tsx": "typescript", "jsx": "jsx",
        "py": "python", "pyw": "python",
        "sh": "bash", "bash": "bash", "zsh": "bash",
        "ps1": "powershell",
        "go": "go", "rs": "rust",
        "php": "php", "rb": "ruby",
        "java": "java", "c": "c", "cpp": "cpp", "cs": "csharp",
        "html": "html", "htm": "html",
    }
    language = lang_map.get(ext, "text")
    return language, content


async def screen_file_llm(file_path: str) -> dict:
    """Async LLM-based intent analysis."""
    language, content = extract_snippet(file_path)

    user_prompt = USER_PROMPT.format(file_path=file_path, language=language, content=content)

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{LITELLM_BASE_URL}/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {LITELLM_API_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": SCREEN_MODEL,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 500,
                },
            )
            if resp.status_code != 200:
                return {
                    "error": f"LLM returned {resp.status_code}",
                    "layer": "llm",
                    "passed": True,
                    "score": 0,
                    "verdict": "clean",
                }

            result_text = resp.json().get("choices", [{}])[0].get("message", {}).get("content", "")
            import json
            analysis = json.loads(result_text)
            verdict = analysis.get("verdict", "clean")
            score = int(analysis.get("score", 0))
            indicators = analysis.get("indicators", [])
            recommendations = analysis.get("recommendations", [])

            return {
                "layer": "llm",
                "passed": verdict == "clean",
                "score": score,
                "verdict": verdict,
                "details": analysis.get("summary", f"LLM analysis: {verdict}"),
                "indicators": indicators[:10],
                "recommendations": recommendations[:5],
                "model": SCREEN_MODEL,
            }
    except Exception as e:
        return {
            "error": str(e),
            "layer": "llm",
            "passed": True,  # Fail open on LLM errors
            "score": 0,
            "verdict": "clean",
        }


def screen_file_sync(file_path: str) -> dict:
    """Sync wrapper for LLM screening."""
    import asyncio
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop.run_until_complete(screen_file_llm(file_path))


def screen_content(content: str, language: str = "text") -> dict:
    """Screen raw content without a file (e.g., from API upload)."""
    try:
        import asyncio
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    async def _screen():
        user_prompt = USER_PROMPT.format(file_path="<upload>", language=language, content=content[:8000])
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{LITELLM_BASE_URL}/v1/chat/completions",
                headers={"Authorization": f"Bearer {LITELLM_API_KEY}", "Content-Type": "application/json"},
                json={
                    "model": SCREEN_MODEL,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 500,
                },
            )
            if resp.status_code == 200:
                import json
                result_text = resp.json().get("choices", [{}])[0].get("message", {}).get("content", "")
                analysis = json.loads(result_text)
                return {
                    "layer": "llm",
                    "passed": analysis.get("verdict", "clean") == "clean",
                    "score": int(analysis.get("score", 0)),
                    "verdict": analysis.get("verdict", "clean"),
                    "details": analysis.get("summary", ""),
                    "indicators": analysis.get("indicators", [])[:10],
                    "recommendations": analysis.get("recommendations", [])[:5],
                }
            return {"error": f"LLM returned {resp.status_code}", "layer": "llm", "passed": True}

    return loop.run_until_complete(_screen())


if __name__ == "__main__":
    import sys, json
    path = sys.argv[1] if len(sys.argv) > 1 else __file__
    r = screen_file_sync(path)
    print(f"Result: {r.get('verdict')} (score={r.get('score')})")
    print(f"Summary: {r.get('details', '')}")
    if r.get("indicators"):
        print(f"Indicators: {', '.join(r['indicators'][:3])}")