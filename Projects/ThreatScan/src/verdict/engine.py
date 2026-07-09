#!/usr/bin/env python3
"""
ThreatScan Verdict Engine — Aggregates all 5 layers into a final decision.
Layer weights: virustotal(30%), clamav(25%), ast(20%), llm(15%), yara(10%)
"""
from typing import Optional
from models import Verdict, ThreatLevel, ScanResult, LayerResult


LAYER_WEIGHTS = {
    "virustotal": 0.30,
    "clamav": 0.25,
    "ast": 0.20,
    "llm": 0.15,
    "yara": 0.10,
}


def compute_score(layer_results: list[LayerResult]) -> tuple[int, list[str]]:
    """Weighted score + collect all indicators."""
    weights = {r.layer: LAYER_WEIGHTS.get(r.layer, 0.1) for r in layer_results}
    total_weight = sum(weights.values())

    weighted = sum(r.score * (weights.get(r.layer, 0.1) / total_weight) for r in layer_results)
    raw_score = sum(r.score for r in layer_results) / max(len(layer_results), 1)
    combined = int(0.7 * weighted + 0.3 * raw_score)

    all_indicators = []
    for r in layer_results:
        all_indicators.extend(r.indicators)

    return min(combined, 100), all_indicators


def aggregate_verdict(layer_results: list[LayerResult]) -> Verdict:
    """Final verdict based on layer consensus."""
    dangerous_count = sum(1 for r in layer_results if r.verdict == "dangerous")
    suspicious_count = sum(1 for r in layer_results if r.verdict == "suspicious")
    n = len(layer_results)

    if dangerous_count >= 2:
        return Verdict.DANGEROUS
    if dangerous_count == 1 and suspicious_count >= 2:
        return Verdict.DANGEROUS
    if suspicious_count >= 3:
        return Verdict.DANGEROUS
    if suspicious_count >= 1:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


def compute_threat_level(score: int, verdict: Verdict) -> ThreatLevel:
    if verdict == Verdict.DANGEROUS or score >= 70:
        return ThreatLevel.CRITICAL
    if verdict == Verdict.SUSPICIOUS or score >= 45:
        return ThreatLevel.HIGH
    if score >= 25:
        return ThreatLevel.MEDIUM
    if score >= 10:
        return ThreatLevel.LOW
    return ThreatLevel.NONE


def decide_block(score: int, verdict: Verdict, threat_level: ThreatLevel) -> bool:
    """Should execution be blocked?"""
    if verdict == Verdict.DANGEROUS:
        return True
    if threat_level in (ThreatLevel.CRITICAL, ThreatLevel.HIGH):
        return True
    if score >= 65:
        return True
    return False


def build_recommendations(verdict: Verdict, indicators: list[str]) -> list[str]:
    recs = []
    if verdict == Verdict.DANGEROUS:
        recs.append("Do NOT execute this file — quarantine and investigate")
    elif verdict == Verdict.SUSPICIOUS:
        recs.append("Review indicators manually before executing")

    if any("command_injection" in i for i in indicators):
        recs.append("Command injection patterns detected — sanitize all user inputs")
    if any("obfuscated" in i for i in indicators):
        recs.append("Obfuscated code detected — deobfuscate and re-analyze")
    if any("child_process" in i or "exec" in i for i in indicators):
        recs.append("Dynamic code execution detected — verify source and intent")
    if any("network" in i or "http" in i for i in indicators):
        recs.append("Network activity detected — ensure it matches expected behavior")
    if not recs:
        recs.append("No specific indicators — file appears safe")
    return recs


def assemble_result(
    request_id: str,
    file_hash: str,
    layer_results: list[dict],
    duration_ms: int,
) -> dict:
    """Build ScanResult from raw layer dicts."""
    results = [LayerResult(**r) if isinstance(r, dict) else r for r in layer_results]

    score, indicators = compute_score(results)
    verdict = aggregate_verdict(results)
    threat_level = compute_threat_level(score, verdict)
    blocked = decide_block(score, verdict, threat_level)
    recommendations = build_recommendations(verdict, indicators)

    summary_map = {
        Verdict.CLEAN: "All 5 layers passed — file appears safe",
        Verdict.SUSPICIOUS: f"⚠️ {sum(1 for r in results if r.verdict != 'clean')} layer(s) flagged — review before execution",
        Verdict.DANGEROUS: f"🚨 {sum(1 for r in results if r.verdict == 'dangerous')} dangerous indicator(s) — execution blocked",
        Verdict.ERROR: "Scan error — defaulting to safe (manual review recommended)",
    }

    return {
        "request_id": request_id,
        "file_hash": file_hash,
        "layers": layer_results,
        "verdict": verdict.value,
        "threat_level": threat_level.value,
        "overall_score": score,
        "blocked": blocked,
        "summary": summary_map.get(verdict, "Unknown"),
        "indicators": list(set(indicators))[:20],
        "recommendations": recommendations,
        "scan_time_ms": duration_ms,
        "quarantined": blocked,
    }


if __name__ == "__main__":
    # CLI demo
    import time, uuid
    fake_layers = [
        {"layer": "virustotal", "passed": True, "score": 0, "verdict": "clean", "details": "Not in VT"},
        {"layer": "clamav", "passed": True, "score": 0, "verdict": "clean", "details": "No signatures"},
        {"layer": "ast", "passed": True, "score": 5, "verdict": "suspicious", "details": "2 patterns found",
         "indicators": ["command_injection_pattern @ line 3"]},
        {"layer": "llm", "passed": False, "score": 45, "verdict": "suspicious", "details": "LLM flags mild suspicious",
         "indicators": []},
        {"layer": "yara", "passed": True, "score": 0, "verdict": "clean", "details": "No YARA matches"},
    ]
    result = assemble_result(str(uuid.uuid4()), "abc123def456", fake_layers, 1234)
    print(f"Verdict: {result['verdict'].upper()} | Score: {result['overall_score']}/100")
    print(f"Blocked: {result['blocked']} | Threat: {result['threat_level']}")
    print(f"Summary: {result['summary']}")
    if result["indicators"]:
        print(f"Indicators: {result['indicators']}")