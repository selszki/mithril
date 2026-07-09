#!/usr/bin/env python3
"""
CVSS 3.1 Calculator — wraps the RedHat cvss library.
Install: pip install cvss
Reference: https://github.com/RedHatProductSecurity/cvss
"""
import sys

try:
    from cvss import CVSS3 as _CVSS3
except ImportError:
    _CVSS3 = None

SEV_MAP = {
    "None": "NONE", "Low": "LOW",
    "Medium": "MEDIUM", "High": "HIGH", "Critical": "CRITICAL",
}

def calculate_cvss(vector_or_score) -> tuple:
    """
    Returns (score: float, severity: str, raw_vector: str).
    vector_or_score can be:
      - float/int: treated as a pre-computed score
      - str starting with 'CVSS:': parsed as CVSS 3.1 vector
      - any other str: attempted as float
    """
    if isinstance(vector_or_score, (int, float)):
        s = float(vector_or_score)
        return s, _sev_from_score(s), f"base_score={s}"

    v = str(vector_or_score)
    if _CVSS3 is None:
        return _fallback(v)

    if not v.startswith("CVSS:"):
        try:
            s = float(v)
            return s, _sev_from_score(s), f"base_score={s}"
        except ValueError:
            return 0.0, "NONE", "invalid"

    try:
        c = _CVSS3(v)
        score = float(c.scores()[0])
        sev = SEV_MAP.get(c.severities()[0], "NONE")
        return score, sev, v
    except Exception:
        return _fallback(v)

def _sev_from_score(s: float) -> str:
    if s >= 9.0: return "CRITICAL"
    if s >= 7.0: return "HIGH"
    if s >= 4.0: return "MEDIUM"
    if s >= 0.1: return "LOW"
    return "NONE"

def _fallback(v: str) -> tuple:
    """Fallback when cvss library unavailable."""
    if not v.startswith("CVSS:"):
        return 0.0, "NONE", v
    # Try to extract numeric score from NVD-style vector
    import re
    m = re.search(r"C:([HLN])/I:([HLN])/A:([HLN])", v)
    if not m:
        return 0.0, "NONE", v
    CIA = {"H": 0.56, "L": 0.22, "N": 0.00}
    c, i_s, a = CIA.get(m.group(1), 0), CIA.get(m.group(2), 0), CIA.get(m.group(3), 0)
    iss = 1.0 - ((1.0 - c) * (1.0 - i_s) * (1.0 - a))
    if iss <= 0:
        return 0.0, "NONE", v
    impact = 6.42 * iss
    from urllib.parse import parse_qs
    av_m = re.search(r"AV:([NALP])", v)
    ac_m = re.search(r"AC:([HL])", v)
    pr_m = re.search(r"PR:([NLH])", v)
    ui_m = re.search(r"UI:([NP])", v)
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}.get(av_m.group(1) if av_m else "", 0.85)
    ac = {"H": 0.44, "L": 0.77}.get(ac_m.group(1) if ac_m else "", 0.77)
    pr = {"N": 0.85, "L": 0.62, "H": 0.27}.get(pr_m.group(1) if pr_m else "", 0.85)
    ui = {"N": 0.85, "P": 0.62}.get(ui_m.group(1) if ui_m else "", 0.85)
    scope_c = bool(re.search(r"S:C", v))
    ax = av * ac * pr * ui
    base = min(round(impact + ax, 1), 10.0) if not scope_c else min(round(1.08 * (7.52 * (iss - 0.029) + ax + 1.5), 1), 10.0)
    return base, _sev_from_score(base), v

if __name__ == "__main__":
    import re
    tests = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L", 4.8),
        ("CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 3.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 8.2),
        (9.5, 9.5),
        ("CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H", 9.3),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.5),
    ]
    ok_count = 0
    for vec, expected in tests:
        score, sev, _ = calculate_cvss(vec)
        ok = abs(score - expected) < 0.3
        if ok: ok_count += 1
        print(f"{'✅' if ok else '❌'} {str(vec):65s} → {score} ({sev})  [expect ~{expected}]")
    print(f"\n{ok_count}/{len(tests)} passed")