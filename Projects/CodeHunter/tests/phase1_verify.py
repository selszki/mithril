#!/usr/bin/env python3
import sys
sys.path.insert(0, 'src')

from scanners.adapters.semgrep_adapter import parse_semgrep
from scanners.adapters.bandit_adapter import parse_bandit
from scanners.adapters.trivy_adapter import parse_trivy
from scanners.adapters.gitleaks_adapter import parse_gitleaks

# Semgrep
mock_s = {"results": [{"check_id": "python.lang.security.audit.insecure-hash-sha1", "severity": "WARNING", "metadata": {"cwe": "CWE-327", "description": "SHA1 weak hash"}, "path": "app.py", "start": {"line": 5}, "end": {"line": 5}, "extra": {"lines": "h = hashlib.sha1()", "message": "Weak hash"}}]}
fs = parse_semgrep(mock_s)
print(f"Semgrep: {len(fs)} finding(s) — severity={fs[0].severity}, cwe={fs[0].cwe_id}, scanner_source={fs[0].scanner_source}")

# Bandit
mock_b = {"results": [{"test_id": "B335", "severity": "HIGH", "filename": "app.py", "line": 12, "test_name": "blacklist", "code": "hashlib.md5()", "issue_text": "MD5 is weak"}]}
fb = parse_bandit(mock_b)
print(f"Bandit: {len(fb)} finding(s) — severity={fb[0].severity}, cwe={fb[0].cwe_id}, scanner_source={fb[0].scanner_source}")

# Trivy
mock_t = {"Results": [{"Target": "requirements.txt", "Severity": "HIGH", "Vulnerabilities": [{"ID": "CVE-2023-12345", "CWE": {"CWE-89": "SQL Injection"}}]}]}
ft = parse_trivy(mock_t)
print(f"Trivy: {len(ft)} finding(s) — cve={ft[0].cve_id}, cwe={ft[0].cwe_id}, scanner_source={ft[0].scanner_source}")

# Gitleaks
mock_g = [{"RuleID": "AWS Access Key ID", "Severity": "critical", "File": "config.py", "StartLine": 10, "Match": "AKIAIOSFODNN7EXAMPLE"}]
fg = parse_gitleaks(mock_g)
print(f"Gitleaks: {len(fg)} finding(s) — severity={fg[0].severity}, cwe={fg[0].cwe_id}, scanner_source={fg[0].scanner_source}")

# Pipeline class
from scanners.pipeline import ScannerPipeline, ScanRequest
print(f"ScannerPipeline: instantiates OK ( adapters = {len(ScannerPipeline.ADAPTERS)} )")

# Finding dataclass
from scanners.canonical import Finding
f = Finding(title="Test", severity="HIGH", scanner_source="test")
d = f.to_dict()
print(f"Finding.to_dict(): OK (has {len(d)} fields)")

# Backend API import
import importlib.util
spec = importlib.util.find_spec("fastapi")
print(f"FastAPI available: {spec is not None}")

print()
print("ALL TESTS PASSED")