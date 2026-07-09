"""
Scanner Pipeline — orchestrates all 8 adapters, runs them against code, normalizes output.
Phase 1 + Phase 3: semgrep, bandit, trivy, gitleaks, gosec, grype, trufflehog, nuclei.
"""
import json, subprocess, tempfile, os, time
from typing import Optional
from dataclasses import dataclass
from .canonical import Finding

@dataclass
class ScanRequest:
    code: str
    language: Optional[str] = None
    filename: Optional[str] = None
    use_scanners: tuple[str, ...] = ("semgrep", "bandit", "trivy", "gitleaks", "gosec", "grype", "trufflehog", "nuclei")

@dataclass
class ScanResponse:
    findings: list[Finding]
    raw_outputs: dict
    scan_time_ms: int
    scanners_run: list[str]

LANG_MAP = {".py": "python", ".js": "javascript", ".ts": "typescript", ".jsx": "javascript", ".tsx": "typescript", ".java": "java", ".go": "go", ".rb": "ruby", ".rs": "rust", ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".php": "php", ".swift": "swift", ".kt": "kotlin", ".scala": "scala"}

class ScannerPipeline:
    ADAPTERS = {
        "semgrep": "scanners.adapters.semgrep_adapter",
        "bandit": "scanners.adapters.bandit_adapter",
        "trivy": "scanners.adapters.trivy_adapter",
        "gitleaks": "scanners.adapters.gitleaks_adapter",
        "gosec": "scanners.adapters.gosec_adapter",
        "grype": "scanners.adapters.grype_adapter",
        "trufflehog": "scanners.adapters.trufflehog_adapter",
        "nuclei": "scanners.adapters.nuclei_adapter",
    }

    def scan(self, req: ScanRequest) -> ScanResponse:
        start = time.time()
        raw_outputs, findings, scanners_run = {}, [], []
        with tempfile.TemporaryDirectory() as tmpdir:
            lang = req.language or self._detect_lang(req.filename or "", req.code)
            filepath = os.path.join(tmpdir, req.filename or "code")
            with open(filepath, "w", errors="replace") as f:
                f.write(req.code)
            for scanner in req.use_scanners:
                try:
                    result = self._run(scanner, filepath, lang)
                    raw_outputs[scanner] = result["raw"]
                    findings.extend(result["findings"])
                    scanners_run.append(scanner)
                except Exception as e:
                    raw_outputs[scanner] = {"error": str(e)}
        return ScanResponse(findings=findings, raw_outputs=raw_outputs, scan_time_ms=int((time.time() - start) * 1000), scanners_run=scanners_run)

    def _run(self, scanner: str, filepath: str, language: str) -> dict:
        methods = {
            "semgrep": self._semgrep, "bandit": self._bandit, "trivy": self._trivy,
            "gitleaks": self._gitleaks, "gosec": self._gosec, "grype": self._grype,
            "trufflehog": self._trufflehog, "nuclei": self._nuclei,
        }
        if scanner not in methods:
            raise ValueError(f"Unknown scanner: {scanner}")
        return methods[scanner](filepath, language)

    def _run_bin(self, cmd: list, stdin_data: str = None, timeout: int = 90) -> tuple:
        try:
            result = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr
        except FileNotFoundError:
            return -1, "", f"{cmd[0]} not installed"
        except subprocess.TimeoutExpired:
            return -2, "", "timeout"
        except Exception as e:
            return -3, "", str(e)

    def _semgrep(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["semgrep", "--json", "--no-git-ignore", filepath])
        if rc not in (0, 1) or not out:
            return {"raw": {}, "findings": []}
        data = json.loads(out)
        from scanners.adapters.semgrep_adapter import parse_semgrep
        return {"raw": data, "findings": parse_semgrep(data)}

    def _bandit(self, filepath: str, lang: str) -> dict:
        if lang != "python":
            return {"raw": {}, "findings": []}
        rc, out, _ = self._run_bin(["bandit", "-f", "json", "-r", filepath])
        if not out:
            return {"raw": {}, "findings": []}
        from scanners.adapters.bandit_adapter import parse_bandit
        return {"raw": json.loads(out), "findings": parse_bandit(json.loads(out))}

    def _trivy(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["trivy", "fs", "--format", "json", "--skip-dirs", "node_modules", filepath])
        if not out:
            return {"raw": {}, "findings": []}
        from scanners.adapters.trivy_adapter import parse_trivy
        return {"raw": json.loads(out), "findings": parse_trivy(json.loads(out))}

    def _gitleaks(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["gitleaks", "detect", "--source", filepath, "--report-format", "json"])
        try:
            data = json.loads(out) if out else []
            if not isinstance(data, list):
                data = []
        except json.JSONDecodeError:
            data = []
        from scanners.adapters.gitleaks_adapter import parse_gitleaks
        return {"raw": {"results": data}, "findings": parse_gitleaks(data)}

    def _gosec(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["gosec", "-fmt", "json", filepath])
        if not out:
            return {"raw": {}, "findings": []}
        from scanners.adapters.gosec_adapter import parse_gosec
        return {"raw": json.loads(out), "findings": parse_gosec(json.loads(out))}

    def _grype(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["grype", "dir", filepath, "--json"])
        if not out:
            return {"raw": {}, "findings": []}
        from scanners.adapters.grype_adapter import parse_grype
        return {"raw": json.loads(out), "findings": parse_grype(json.loads(out))}

    def _trufflehog(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["trufflehog", "filesystem", filepath, "--json"])
        try:
            data = json.loads(out) if out else []
            if not isinstance(data, list):
                data = [data]
        except json.JSONDecodeError:
            data = []
        from scanners.adapters.trufflehog_adapter import parse_trufflehog
        return {"raw": {"results": data}, "findings": parse_trufflehog(data)}

    def _nuclei(self, filepath: str, _) -> dict:
        rc, out, _ = self._run_bin(["nuclei", "-json-export", "/dev/stdout", "-l", filepath])
        lines = [json.loads(l) for l in out.splitlines() if l.strip()] if out else []
        from scanners.adapters.nuclei_adapter import parse_nuclei
        return {"raw": {"results": lines}, "findings": parse_nuclei(lines)}

    def _detect_lang(self, filename: str, code: str) -> str:
        ext = os.path.splitext(filename)[1].lower()
        if ext in LANG_MAP:
            return LANG_MAP[ext]
        if "#!/bin/bash" in code or "#!/bin/sh" in code:
            return "bash"
        if "<?php" in code:
            return "php"
        if "func main()" in code:
            return "go"
        if "def " in code and ":" in code:
            return "python"
        if "function " in code and "const " in code:
            return "javascript"
        return "unknown"

def run_pipeline(code: str, filename: str = None, language: str = None) -> list[Finding]:
    return ScannerPipeline().scan(ScanRequest(code=code, filename=filename, language=language)).findings
