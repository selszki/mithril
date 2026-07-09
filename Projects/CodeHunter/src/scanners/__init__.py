# Scanners
from .canonical import Finding
from .pipeline import ScannerPipeline, ScanRequest, ScanResponse

def run_pipeline(code: str, filename: str = "input", language: str = "python", use_scanners: tuple = ("semgrep", "bandit", "trivy", "gitleaks")) -> list[Finding]:
    """Convenience function wrapping ScannerPipeline.scan()."""
    req = ScanRequest(code=code, filename=filename, language=language, use_scanners=use_scanners)
    pipeline = ScannerPipeline()
    return pipeline.scan(req).findings

__all__ = ["Finding", "ScannerPipeline", "ScanRequest", "ScanResponse", "run_pipeline"]