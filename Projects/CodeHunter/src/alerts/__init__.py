# Alerts module
from .telegram import send_alert, send_cve_digest, send_findings_digest, dispatch_new_cves
__all__ = ["send_alert", "send_cve_digest", "send_findings_digest", "dispatch_new_cves"]
