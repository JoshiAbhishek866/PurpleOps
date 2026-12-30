"""The redactor lives in the purpleops package, so the API and the tool share one version."""
from purpleops.redact import redact_scan_results, redact_string

__all__ = ["redact_scan_results", "redact_string"]
