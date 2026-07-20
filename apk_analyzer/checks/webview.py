"""
MASTG-PLATFORM-05/06: insecure WebView configuration.

Static heuristics over the decompiled bytecode (via androguard's DEX
analysis) looking for risky WebView API usage: JavaScript enabled,
addJavascriptInterface exposed, or universal file access allowed.
"""

from .base import CheckResult, Finding, Severity

RISKY_CALLS = {
    "setJavaScriptEnabled": Severity.LOW,          # only risky combined with the others
    "addJavascriptInterface": Severity.HIGH,
    "setAllowUniversalAccessFromFileURLs": Severity.HIGH,
    "setAllowFileAccessFromFileURLs": Severity.MEDIUM,
}


def run(apk, dex_analysis=None) -> CheckResult:
    result = CheckResult(name="webview_config")

    if dex_analysis is None:
        return result

    found = {}
    for method_name, severity in RISKY_CALLS.items():
        methods = list(dex_analysis.find_methods(methodname=f"^{method_name}$"))
        if methods:
            found[method_name] = severity

    if not found:
        return result

    max_severity = max(found.values(), key=lambda s: list(Severity).index(s))
    result.add(Finding(
        check_id="MASTG-PLATFORM-05",
        title="Potentially insecure WebView configuration",
        severity=max_severity,
        description=(
            "The app's bytecode calls one or more WebView APIs that are "
            "commonly associated with security issues (JS injection, "
            "arbitrary native bridge exposure, or file access escalation)."
        ),
        evidence=sorted(found.keys()),
        recommendation=(
            "Review each call site manually: confirm addJavascriptInterface "
            "bridges are not exposed to untrusted content, and that "
            "universal/file URL access is disabled unless strictly needed."
        ),
    ))
    return result
