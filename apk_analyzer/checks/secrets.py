"""
MASTG-STORAGE-14 / CRYPTO-01: hardcoded secrets.

Scans string resources and DEX string constants with a set of regex
patterns for common secret formats (API keys, private keys, tokens,
connection strings). This is a heuristic, not a guarantee -- always
confirm manually before reporting a finding as a real leak.
"""

import re

from .base import CheckResult, Finding, Severity

PATTERNS = {
    "AWS Access Key ID": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Generic Bearer/Auth Token": re.compile(r"(?i)(bearer|token)[\"'=:\s]+[A-Za-z0-9\-_\.]{20,}"),
    "Private Key Block": re.compile(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"),
    "Slack Token": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    "Generic API Key Assignment": re.compile(r"(?i)(api_?key|secret|passwd|password)[\"'=:\s]+[A-Za-z0-9\-_@#\$%]{8,}"),
    "JDBC/DB Connection String": re.compile(r"jdbc:[a-zA-Z0-9]+://[^\s\"']+"),
}

# Common false-positive placeholders to skip.
IGNORE_VALUES = {"null", "true", "false", "your_api_key_here", "changeme"}


def _scan_strings(strings):
    findings_by_pattern = {}
    for s in strings:
        if not s or len(s) < 8:
            continue
        stripped = s.strip().strip('"')
        if stripped.lower() in IGNORE_VALUES:
            continue
        for name, pattern in PATTERNS.items():
            if pattern.search(s):
                findings_by_pattern.setdefault(name, []).append(s[:120])
    return findings_by_pattern


def run(apk, dex_analysis=None) -> CheckResult:
    result = CheckResult(name="hardcoded_secrets")

    all_strings = set()

    # 1. Android resource strings (res/values/strings.xml and friends)
    try:
        for _, value in apk.get_android_resources().get_resolved_strings().get(apk.package, {}).items():
            pass
    except Exception:
        pass

    try:
        arsc = apk.get_android_resources()
        if arsc:
            for package_name in arsc.get_packages_names():
                for locale, res_id_map in arsc.get_resolved_strings().get(package_name, {}).items():
                    for _, value in res_id_map.items():
                        if value:
                            all_strings.add(value)
    except Exception:
        pass

    # 2. DEX constant pool strings
    if dex_analysis is not None:
        try:
            for s in dex_analysis.get_strings():
                all_strings.add(str(s))
        except Exception:
            pass

    hits = _scan_strings(all_strings)
    if not hits:
        return result

    for name, examples in hits.items():
        severity = Severity.HIGH if "Private Key" in name or "AWS" in name else Severity.MEDIUM
        result.add(Finding(
            check_id="MASTG-STORAGE-14",
            title=f"Possible hardcoded secret: {name}",
            severity=severity,
            description=(
                f"{len(examples)} string(s) matched the pattern for '{name}'. "
                "This is a heuristic match; confirm manually before treating "
                "it as a confirmed leak."
            ),
            evidence=examples[:5],
            recommendation="Move secrets out of the app package (backend-issued tokens, Android Keystore, or a secrets manager) and rotate any confirmed leaked credential.",
        ))

    return result
