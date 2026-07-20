"""
MASTG-STORAGE / PLATFORM: dangerous permission usage.

Flags permissions that grant access to sensitive data or capabilities
(location, contacts, SMS, camera/mic, external storage, etc.), which is
the first thing to review when scoping the attack surface of an app.
"""

from .base import CheckResult, Finding, Severity

# Permissions considered "dangerous" per the Android permission model,
# plus a few extra ones (SYSTEM_ALERT_WINDOW, etc.) that are frequently
# abused even though Google doesn't classify them as dangerous.
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CALENDAR": Severity.MEDIUM,
    "android.permission.WRITE_CALENDAR": Severity.MEDIUM,
    "android.permission.CAMERA": Severity.MEDIUM,
    "android.permission.READ_CONTACTS": Severity.HIGH,
    "android.permission.WRITE_CONTACTS": Severity.HIGH,
    "android.permission.GET_ACCOUNTS": Severity.MEDIUM,
    "android.permission.ACCESS_FINE_LOCATION": Severity.HIGH,
    "android.permission.ACCESS_COARSE_LOCATION": Severity.MEDIUM,
    "android.permission.ACCESS_BACKGROUND_LOCATION": Severity.HIGH,
    "android.permission.RECORD_AUDIO": Severity.HIGH,
    "android.permission.READ_PHONE_STATE": Severity.MEDIUM,
    "android.permission.READ_PHONE_NUMBERS": Severity.MEDIUM,
    "android.permission.CALL_PHONE": Severity.MEDIUM,
    "android.permission.READ_CALL_LOG": Severity.HIGH,
    "android.permission.WRITE_CALL_LOG": Severity.HIGH,
    "android.permission.SEND_SMS": Severity.HIGH,
    "android.permission.RECEIVE_SMS": Severity.HIGH,
    "android.permission.READ_SMS": Severity.HIGH,
    "android.permission.WRITE_EXTERNAL_STORAGE": Severity.MEDIUM,
    "android.permission.READ_EXTERNAL_STORAGE": Severity.MEDIUM,
    "android.permission.MANAGE_EXTERNAL_STORAGE": Severity.HIGH,
    "android.permission.SYSTEM_ALERT_WINDOW": Severity.MEDIUM,
    "android.permission.REQUEST_INSTALL_PACKAGES": Severity.HIGH,
}


def run(apk) -> CheckResult:
    result = CheckResult(name="dangerous_permissions")
    declared = set(apk.get_permissions())

    flagged = [p for p in declared if p in DANGEROUS_PERMISSIONS]
    if not flagged:
        return result

    max_severity = max((DANGEROUS_PERMISSIONS[p] for p in flagged),
                        key=lambda s: list(Severity).index(s))

    result.add(Finding(
        check_id="MASTG-PLATFORM-01",
        title="Dangerous permissions declared",
        severity=max_severity,
        description=(
            f"The app declares {len(flagged)} permission(s) considered "
            "dangerous or sensitive."
        ),
        evidence=sorted(flagged),
        recommendation=(
            "Verify each permission is actually required for the app's "
            "functionality (principle of least privilege) and check how "
            "the underlying data is stored/transmitted once collected."
        ),
    ))
    return result
