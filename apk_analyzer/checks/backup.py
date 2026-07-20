"""
MASTG-STORAGE-8: android:allowBackup

If allowBackup is true (the default when not set on older targetSdk),
app data can be extracted via `adb backup` on non-rooted devices with
USB debugging enabled, potentially exposing sensitive local storage.
"""

from .base import CheckResult, Finding, Severity


def run(apk) -> CheckResult:
    result = CheckResult(name="backup_flag")

    allow_backup = apk.get_attribute_value("application", "allowBackup")

    # androguard returns None if the attribute isn't explicitly set;
    # the effective Android default is "true" unless targetSdk >= 31
    # combined with other constraints, so we treat unset as a finding
    # too but with lower severity.
    if allow_backup is None:
        result.add(Finding(
            check_id="MASTG-STORAGE-08",
            title="android:allowBackup not explicitly set",
            severity=Severity.LOW,
            description=(
                "The application does not explicitly set android:allowBackup "
                "in the manifest. Depending on the target SDK, this may "
                "default to allowing full backups of app data."
            ),
            evidence=["android:allowBackup=<not set>"],
            recommendation="Explicitly set android:allowBackup=\"false\" unless backups are required.",
        ))
    elif allow_backup.lower() == "true":
        result.add(Finding(
            check_id="MASTG-STORAGE-08",
            title="android:allowBackup is enabled",
            severity=Severity.MEDIUM,
            description=(
                "The application explicitly allows full data backup via "
                "adb backup / restore, which can expose local storage "
                "contents on devices with USB debugging enabled."
            ),
            evidence=["android:allowBackup=true"],
            recommendation="Set android:allowBackup=\"false\" unless there is a documented business need.",
        ))

    return result
