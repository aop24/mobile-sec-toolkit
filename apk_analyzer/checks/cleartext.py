"""
MASTG-NETWORK-01: cleartext traffic allowed.

Checks android:usesCleartextTraffic and, when present, the Network
Security Config XML for domains that explicitly permit cleartext
(unencrypted HTTP) traffic.
"""

from .base import CheckResult, Finding, Severity


def run(apk) -> CheckResult:
    result = CheckResult(name="cleartext_traffic")

    uses_cleartext = apk.get_attribute_value("application", "usesCleartextTraffic")

    # Default is True for targetSdkVersion < 28, False otherwise.
    target_sdk = apk.get_effective_target_sdk_version()
    default_allows_cleartext = target_sdk is not None and target_sdk < 28

    if uses_cleartext is not None and uses_cleartext.lower() == "true":
        result.add(Finding(
            check_id="MASTG-NETWORK-01",
            title="Cleartext traffic explicitly allowed",
            severity=Severity.HIGH,
            description="android:usesCleartextTraffic is set to true, allowing unencrypted HTTP traffic app-wide.",
            evidence=["android:usesCleartextTraffic=true"],
            recommendation="Set usesCleartextTraffic=\"false\" and enforce TLS for all network communication.",
        ))
    elif uses_cleartext is None and default_allows_cleartext:
        result.add(Finding(
            check_id="MASTG-NETWORK-01",
            title="Cleartext traffic allowed by default (legacy targetSdk)",
            severity=Severity.MEDIUM,
            description=(
                f"usesCleartextTraffic is not set and targetSdkVersion "
                f"({target_sdk}) is below 28, so cleartext traffic is "
                "allowed by default."
            ),
            evidence=[f"targetSdkVersion={target_sdk}"],
            recommendation="Raise targetSdkVersion or explicitly set usesCleartextTraffic=\"false\".",
        ))

    # Look for a Network Security Config referencing cleartext exceptions.
    nsc_xml = None
    try:
        nsc_res_id = apk.get_attribute_value("application", "networkSecurityConfig")
        if nsc_res_id:
            for fname in apk.get_files():
                if "network_security_config" in fname.lower() and fname.endswith(".xml"):
                    nsc_xml = apk.get_file(fname)
                    break
    except Exception:
        nsc_xml = None

    if nsc_xml and b"cleartextTrafficPermitted=\"true\"" in nsc_xml:
        result.add(Finding(
            check_id="MASTG-NETWORK-01",
            title="Network Security Config permits cleartext for specific domains",
            severity=Severity.MEDIUM,
            description="A domain-config block in the Network Security Config explicitly permits cleartext traffic.",
            evidence=["cleartextTrafficPermitted=\"true\" found in network_security_config.xml"],
            recommendation="Restrict cleartextTrafficPermitted to the minimum set of domains that truly require it, if any.",
        ))

    return result
