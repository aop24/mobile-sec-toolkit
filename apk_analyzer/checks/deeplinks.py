"""
MASTG-PLATFORM-11: exported components and deep links.

Enumerates activities, services, receivers and providers that are
exported (explicitly or implicitly via an intent-filter), since these
are reachable by other apps and are a common attack surface entry
point (deep link hijacking, unauthorized component invocation).

Note: androguard's get_android_manifest_xml() returns an lxml.etree
Element (not an xml.dom.minidom document), so this module uses the
lxml API (.find/.findall + namespaced attribute access) throughout.
"""

from .base import CheckResult, Finding, Severity

COMPONENT_TAGS = ["activity", "activity-alias", "service", "receiver", "provider"]
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _attr(node, name, default=None):
    return node.get(f"{ANDROID_NS}{name}", default)


def run(apk) -> CheckResult:
    result = CheckResult(name="exported_components")

    exported = []
    deep_link_schemes = []

    xml = apk.get_android_manifest_xml()

    application = xml.find("application")
    if application is None:
        return result

    for tag in COMPONENT_TAGS:
        for node in application.findall(tag):
            name = _attr(node, "name", "<unnamed>")
            exported_attr = _attr(node, "exported")
            has_intent_filter = len(node.findall("intent-filter")) > 0

            is_exported = (exported_attr.lower() == "true") if exported_attr else has_intent_filter

            if is_exported:
                permission = _attr(node, "permission")
                exported.append({
                    "type": tag,
                    "name": name,
                    "protected": bool(permission),
                })

            for intent_filter in node.findall("intent-filter"):
                for data_node in intent_filter.findall("data"):
                    scheme = _attr(data_node, "scheme")
                    if scheme:
                        deep_link_schemes.append(f"{scheme}:// ({tag}: {name})")

    unprotected = [c for c in exported if not c["protected"]]

    if unprotected:
        result.add(Finding(
            check_id="MASTG-PLATFORM-11",
            title="Exported components without a permission guard",
            severity=Severity.MEDIUM,
            description=(
                f"{len(unprotected)} exported component(s) do not require a "
                "custom permission, meaning any app on the device can "
                "invoke them directly."
            ),
            evidence=[f"{c['type']}: {c['name']}" for c in unprotected],
            recommendation=(
                "Set android:exported=\"false\" for components that don't "
                "need to be reachable from other apps, or guard them with "
                "a signature-level permission."
            ),
        ))

    if deep_link_schemes:
        result.add(Finding(
            check_id="MASTG-PLATFORM-11",
            title="Custom URI schemes / deep links declared",
            severity=Severity.INFO,
            description=(
                f"{len(deep_link_schemes)} custom scheme(s) declared via "
                "intent-filter. Each should be tested for input validation "
                "and unintended access to internal app functionality."
            ),
            evidence=sorted(set(deep_link_schemes)),
            recommendation="Validate and sanitize all parameters received through deep links; never use them to bypass authentication.",
        ))

    return result
