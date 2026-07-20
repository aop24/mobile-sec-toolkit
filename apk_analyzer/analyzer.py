"""
Main orchestrator: loads the APK once, runs every registered check
module, and returns a structured report ready for the report generator.
"""

import time
import traceback
from dataclasses import dataclass, field

from androguard.misc import AnalyzeAPK

from .checks import CHECK_MODULES
from .checks.base import CheckResult


@dataclass
class AnalysisReport:
    apk_path: str
    package_name: str
    version_name: str
    target_sdk: int
    min_sdk: int
    results: list = field(default_factory=list)
    duration_seconds: float = 0.0

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.results)

    @property
    def findings_by_severity(self) -> dict:
        counts = {}
        for r in self.results:
            for f in r.findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def analyze(apk_path: str) -> AnalysisReport:
    start = time.time()

    # AnalyzeAPK returns (APK, list[DalvikVMFormat], Analysis)
    apk, _dex_list, dex_analysis = AnalyzeAPK(apk_path)

    report = AnalysisReport(
        apk_path=apk_path,
        package_name=apk.get_package(),
        version_name=apk.get_androidversion_name() or "unknown",
        target_sdk=apk.get_effective_target_sdk_version(),
        min_sdk=apk.get_min_sdk_version(),
    )

    for module in CHECK_MODULES:
        module_name = module.__name__.rsplit(".", 1)[-1]
        try:
            # Checks that need bytecode analysis accept dex_analysis;
            # simpler manifest-only checks just take the apk object.
            if "dex_analysis" in module.run.__code__.co_varnames:
                result = module.run(apk, dex_analysis=dex_analysis)
            else:
                result = module.run(apk)
        except Exception:
            result = CheckResult(name=module_name)
            result.error = traceback.format_exc()
        report.results.append(result)

    report.duration_seconds = time.time() - start
    return report
