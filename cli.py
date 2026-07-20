#!/usr/bin/env python3
"""
mobile-sec-toolkit CLI — static MASTG analysis of an Android APK.

Usage:
    python3 cli.py analyze path/to/app.apk [-o report.html] [-v] [--log]
"""

import argparse
import logging
import sys

try:
    from loguru import logger as _loguru_logger
except ImportError:
    _loguru_logger = None


def configure_logging(enable_logs: bool) -> None:
    """Silence (or re-enable) verbose logging from androguard/loguru."""
    if enable_logs:
        logging.disable(logging.NOTSET)
        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
        if _loguru_logger is not None:
            _loguru_logger.remove()
            _loguru_logger.add(sys.stderr, level="DEBUG")
    else:
        logging.disable(logging.CRITICAL)
        if _loguru_logger is not None:
            _loguru_logger.remove()
            _loguru_logger.add(sys.stderr, level="CRITICAL")


from apk_analyzer import analyze
from report_generator import render_html


def main():
    parser = argparse.ArgumentParser(
        description="Run a static MASTG-aligned analysis on an APK and generate an HTML report."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="Analyze an APK")
    analyze_parser.add_argument("apk_path", help="Path to the .apk file")
    analyze_parser.add_argument(
        "-o", "--output", default="mastg_report.html",
        help="Output HTML report path (default: mastg_report.html)"
    )
    analyze_parser.add_argument(
        "-v", "--verbose", action="store_true", help="Print findings to stdout as well"
    )
    analyze_parser.add_argument(
        "--log", action="store_true",
        help="Show internal library logs (androguard/loguru) during analysis. "
             "Hidden by default to keep the terminal clean."
    )

    args = parser.parse_args()

    if args.command == "analyze":
        configure_logging(args.log)
        print(f"[*] Analyzing {args.apk_path} ...")
        try:
            report = analyze(args.apk_path)
        except Exception as exc:
            print(f"[!] Analysis failed: {exc}", file=sys.stderr)
            sys.exit(1)

        print(f"[*] Package: {report.package_name} (v{report.version_name})")
        print(f"[*] {report.total_findings} finding(s) in {report.duration_seconds:.2f}s")

        failed = [r for r in report.results if r.error]
        if failed:
            for r in failed:
                print(f"[!] Check '{r.name}' failed and was skipped.", file=sys.stderr)
                if args.log:
                    print(r.error, file=sys.stderr)
            if not args.log:
                print("[!] Re-run with --log to see the full traceback for the failed check(s).", file=sys.stderr)

        if args.verbose:
            for result in report.results:
                for f in result.findings:
                    print(f"  [{f.severity.value:6}] {f.check_id} — {f.title}")

        output_path = render_html(report, args.output)
        print(f"[+] Report written to {output_path}")


if __name__ == "__main__":
    main()
