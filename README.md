# mobile-sec-toolkit — MASTG Static Analyzer

A CLI tool that runs a static, MASTG-aligned security analysis on an Android APK and generates a standalone HTML report. Built as the first module of a broader mobile security toolkit (static analysis → JADX-assisted triage → Frida-based dynamic bypasses).

## What it checks

| Check | MASTG ref | What it looks for |
|---|---|---|
| Dangerous permissions | MASTG-PLATFORM-01 | Permissions granting access to sensitive data/capabilities |
| Backup flag | MASTG-STORAGE-08 | `android:allowBackup` misconfiguration |
| Cleartext traffic | MASTG-NETWORK-01 | `usesCleartextTraffic`, legacy targetSdk defaults, Network Security Config exceptions |
| WebView configuration | MASTG-PLATFORM-05 | `addJavascriptInterface`, universal/file URL access, JS enabled |
| Exported components / deep links | MASTG-PLATFORM-11 | Unprotected exported activities/services/receivers/providers, custom URI schemes |
| Hardcoded secrets | MASTG-STORAGE-14 | Regex-based detection of API keys, tokens, private keys, connection strings in resources and DEX strings |

This is a **static, heuristic-based** subset of MASTG — it is meant to speed up the initial triage of an app, not to replace a full manual assessment (dynamic analysis, business-logic review, and manual code review are still required).

## Install

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 cli.py analyze path/to/app.apk -o report.html -v
```

- `-o / --output`: output HTML path (default `mastg_report.html`)
- `-v / --verbose`: also print findings to stdout
- `--log`: show internal library logs (androguard/loguru). Hidden by default so the terminal only shows the tool's own `[*]`/`[+]`/`[!]` status lines.

Open the generated HTML file in a browser to view the full report, with severity badges, evidence, and remediation notes per finding.

### Error handling

If an individual check module raises an exception (e.g. an unexpected manifest structure), the CLI reports it explicitly instead of failing silently:

```
[!] Check 'deeplinks' failed and was skipped.
[!] Re-run with --log to see the full traceback for the failed check(s).
```

The rest of the checks still run normally, and the report is generated with whatever findings were produced.

## Project structure

```
mobile-sec-toolkit/
├── apk_analyzer/
│   ├── checks/          # one module per MASTG check
│   └── analyzer.py       # orchestrator: loads the APK once, runs every check
├── report_generator/
│   ├── templates/         # Jinja2 HTML template
│   └── html_report.py
├── cli.py
└── requirements.txt
```

## Testing it against real apps

This tool is designed to be run against public, intentionally-vulnerable practice apps such as:
- [InsecureShop](https://github.com/optiv/InsecureShop)
- OWASP [UnCrackable Apps](https://mas.owasp.org/crackmes/)

Do not run this against apps you don't have authorization to test.

### Validated results (InsecureShop v1.0)

```
[*] Package: com.insecureshop (v1.0)
[*] 6 finding(s) in ~10s
  [HIGH  ] MASTG-PLATFORM-01 — Dangerous permissions declared
  [MEDIUM] MASTG-STORAGE-08 — android:allowBackup is enabled
  [HIGH  ] MASTG-NETWORK-01 — Cleartext traffic explicitly allowed
  [HIGH  ] MASTG-PLATFORM-05 — Potentially insecure WebView configuration
  [MEDIUM] MASTG-PLATFORM-11 — Exported components without a permission guard
  [INFO  ] MASTG-PLATFORM-11 — Custom URI schemes / deep links declared
```

All six checks run cleanly end-to-end against a real APK, with zero failed checks.

## Roadmap

- [ ] JADX integration for source-level triage of flagged components
- [ ] Frida toolkit module (root detection / SSL pinning / cert pinning bypass) launched from the same CLI
- [ ] Optional web dashboard tying static findings to interactive dynamic testing

## Disclaimer

Static analysis only, best-effort heuristics (especially the secrets regexes — expect some false positives/negatives). Always validate findings manually before including them in a client-facing report.