# Code Security Scanner

A source code review tool that runs on your own Windows laptop. You give it a project folder or a ZIP
file. It runs five open-source scanners, shows the results in a dashboard, and creates a Word (.docx)
report.

The dashboard runs at `http://127.0.0.1:8000`. Only your computer can open it, and your code is not
uploaded to the internet.

## What it finds

| Type | Examples | Scanner |
|---|---|---|
| Security weaknesses | SQL injection, cross-site scripting (XSS), command and code injection, path traversal, insecure deserialization, weak cryptography, SSRF, XXE, open redirects, debug mode left on, insecure Docker/Terraform/Kubernetes settings | [Opengrep](https://github.com/opengrep/opengrep), [Bandit](https://github.com/PyCQA/bandit) (Python) |
| Hardcoded secrets | passwords, API keys, tokens, private keys (the values are hidden in results and reports) | [Betterleaks](https://github.com/betterleaks/betterleaks) |
| Vulnerable libraries | known CVEs in npm, PyPI, Maven, Go, Cargo, NuGet, Composer, RubyGems and other packages | [OSV-Scanner](https://github.com/google/osv-scanner) |
| Bad practices | risky or outdated patterns, functions that are too complex, too long or take too many parameters | Opengrep, [Lizard](https://github.com/terryyin/lizard) |

Languages include Python, JavaScript, TypeScript, Java, C#, PHP, Go, Ruby, Kotlin, Scala, Rust, Swift, C,
Bash, Solidity, Dockerfile, Terraform, YAML (Kubernetes, GitHub Actions), JSON and HTML. Every finding
has a severity (Critical, High, Medium, Low, Info), a CWE number, an
[OWASP Top 10:2025](https://owasp.org/Top10/2025/) category and advice on how to fix it.

## Start the tool (Windows 10 or 11, 64-bit)

1. On GitHub, click **Code > Download ZIP**.
2. Right-click the downloaded ZIP file, choose **Properties**, tick **Unblock**, then click **OK**.
   This stops Windows from asking for confirmation for every file.
3. Extract the ZIP to a short folder path that is not in OneDrive, for example `C:\CodeScanner`.
4. Double-click **`Start-Scanner.bat`**.
   - If Windows shows "Windows protected your PC", click **More info > Run anyway**.
   - The first start downloads about 250 MB and takes a few minutes. Later starts take a few seconds.
   - Your web browser opens the dashboard when it is ready.
5. Keep the black window open while you use the tool. Close it to stop the tool.

No administrator rights are needed and nothing is installed outside the tool folder. To uninstall,
close the tool and delete the folder.

## Scan a project

1. Pick one of the three options on the dashboard:
   - **Choose a folder**: select the project folder in the browser.
   - **Upload a ZIP file**: upload a `.zip` of the project (up to 2 GB).
   - **Folder on this PC**: paste the folder path. This is the fastest option for big projects. In File
     Explorer, hold Shift, right-click the folder and choose **Copy as path**.
2. Wait for the scan. Small projects take seconds and large ones a few minutes. The first scan of a
   project with dependency files (`package-lock.json`, `requirements.txt`, `pom.xml`, ...) downloads the
   vulnerability database for that language: about 220 MB for npm, about 40 MB for PyPI.
3. Review the findings. Use the filters, open a finding to see the code and the fix, and click
   **Mark as false positive** for findings that are not real problems. False positives are left out of
   the counts and listed separately in the report.
4. Click **Download DOCX report**.

To try it out, scan the sample project in `demo\vulnerable-sample`. It contains intentionally insecure
code in several languages.

## The report

The Word report contains:

1. Cover page with project details, overall risk and scanner versions
2. Executive summary with severity counts, charts and the issues to fix first, each with its impact and
   first remediation step
3. Scope and method: languages, files, scanners, limitations
4. Summary table of all security issues with their impact
5. Detailed findings. Each type of issue has a **Summary** (what the weakness is), **Impact** (what an
   attacker could do) and **Remediation** (steps to fix it), followed by the CWE, OWASP category, scanner
   notes, affected files and lines, code examples and references
6. Vulnerable dependencies: summary, impact and remediation, then the version to upgrade each package to
7. Bad practices: summary, impact and remediation, a recommendation for each issue, and the most complex
   functions
8. Appendices: false positives, scanner run details, severity definitions

The summary, impact and remediation texts describe each type of weakness in general. They are added when
the report is created, so reports for older scans include them too.

## Privacy and safety

- The dashboard only listens on 127.0.0.1. It refuses requests for other host names and form posts
  from other websites, so web pages you visit cannot use it.
- Uploaded code is copied to `data\workspaces`, never executed, and deleted when the scan ends. The
  database (`data\scanner.db`) keeps only the findings with short code snippets. Secret values are
  redacted before they are stored.
- Internet access is used for:
  - setup downloads, each checked against the SHA-256 value in `tools-manifest.json`
  - the public OSV vulnerability databases. The scanner downloads whole databases and compares
    versions on your computer, so it does not send any information about your project.
- Betterleaks' live secret validation, which would contact the services the keys belong to, stays off.
- Comments such as `nosemgrep` or `nosec` in the scanned code are ignored, so they cannot hide findings.

## Limitations

- Scanners find known code patterns. Some findings will be false positives. They also miss logic flaws,
  such as one user being able to read another user's data. Use the results as a starting point for a
  manual review.
- Test code (test folders and files such as `*.spec.ts` or `test_*.py`) is skipped by the code scanners.
  For test code, only high-confidence secrets are reported.
- The Opengrep rules are the community rule set published by the Opengrep project (a snapshot of the
  Semgrep community rules from December 2024). Commercial "Pro" rules are not included.

## What is inside the tool folder

| Path | Contents |
|---|---|
| `Start-Scanner.bat` | Sets up the tool (first run) and starts it |
| `scripts\setup.ps1` | The setup steps that `Start-Scanner.bat` runs |
| `tools-manifest.json` | Versions, download addresses and SHA-256 checksums of the downloaded programs |
| `scanner\` | The application (Python, FastAPI) |
| `rules\opengrep\` | Opengrep rules (about 1,900 rule files) |
| `demo\vulnerable-sample\` | Insecure sample code for testing |
| `tools\` | Created by setup: uv, a private copy of Python, Opengrep, Betterleaks, OSV-Scanner |
| `.venv\` | Created by setup: Python packages |
| `data\` | Created when the tool runs: scan database, vulnerability databases, temporary uploads |

## Troubleshooting

| Problem | What to do |
|---|---|
| Setup stops with a download error | Check the internet connection. Company networks sometimes block downloads from GitHub. Run `Start-Scanner.bat` again; finished steps are skipped. |
| Antivirus removed a file in `tools\` | Restore or allow it, then run `Start-Scanner.bat` again. |
| The browser does not open | Open `http://127.0.0.1:8000` yourself. If that port is busy, the tool uses the next free port and prints the address in the black window. |
| A scanner shows "failed" | Open **Scanners (details)** on the scan page to read the error. Scans still finish with the results of the other scanners. |
| Dependency scan failed on the first run | It needs internet access to download the vulnerability database. Connect and click **Scan again** (folders on this PC) or upload again. |

## Command line (optional)

From the tool folder:

```bat
.venv\Scripts\python.exe -m scanner check
.venv\Scripts\python.exe -m scanner scan C:\Projects\my-app --report my-app-report.docx
```

## Third-party software and licenses

| Component | License |
|---|---|
| Opengrep | LGPL-2.1 |
| Opengrep rules (`rules\opengrep`) | LGPL-2.1 with the Commons Clause condition, which forbids selling a product or service whose value comes mainly from the rules. See `rules\opengrep\LICENSE` and `rules\opengrep\NOTICE.md`. |
| Bandit, OSV-Scanner | Apache-2.0 |
| Betterleaks, Lizard | MIT |
| uv | Apache-2.0 or MIT |
| OWASP Top 10:2025 category data | CC BY-SA 4.0 |
