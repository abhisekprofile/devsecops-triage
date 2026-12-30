# DevSecOps Triage

[![CI](https://github.com/abhisekprofile/devsecops-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/abhisekprofile/devsecops-triage/actions/workflows/ci.yml)

A CI/CD security gate that blocks pull requests with serious vulnerabilities. It
combines four scanners, and a Python pipeline turns their results into one clear
decision:

- **Semgrep** reads the code for flaws (SAST)
- **OWASP ZAP** attacks the running app (DAST)
- **Gitleaks** looks for hard-coded secrets
- **Trivy** looks for vulnerable dependencies

Scanners often report the same problem several times and mix serious flaws with
style issues. The pipeline removes duplicates, merges findings where rules agree
and scores the risk. It never deletes a finding because of its score or location.

## Results

Measured on [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)
20.5.0, a deliberately vulnerable web application.

| Stage | All findings | Security findings |
|---|---:|---:|
| Raw Semgrep output | 96 | 56 |
| After removing exact duplicates | 72 | 56 |
| After merging rules that agree | 55 | 39 |

The top two results are both SQL injections, in the login and product search
routes. Three separate Semgrep rules flagged each one, and the pipeline shows
each as a single finding:

```text
[100] CRITICAL  express-sequelize-injection  target/routes/login.ts:34   (3 rules agree)
[100] CRITICAL  express-sequelize-injection  target/routes/search.ts:23  (3 rules agree)
```

These are scanner findings, not manually confirmed vulnerabilities.

## See it work

| Pull request | What it does | Security gate | Found by |
|---|---|---|---|
| [Safe feature](https://github.com/abhisekprofile/devsecops-triage/pull/4) | Adds a price filter with a parameterised query | Passed | |
| [SQL injection](https://github.com/abhisekprofile/devsecops-triage/pull/5) | Adds sorting that joins user input into the SQL | **Blocked** | Semgrep, confirmed by ZAP |
| [Hard-coded secret](https://github.com/abhisekprofile/devsecops-triage/pull/9) | Adds an API key to the code | **Blocked** | Gitleaks |
| [Vulnerable dependency](https://github.com/abhisekprofile/devsecops-triage/pull/10) | Adds lodash 4.17.11, which has four serious CVEs | **Blocked** | Trivy |

The three blocked pull requests are left open on purpose. This is what the gate
prints for the SQL injection. Semgrep finds the flaw in the code, and ZAP proves
it with an attack on the running app:

```text
BLOCKED: fix these findings before merging.
  [ 80] CRITICAL tainted-sql-string  demo-app/server.js:39  id=1799a97c621cd929
        ZAP also attacked this weakness: GET /products/sorted
  [ 75] HIGH     40018  GET /products/sorted  id=0cbca18211efafa4
        SQL Injection in parameter by. Attack that worked: 'price ASC  -- '
```

## How it works

```mermaid
flowchart TD
    A[Semgrep JSON report] --> B[Classify]
    B --> C[Remove exact duplicates]
    C --> D[Score the risk]
    D --> E[Merge rules that agree]
    E --> F[Label code context]
    F --> G[Summary and JSON report]
```

| Module | What it does |
|---|---|
| `triage/classify.py` | Extracts the useful fields and removes exact duplicates |
| `triage/prioritize.py` | Gives each finding a score from 0 to 100 and a risk level |
| `triage/correlate.py` | Merges security findings with the same file, line and CWE |
| `triage/context.py` | Labels findings in folders known to hold sample code |
| `triage/report.py` | Runs every stage and writes the report |
| `triage/gitleaks.py` | Converts Gitleaks results into the same finding format |
| `triage/trivy.py` | Converts Trivy results into the same finding format |
| `triage/lockfile.py` | Checks that the lock file matches what npm would install |
| `triage/zap.py` | Converts ZAP results into the same finding format |
| `triage/openapi.py` | Checks that ZAP is told about every route |
| `triage/fingerprint.py` | Gives each finding an ID that survives line changes |
| `triage/gate.py` | Fails the build on new CRITICAL or HIGH security findings |

### Security gate

GitHub Actions runs four kinds of jobs on every pull request: the unit tests, the
Juice Shop scan, the ZAP attack and the gate. The gate checks `demo-app/`, a small Express API in this
repository, because a pull request cannot change the pinned Juice Shop version.

| Scanner | Looks for |
|---|---|
| Semgrep | Flaws in the code, such as SQL injection |
| Gitleaks | Hard-coded secrets, such as API keys |
| Trivy | Dependencies with known vulnerabilities (CVEs) |
| ZAP | Flaws in the running app, found by attacking it |

All four feed the same scoring, baseline and decision. If Semgrep and ZAP report
the same type of weakness, the gate says so.

```mermaid
flowchart LR
    A[Pull request code] --> C[Scan demo-app]
    B[Gate and baseline from main] --> C
    C --> S[Semgrep]
    C --> G[Gitleaks]
    C --> T[Trivy]
    A --> R[Run demo-app in a container]
    R --> Z[ZAP]
    S --> D{New serious finding?}
    G --> D
    T --> D
    Z --> D
    D -->|No| E[Pass]
    D -->|Yes| F[Block]
```

Known risks can be accepted in `baseline.json`. Every entry needs a written
reason, and must reach `main` in its own pull request before the gate uses it:

```json
[
  {
    "id": "1799a97c621cd929",
    "reason": "Why this risk is acceptable, and who agreed"
  }
]
```

### Risk score

| Factor | High | Medium | Low |
|---|---:|---:|---:|
| Severity (ERROR, WARNING, INFO) | 35 | 25 | 10 |
| Likelihood | 25 | 15 | 5 |
| Impact | 25 | 15 | 5 |
| Confidence | 15 | 10 | 5 |

| Score | Risk level |
|---|---|
| 80 to 100 | CRITICAL |
| 60 to 79 | HIGH |
| 40 to 59 | MEDIUM |
| 20 to 39 | LOW |
| 0 to 19 | INFORMATIONAL |

These weights are this project's own choice. They are not CVSS scores. Trivy
rates each vulnerability itself, so the pipeline uses that rating instead.

## Run it

You need Linux, macOS or WSL with Git and Python 3.10 or newer.

```bash
git clone https://github.com/abhisekprofile/devsecops-triage.git
cd devsecops-triage
python3 -m venv .venv
source .venv/bin/activate
pip install semgrep==1.190.0

bash scan.sh               # downloads the target and rules, then scans
python -m triage.report    # writes reports/triage-summary.json
```

Run the security gate on the demo app:

```bash
bash scan.sh demo
python -m triage.gate      # exit code 0 = passed, 1 = blocked, 2 = could not run
```

The target version and the Semgrep rules are pinned, so the results can be
reproduced. The triage code uses only the Python standard library.

Run the tests:

```bash
python -m unittest discover -s tests -v
```

Attack the running demo app with ZAP. This needs Docker:

```bash
bash dynamic-scan.sh
python -m triage.gate --zap reports/demo-zap.json
```

## Design decisions

- **A pull request cannot weaken its own gate.** The gate code, scan script and
  baseline are loaded from `main`, not from the pull request.
- **Hiding code does not help.** The gate was tested against a planted SQL
  injection hidden with `nosemgrep` comments, ignore files, skipped folders such
  as `tests/`, an oversized file and broken syntax. None of them passed.
- **Code from a pull request runs in isolation.** ZAP needs a running app, so
  the app starts in a container without internet access, secrets or write access
  to its files. ZAP's report can add findings but never remove one.
- **ZAP's settings were tested, not assumed.** With the default attack strength,
  ZAP missed a real SQL injection in an `ORDER BY` clause. The scan uses high
  strength, and fails if ZAP did not load every route.
- **Secrets never reach the reports.** Gitleaks redacts them, and the pipeline
  keeps only the rule, file and line. A planted `.gitleaks.toml` or a
  `gitleaks:allow` comment has no effect on the gate.
- **The lock file is not trusted blindly.** Trivy reports nothing if the lock
  file is missing, so the gate first checks that it exists, matches
  `package.json` and downloads every package from its normal npm address.
- **An empty scan is an error.** Semgrep skips files ignored by Git, so a small
  configuration mistake can produce zero findings that look like a clean
  result. The report stops if no files were scanned.
- **Timeouts are reported.** Semgrep quietly gives up on a file after several
  rules time out. The report counts these and warns that findings may be
  missing.
- **Placeholder fingerprints are rejected.** Without a login, Semgrep writes
  `requires login` instead of a real fingerprint. Trusting it would merge
  unrelated findings.
- **Uncertain matches stay separate.** Findings without a CWE, file or line are
  never merged. Seeing a finding twice is safer than hiding a real one.
- **Sample code is labelled, not dropped.** Findings in Juice Shop's coding
  challenge snippets keep their score and appear in their own section.

## Limitations

- The gate only finds what Semgrep's rules detect. Passing it does not prove
  that code is secure.
- A pull request can still edit the workflow file itself, so changes in
  `.github/` need a careful review.
- Only Semgrep's JavaScript and TypeScript rules are used, and the Juice Shop
  results come from Semgrep alone.
- The secret scan checks the current files, not Git history. A secret that was
  committed and then removed is not reported, but it still has to be replaced.
- Trivy downloads the latest vulnerability database for each run, so a newly
  published CVE can block a pull request that did not cause it. The fix is to
  upgrade the package or accept the risk in its own pull request.
- Trivy reports a vulnerable package even if the app never uses the affected
  code.
- ZAP only tests the routes listed in `demo-app/openapi.json`. The check for
  missing routes finds simple `app.get('/path')` definitions, not routers.
- A shared CWE suggests that Semgrep and ZAP found the same flaw, but does not
  prove it.
- Gitleaks skips some file types, such as lock files and images, and does not
  check whether a secret still works.
- The bundled `three.js` library is excluded, because its rules time out on
  slower machines and the results would then depend on the computer. A
  dependency scanner should cover third-party code like this.
- Two different flaws on the same line with the same CWE become one finding.
- Missing metadata adds zero points, so a finding with little metadata can
  score lower than it should.
- Semgrep could not fully parse 30 files. All of them are challenge snippets.
- Results have not yet been compared with a hand-labelled set, so precision and
  recall are unknown.

## Roadmap

- [x] Classification, deduplication, risk scoring and correlation
- [x] GitHub Actions: tests and scan on every pull request
- [x] Security gate with a baseline of accepted risks
- [x] Secret scanning with Gitleaks
- [x] Dependency scanning with Trivy
- [x] Dynamic scanning with ZAP
- [ ] Precision and recall measured on hand-labelled findings
- [ ] LLM-assisted explanations that cannot change the pass or fail result

