# DevSecOps Triage

A Python pipeline that turns raw Semgrep output into a short, prioritised list
of security findings.

Scanners report the same problem several times and mix serious flaws with style
issues. This project removes duplicates, merges rules that agree, scores the
risk and separates real application code from sample code. It never deletes a
finding because of its score or location.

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

These weights are this project's own choice. They are not CVSS scores.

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

The target version and the Semgrep rules are pinned, so the results can be
reproduced. The triage code uses only the Python standard library.

Run the tests:

```bash
python -m unittest discover -s tests -v
```

## Design decisions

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

- Semgrep is the only scanner so far, and only its JavaScript and TypeScript
  rules are used.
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
- [ ] GitHub Actions: run the tests and scan on every pull request
- [ ] More scanners, starting with secrets and dependencies
- [ ] Precision and recall measured on hand-labelled findings
- [ ] LLM-assisted explanations that cannot change the pass or fail result

## Why I built this

TODO: replace this line with two or three sentences in your own words.
