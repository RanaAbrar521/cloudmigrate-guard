# Historical project description

This is the README from the original uploaded snapshot. Its application source, tests, screenshots and evaluation artifacts were absent from the only branch when reviewed on December 29, 2026. A new implementation is now documented in the root README. The historical benchmark outputs below have not been reproduced and are not results of that implementation. Retained for provenance.

---

# cloudmigrate-guard

Finds risky activity in AWS logs while a company moves its servers to the cloud, and explains each
warning in plain English.

[![CI](https://github.com/RanaAbrar521/cloudmigrate-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/RanaAbrar521/cloudmigrate-guard/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](pyproject.toml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

![Dashboard with a timeline of findings and the riskiest identities](docs/images/overview.png)

*The dashboard with the made-up sample data.*

## The problem

During a move to AWS, many people and scripts get wide permissions, and unusual work is normal for
some weeks. This is a good time for an attacker to hide. AWS records almost every action in
CloudTrail, but the logs are long JSON files that nobody reads.

This tool is for a small IT team that has CloudTrail logs and no security monitoring platform. It
reads the logs, points to the few users and roles that need attention, and says why.

## Features

- **34 detection rules** in one readable YAML file, each mapped to
  [MITRE ATT&CK](https://attack.mitre.org/). Examples: logging stopped, root account used, public
  bucket, access key made for another user, port open to the internet, snapshot shared with a
  stranger.
- **An anomaly model** (Isolation Forest) for things that no rule describes, such as an identity
  that suddenly makes many more calls than usual from a new address.
- **A risk score from 0 to 100** for each user and role, with the reasons as sentences.
- **Made for migrations:** name your partner accounts and your migration roles, and their normal
  work raises fewer warnings. Serious findings always count in full.
- **A dashboard and a command,** with CSV and JSON export.
- **Private:** the logs stay on your computer. No AWS access is needed.

![A finding with its reason, the advice and the log events](docs/images/finding-details.png)

## Quick start

You need [Git](https://git-scm.com/) and [Python](https://www.python.org/downloads/) 3.12 or newer.

**Windows (PowerShell)**

```powershell
git clone https://github.com/RanaAbrar521/cloudmigrate-guard.git
cd cloudmigrate-guard
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt .
.venv\Scripts\python -m streamlit run app/dashboard.py
```

**Mac and Linux**

```bash
git clone https://github.com/RanaAbrar521/cloudmigrate-guard.git
cd cloudmigrate-guard
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt .
.venv/bin/python -m streamlit run app/dashboard.py
```

The dashboard opens at <http://localhost:8501> and shows the sample data. Choose "My own logs" to
use your own files.

### Scan from the command line

On Windows, write `.venv\Scripts\python` in place of `.venv/bin/python`.

```bash
.venv/bin/python -m cloudmigrate_guard scan data/sample/current --baseline data/sample/history --config data/sample/settings.yaml --min-severity critical
```

This is the real output:

```text
Read 3 file(s), 2540 events used, 0 duplicates, 0 bad records.
Period: 2026-03-09 00:03 to 2026-03-11 23:55 UTC
Anomaly model: On: learned from 746 blocks of activity in earlier logs.

Riskiest identities (6 of 10 have findings):
  100/100  critical  user/svc-sync
   95/100  critical  role/TerraformDeploy
   87/100  critical  user/network.admin
   64/100  high      user/cloud.admin
   26/100  medium    role/DatabaseMigration
   15/100  low       role/SecurityAudit

Findings (4 critical, 0 high, 0 medium, 0 low):
  2026-03-09 03:05  critical  CMG-001  Audit logging stopped or deleted
      user/svc-sync used StopLogging on the audit log 'main-trail'. Without it, later actions leave no record.
  2026-03-10 01:19  critical  CMG-020  Disk snapshot shared with an outside account
      user/svc-sync shared the disk snapshot 'snap-71722c74620581416' with 999988887777. They can copy the whole disk.
  2026-03-10 01:21  critical  CMG-022  Database snapshot shared with an outside account
      user/svc-sync shared the database snapshot 'customers-before-cutover' with 999988887777. They can restore the whole database.
  2026-03-10 15:31  critical  CMG-016  Storage bucket opened to everyone
      user/network.admin made the bucket 'example-migration-staging' readable or writable by anyone on the internet.
```

More examples:

```bash
# Get recent events of one region (needs the AWS CLI), then scan them
aws cloudtrail lookup-events --max-items 5000 --output json > events.json
.venv/bin/python -m cloudmigrate_guard scan events.json

# Write a report, and stop a script with exit code 1 when something serious is found
.venv/bin/python -m cloudmigrate_guard scan logs/ --format csv --out report.csv --fail-on high

# List all rules
.venv/bin/python -m cloudmigrate_guard rules
```

`--baseline` points to older logs that show normal work, so that the model can learn from them. To
change scores, limits or trusted accounts, copy
[`default_config.yaml`](src/cloudmigrate_guard/default_config.yaml), edit it, and pass it with
`--config`.

### Docker

```bash
docker build -t cloudmigrate-guard .
docker run --rm -p 127.0.0.1:8501:8501 cloudmigrate-guard
```

## How it works

```mermaid
flowchart LR
    A[CloudTrail files] --> B[Read and check records]
    B --> C[34 rules in YAML]
    B --> D[Activity per identity and hour]
    D --> E[Isolation Forest]
    C --> F[Risk score 0 to 100 with reasons]
    E --> F
    F --> G[Dashboard]
    F --> H[Text, CSV, JSON]
```

The rules find known bad actions. The model adds unusual behaviour and can raise an identity to
"medium" by itself, but never to "high". Details and the rule format are in
[docs/architecture.md](docs/architecture.md).

## Results

| Test | Result |
|---|---|
| [Invictus attack simulation](https://github.com/invictus-ir/aws_dataset), 2,900 real log events | A fitting rule fired for 26 of 26 simulated attacks |
| [Published logs of Stratus Red Team](https://github.com/DataDog/stratus-red-team), one technique per log | 27 of 36 techniques caught, 9 missed |
| Functional check on synthetic data, 8 attack stories | 7 of 8 stories noticed, with 3.7 false alarms per day |

Repeat every number with one command. It downloads the public data at a fixed version:

```bash
.venv/bin/python scripts/evaluate.py
```

**What these numbers do not prove**

- They do not show how many false alarms you will get. The Invictus data is almost only the attack
  and the set-up of the same simulation. No public log of a normal company was available.
- 26 of 26 is not a blind test. Most of these attacks are one clear API call, and the rules were
  written with knowledge of them. The nine misses in the second test show the limit better.
- The synthetic numbers come from made-up data. They show that the parts work together, and nothing
  about real performance.

The full tables, the missed techniques and the checks for data leakage are in
[docs/results.md](docs/results.md). The list of attack events is in
[data/labels](data/labels/invictus_attack_events.csv).

## Project structure

```
cloudmigrate-guard/
├── src/cloudmigrate_guard/   all logic: loader, rules, model, scoring, export, command line
│   └── rulepacks/            the detection rules (YAML)
├── app/                      Streamlit dashboard
├── tests/                    unit tests and one end-to-end test on the sample
├── scripts/                  download the public data, rebuild docs/results.md
├── data/
│   ├── sample/               small made-up migration for the demo
│   └── labels/               list of attack events in the Invictus data
└── docs/                     architecture, results, screenshots
```

Run the tests:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt -e .
.venv/bin/python -m ruff check .
.venv/bin/python -m pytest
```

## Limitations

- It reads saved log files. It does not watch an account live and does not block anything.
- It sees only what CloudTrail records. Reads of files in S3 and calls to Lambda functions are
  missing unless data events are turned on.
- Slow and patient attacks can stay hidden. In the sample, a thief who reads one secret every 47
  minutes from the usual server is not found.
- Honest administrator work can look risky. In the sample, `user/cloud.admin` gets 64 points for
  normal work. A finding is a question to ask, not proof.
- The points are chosen by judgement, not learned from data.
- AWS only, and tested on logs from commercial AWS regions.
- This is a personal project, not a replacement for Amazon GuardDuty or a security team.

## Roadmap

- Rules for the nine missed techniques, starting with deleted DNS query logs and shared disk volumes
- A calendar of planned migration windows, so that work outside them stands out
- A test on more public attack samples
- A weekly report by email or chat

## Related research

- Muhammad Ibrar, *Threat Detection During Data Migration from On-Premises Servers to Clouds*,
  MS thesis, New Mexico Highlands University, 2024. This tool takes up the topic of the thesis. It
  is new code, and no result of the thesis is used here.
- S. Riaz et al. (co-author),
  [Software Development Empowered and Secured by Integrating A DevSecOps Design](https://www.jcbi.org/index.php/Main/article/view/889),
  Journal of Computing & Biomedical Informatics, 2025.
- M. Ibrar et al. (first author),
  [Econnoitering Data Protection and Recovery Strategies in the Cyber Environment: A Thematic Analysis](https://ijeci.lgu.edu.pk/ijeci/article/view/237),
  International Journal for Electronic Crime Investigation, 2024.

## Licence and credits

The code has the [MIT licence](LICENSE).

- Attack simulation logs: [invictus-ir/aws_dataset](https://github.com/invictus-ir/aws_dataset),
  MIT licence. The list of attack events in this repository is based on it.
- Example logs and technique names:
  [DataDog/stratus-red-team](https://github.com/DataDog/stratus-red-team), Apache 2.0 licence.
- Technique names and numbers: MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
  © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
  MITRE Corporation.
- Built with [Streamlit](https://streamlit.io/), [scikit-learn](https://scikit-learn.org/),
  [pandas](https://pandas.pydata.org/), [Vega-Altair](https://altair-viz.github.io/) and
  [PyYAML](https://pyyaml.org/).

This project is not connected with or approved by Amazon Web Services, MITRE, Invictus or Datadog.

**Author:** Muhammad Ibrar, IT administrator and cybersecurity and AI researcher.
[GitHub](https://github.com/RanaAbrar521) ·
[LinkedIn](https://www.linkedin.com/in/muhammad-ibrar-04mh04/) ·
[Google Scholar](https://scholar.google.com/citations?user=0T4rB38AAAAJ&hl=en)

Built with help from Claude (AI). I reviewed, tested and extended the code.

