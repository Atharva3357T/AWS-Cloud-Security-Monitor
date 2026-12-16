# AWS Cloud Security Monitor

A local-first cybersecurity monitoring dashboard built with **Python, Flask, Boto3, HTML, CSS, JavaScript, and Chart.js** for analyzing AWS CloudTrail management events. Supports both **Live AWS** telemetry (via the free CloudTrail Event History `LookupEvents` API) and **Offline JSON** log analysis—without uploading logs externally, provisioning AWS infrastructure, or incurring AWS charges.

> **Analyst Notice**: Severity classifications are deterministic, rule-based indicators of **potential risk** requiring analyst verification—not confirmed attacks.

---

## Features

- **Dual Telemetry Modes**:
  - **Live AWS Mode**: Connects via `boto3.Session(profile_name='security-monitor-app', region_name='ap-south-1')` using short-lived credentials (`aws login` / IAM Identity Center). Uses **only** the free CloudTrail Event History `LookupEvents` API (management events).
  - **Offline JSON Mode**: Parses local CloudTrail exports in both **CloudTrail Records** (`{"Records": [...]}`) and **LookupEvents** (`{"Events": [...]}`) formats, plus array/NDJSON fallbacks.
- **Live Sync Engine**:
  - `NextToken` pagination, incremental synchronization (`StartTime` anchored to latest event with a 60-second overlap window), and strict deduplication by `EventId`.
  - Thread-safe per-region rate limiter enforcing **< 2 requests/second** per region (`>= 0.60s` interval) with throttling backoff.
  - Connection status badge (`Connected`, `Stale Data`, `Session Expired`, `Not Authenticated`, `Offline JSON`), `Last Sync` UTC timestamp, region selector, **60-second auto-refresh**, and manual refresh.
  - Preserves cached events with a clear **Stale Data** indicator if a session expires or a transient network error occurs.
- **Transparent Rule-Based Severity Classification**:
  - Classifies events into `Critical`, `High`, `Medium`, `Low`, and `Info` with an inspectable **Detection Rules** catalog in the UI (`/api/rules`).
  - Covers failed sign-ins, console sign-ins without MFA, root account mutations vs. read-only usage, IAM/KMS permission changes, security configuration changes (including `0.0.0.0/0` / `::/0` ingress escalation), resource deletions, and `AccessDenied` / `UnauthorizedOperation` errors.
- **Interactive Dark Cybersecurity Dashboard**:
  - Real-time KPI cards: **Total Events**, **High-Risk Events**, **Failed Logins**, and **Active AWS Services**.
  - Local Chart.js visualizations: **Activity Timeline** (auto-switches hourly/daily UTC), **Risk Distribution** doughnut, and **Top Active AWS Services** bar chart (click chart segments/bars to filter).
  - Search, multi-facet filters (severity, risk category, AWS service, user type, read/write, UTC date range), sortable/paginated event table, Event Detail JSON inspector modal, and formula-sanitized CSV export.

---

## Architecture

```text
Browser (127.0.0.1:5000)
  ├── Local Chart.js (static/vendor/chart.umd.min.js) + Dark SOC UI (HTML/CSS/JS)
  │
  ▼  Fetch API (strict CSP: default-src 'self'; connect-src 'self')
Flask App (app.py — bound to 127.0.0.1 only)
  ├── /api/dashboard, /api/events/<id>, /api/refresh, /api/export.csv, /api/rules, /api/health
  │
  ├── services/log_provider.py
  │     ├── LocalJsonCloudTrailProvider  ──► local JSON (cloudtrail_logs.json or demo file)
  │     └── Boto3CloudTrailProvider      ──► AWS CloudTrail LookupEvents (<2 req/s, incremental)
  │
  ├── services/log_parser.py    (Normalizes Records, LookupEvents, arrays, NDJSON, UTC timestamps)
  ├── services/classifier.py    (Transparent deterministic risk rules & potential-risk rationale)
  └── services/analytics.py     (Filtering, sorting, KPIs, timeline bucketing, safe CSV export)
```

---

## Technologies

- **Backend**: Python 3.10+, Flask 3.1.3
- **AWS SDK**: Boto3 (`boto3[crt]==1.45.1`), Botocore (`botocore[crt]==1.45.1`), AWS CRT (`awscrt==0.38.0` for `aws login` DPoP/EC credential support)
- **Frontend**: HTML5, CSS3, Vanilla JavaScript, Chart.js 4.4.7 (bundled locally)
- **Testing**: Python `unittest` + Flask test client

---

## Installation & Execution (Windows PowerShell)

### 1. Clone and set up a virtual environment

```powershell
git clone <your-repo-url>
cd AWS-Cloud-Security-Monitor
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Run with the Included Synthetic Demo Dataset (Recommended for Evaluation)

A clearly labeled synthetic dataset is provided at `demo/synthetic_cloudtrail_demo.json` using fabricated account IDs (`111122223333`) and RFC 5737 documentation IPs:

```powershell
$env:CLOUDTRAIL_LOG_PATH = "demo\synthetic_cloudtrail_demo.json"
.\.venv\Scripts\python.exe app.py
```

Or to analyze your own local export, place it at `cloudtrail_logs.json` in the project root (excluded from Git via `.gitignore`) and run:

```powershell
.\.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:5000** in your browser.

### 3. Run Automated Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## AWS Authentication Setup (Live AWS Mode)

Live AWS mode relies on short-lived credentials through profile `security-monitor-app`—**never** root credentials, hardcoded secrets, or permanent IAM access keys.

### 1. Create a Least-Privilege Read-Only IAM Policy

Attach **only** this free read-only permission to your non-root IAM user or IAM Identity Center permission set:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudTrailEventHistoryReadOnly",
      "Effect": "Allow",
      "Action": "cloudtrail:LookupEvents",
      "Resource": "*"
    }
  ]
}
```

### 2. Configure Profile & Sign In (`aws login`)

Ensure `%USERPROFILE%\.aws\config` defines `[profile security-monitor-app]` (e.g. `region = ap-south-1`), then authenticate with AWS CLI v2:

```powershell
aws login --profile security-monitor-app
```

### 3. Switch to Live AWS Mode

Start the server (`.\.venv\Scripts\python.exe app.py`) and click **Live AWS** in the dashboard header, or start directly in live mode:

```powershell
$env:DATA_SOURCE_MODE = "live"
$env:AWS_PROFILE = "security-monitor-app"
$env:AWS_REGION = "ap-south-1"
.\.venv\Scripts\python.exe app.py
```

---

## Security Limitations & Threat Model

- **Rule-Based Heuristics (Potential Risks Only)**: Classification rules do not replace SIEM correlation, GuardDuty, or analyst triage. Benign administrative automation may trigger `High` or `Medium` alerts.
- **CloudTrail Event History Scope**: The free `LookupEvents` API returns **management events from the last 90 days** for a single region per query. It does **not** include S3/Lambda data events, CloudTrail Insights, or cross-account organization trails unless configured separately in AWS.
- **API Rate Limits & Sync Window**: AWS limits `LookupEvents` to **2 requests/second per region**. To remain safely under limit and keep browser refreshes responsive, initial sync caps at `LIVE_SYNC_MAX_PAGES=20` (up to 1,000 events per region) and rate-limits calls to `< 2 req/s`.
- **Single-User Local Workstation Design**: Flask binds to `127.0.0.1` without built-in web authentication. Do not expose the Flask development server directly to a network or public internet.
- **Local Data Responsibility**: Raw CloudTrail logs (`cloudtrail_logs.json`) and exported CSVs contain sensitive metadata (IPs, ARNs, request parameters). They are ignored by `.gitignore`, but you remain responsible for securing local disk copies and never committing real exports.
