# VellumIR - Forensic Log Intelligence & Investigation Platform

VellumIR is a comprehensive, offline Digital Forensics and Incident Response (DFIR) platform designed to automate the ingestion, normalization, and analysis of diverse log artifacts.

## 🚀 Key Features

*   **7 Unified Parsers**: Apache/Nginx, Windows EVTX (Binary), Linux Auth.log, Firewall (iptables/pfSense/Cisco), Cloud JSON (AWS/Azure/GCP), Docker, and DNS Query logs.
*   **16 Sophisticated Detection Rules**: Detects brute force, SQL injection, privilege escalation, web recon, and more with MITRE ATT&CK mapping.
*   **Correlation Engine**: Stitches event sequences into attacker sessions using 30-minute sliding windows and maps activity to 8 cyber kill-chain stages.
*   **Evidence Integrity**: Automatic SHA-256 hashing for all ingested evidence with persistence in SQLite.
*   **Threat Intel Enrichment**: Geolocation via `ip-api.com` with caching and matching against known-bad indicators of compromise (IOCs).
*   **Forensic Reporting**: Generates both PDF and HTML reports with executive summaries, evidence inventory, and attack chain reconstructions.
*   **Modern UI**: Dark-themed, glassmorphic dashboard with 8 real-time visualization panels using Chart.js.

## 🛠️ Technology Stack

*   **Backend**: Python 3.11+, Flask, SQLite, Pandas, `python-evtx`, `reportlab`, `Jinja2`.
*   **Frontend**: Plain HTML5, Vanilla CSS, Chart.js (CDN). No build system required.
*   **Testing**: Pytest for validation of rules and normalization.

## 🏁 Quick Start

1.  **Clone & Install Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

2.  **Initialize & Run**:
    ```bash
    python app.py
    ```

3.  **Navigate to UI**:
    Open `http://localhost:5000` in your browser.

## 📁 Project Structure

```text
logsentinel/
├── app.py                # Main Flask entry point & API
├── core/
│   ├── detector.py       # Format auto-detection
│   ├── rules.py          # 16 detection rules
│   ├── correlator.py    # Kill-chain mapping
│   ├── storage.py        # SQLite & hashing
│   └── normalizer.py     # UTC conversion
├── parsers/              # Log format specific parsers
├── intel/                # MITRE, IOC, & Geo enrichment
├── web/                  # Templates & Static assets
├── reports/              # HTML & PDF generators
└── tests/                # Rule validation suite
```


## External APIs

- **ip-api.com**: Free geolocation API for IP enrichment
  - Rate limit: 45 requests/minute (free tier)
  - Results cached in SQLite to minimize API calls
  - Used for geographic heatmap visualization



Created for academic and professional investigative workflows. v1.0 2026.
