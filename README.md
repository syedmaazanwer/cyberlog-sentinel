# CyberLog Sentinel — Python Security Log Analyzer

CyberLog Sentinel is a Python-based security log analysis tool designed to help identify suspicious activity in web server logs. The project analyzes log files, detects failed login attempts, identifies common web attack patterns, calculates IP-based threat scores, generates security reports, and provides a Streamlit dashboard for SOC-style visualization.

This project was created as a cybersecurity portfolio project to demonstrate log parsing, threat detection, reporting, data visualization, and basic SOC analyst workflows.

---

## Table of Contents

* [Project Overview](#project-overview)
* [Key Features](#key-features)
* [Tech Stack](#tech-stack)
* [Project Architecture](#project-architecture)
* [Detection Capabilities](#detection-capabilities)
* [Screenshots](#screenshots)
* [Installation](#installation)
* [How to Run](#how-to-run)
* [Output Files](#output-files)
* [Sample Results](#sample-results)
* [Project Structure](#project-structure)
* [Future Improvements](#future-improvements)
* [Author](#author)

---

## Project Overview

CyberLog Sentinel analyzes web server logs and extracts important security information such as:

* IP request activity
* Most accessed endpoints
* Failed login attempts
* HTTP status code patterns
* Web attack indicators
* Suspicious IP addresses
* Threat scores and severity levels
* Statistical timing anomalies
* Potential future threat targets

The tool can be used through both:

1. A command-line Python analyzer.
2. A Streamlit dashboard for interactive viewing.

---

## Key Features

* Parses web server log files.
* Counts requests by IP address.
* Tracks endpoint access frequency.
* Detects failed login attempts.
* Identifies suspicious IP addresses.
* Detects common web attack patterns.
* Calculates IP-based threat scores.
* Assigns SOC-style severity labels: Low, Medium, High, Critical.
* Generates CSV security reports.
* Generates detailed JSON reports.
* Creates interactive HTML visualizations using Plotly.
* Provides a Streamlit dashboard for visual analysis.
* Supports uploading custom log files through the dashboard.

---

## Tech Stack

| Category             | Technology           |
| -------------------- | -------------------- |
| Programming Language | Python               |
| Dashboard            | Streamlit            |
| Data Processing      | Pandas               |
| Visualization        | Plotly               |
| Threat Detection     | Custom Python logic  |
| Statistical Analysis | NumPy, SciPy         |
| Reporting            | CSV, JSON            |
| Geolocation Lookup   | Requests / IP API    |
| Development Tools    | VS Code, Git, GitHub |

---

## Project Architecture

```text
CyberLog Sentinel
│
├── main.py
│   └── Runs the command-line log analysis workflow
│
├── dashboard.py
│   └── Streamlit dashboard for interactive analysis
│
├── loganalyzer.py
│   └── Parses logs, counts requests, detects failed logins and attack patterns
│
├── threat_detection.py
│   └── Calculates threat scores, severity labels, anomaly detection, and predictions
│
├── visualization.py
│   └── Generates Plotly HTML visualizations
│
├── utils.py
│   └── Generates JSON report and handles geolocation lookup
│
├── sample.log
│   └── Sample log file used for testing
│
├── requirements.txt
│   └── Python dependencies
│
├── log_analysis_results.csv
│   └── Generated CSV report
│
├── comprehensive_log_report.json
│   └── Generated JSON report
│
├── ip_requests_visualization.html
│   └── Generated IP request chart
│
└── endpoint_access_heatmap.html
    └── Generated endpoint access heatmap
```

---

## Detection Capabilities

CyberLog Sentinel currently detects and analyzes:

### Failed Login Activity

The tool identifies failed login attempts using HTTP `401` status codes and invalid credential messages.

### Web Attack Patterns

The analyzer detects common web attack indicators including:

* SQL Injection
* Cross-Site Scripting
* Directory Traversal
* Command Injection indicators

Example suspicious endpoints:

```text
/login?username=admin%27%20OR%201%3D1--
/../../etc/passwd
/search?q=%3Cscript%3Ealert(1)%3C/script%3E
```

### HTTP Status Code Analysis

The tool summarizes status codes such as:

```text
200 OK
400 Bad Request
401 Unauthorized
403 Forbidden
500 Internal Server Error
```

### Threat Scoring

Each IP receives a threat score based on:

* Failed login attempts
* Request volume
* Unique endpoints accessed
* Error status codes
* Web attack pattern matches
* Request timing concentration

Severity levels:

| Score Range | Severity |
| ----------- | -------- |
| 0–30        | Low      |
| 31–60       | Medium   |
| 61–80       | High     |
| 81–100      | Critical |

---

## Screenshots

Create a folder named `screenshots` and place your screenshots inside it.

### Dashboard Overview

![Dashboard Overview](screenshots/dashboard-overview.png)

The Streamlit dashboard displays total requests, unique IPs, the most active IP address, and high-risk IP count.

---

### IP Request Counts

![IP Request Counts](screenshots/ip-request-counts.png)

The dashboard visualizes the number of requests made by each IP address.

---

### Endpoint Access Counts

![Endpoint Access Counts](screenshots/endpoint-access-counts.png)

The endpoint chart highlights which application routes were accessed most frequently.

---

### Suspicious Failed Login Activity

![Suspicious Failed Login Activity](screenshots/failed-login-activity.png)

The failed login table identifies IP addresses with repeated authentication failures.

---

### Web Attack Patterns

![Web Attack Patterns](screenshots/web-attack-patterns.png)

Detected attack patterns include SQL Injection, Cross-Site Scripting, and Directory Traversal.

---

### IP Threat Scores

![IP Threat Scores](screenshots/ip-threat-scores.png)

Each IP address is assigned a threat score and severity level.

---

### JSON Report Preview

![JSON Report Preview](screenshots/json-report-preview.png)

The generated JSON report provides a structured summary of the complete analysis.

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/cyberlog-sentinel.git
cd cyberlog-sentinel
```

### 2. Create a Virtual Environment

For Windows:

```bash
py -3.8 -m venv .venv
.venv\Scripts\activate
```

For macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## How to Run

### Option 1: Run the Command-Line Analyzer

```bash
python main.py sample.log
```

Or simply:

```bash
python main.py
```

The analyzer will use `sample.log` by default.

---

### Option 2: Run the Streamlit Dashboard

```bash
streamlit run dashboard.py
```

Then open the local Streamlit URL in your browser:

```text
http://localhost:8501
```

From the dashboard, you can either:

* Use the default `sample.log` file.
* Upload your own `.log` or `.txt` file.
* Click **Run Security Analysis** to generate dashboard results.

---

## Output Files

After running the analyzer, the project generates:

| File                             | Description                                                                        |
| -------------------------------- | ---------------------------------------------------------------------------------- |
| `log_analysis_results.csv`       | CSV summary of IP requests, suspicious activity, status codes, and attack patterns |
| `comprehensive_log_report.json`  | Full JSON report with summary, detections, predictions, and threat scores          |
| `ip_requests_visualization.html` | Interactive Plotly visualization of IP request distribution                        |
| `endpoint_access_heatmap.html`   | Interactive Plotly heatmap showing endpoint access by IP                           |

---

## Sample Results

Example analysis results from the sample log file:

| Metric         | Value       |
| -------------- | ----------- |
| Total Requests | 39          |
| Unique IPs     | 7           |
| Most Active IP | 203.0.113.5 |
| High-Risk IPs  | 2           |

Detected web attack patterns:

| IP Address    | Attack Pattern       |
| ------------- | -------------------- |
| 203.0.113.99  | SQL Injection        |
| 203.0.113.99  | Cross-Site Scripting |
| 198.51.100.77 | Directory Traversal  |

Example threat scoring:

| IP Address    | Threat Score | Severity |
| ------------- | -----------: | -------- |
| 203.0.113.5   |           86 | Critical |
| 192.168.1.100 |           80 | High     |
| 203.0.113.99  |           77 | High     |
| 198.51.100.23 |           46 | Medium   |
| 198.51.100.77 |           45 | Medium   |

Note: The sample log uses private and documentation/test IP ranges, so geolocation results may show as `Unknown`.

---

## Project Structure

```text
cyberlog-sentinel/
│
├── dashboard.py
├── main.py
├── loganalyzer.py
├── threat_detection.py
├── visualization.py
├── utils.py
├── sample.log
├── requirements.txt
├── README.md
├── screenshots/
│   ├── dashboard-overview.png
│   ├── ip-request-counts.png
│   ├── endpoint-access-counts.png
│   ├── failed-login-activity.png
│   ├── web-attack-patterns.png
│   ├── ip-threat-scores.png
│   └── json-report-preview.png
│
├── log_analysis_results.csv
├── comprehensive_log_report.json
├── ip_requests_visualization.html
└── endpoint_access_heatmap.html
```

---

## Skills Demonstrated

This project demonstrates practical skills relevant to cybersecurity, SOC analyst, security analyst, IT support, and software development roles:

* Python scripting
* Log parsing
* Security event analysis
* Failed login detection
* Web attack pattern detection
* Threat scoring logic
* Severity classification
* CSV and JSON report generation
* Streamlit dashboard development
* Data visualization
* Basic anomaly detection
* GitHub project documentation

---

## Future Improvements

Possible future improvements include:

* Add support for multiple log formats such as Apache, Nginx, Linux auth logs, and Windows event exports.
* Add authentication-focused detection for SSH brute-force attempts.
* Add more advanced anomaly detection.
* Add IP allowlist/blocklist support.
* Export reports as PDF.
* Add MITRE ATT&CK mapping for detected activity.
* Add automated alert generation.
* Add Docker support for easier deployment.

---

## Project Note

This project was customized and expanded as a portfolio-ready cybersecurity tool. It focuses on practical SOC-style log analysis, threat detection, reporting, and dashboard visualization.

---

## Author

**Syed Maaz Anwer**

Master of Applied Science in Computer Engineering
Software, IT Support, and Cybersecurity Professional

GitHub: https://github.com/syedmaazanwer

---

## License

This project is available under the MIT License.
