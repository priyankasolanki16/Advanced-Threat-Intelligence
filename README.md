# Advanced Threat Intelligence Platform

A Python-based threat intelligence tool for extracting, normalizing, validating, and analyzing Indicators of Compromise (IOCs), with VirusTotal API integration.

## Overview

The Advanced Threat Intelligence Platform is a modular cybersecurity project designed to assist in the analysis of potentially suspicious indicators found in security-related text.

It identifies common Indicators of Compromise (IOCs), including IP addresses, domains, URLs, and file hashes. Extracted indicators are normalized, validated, and assigned heuristic risk scores. The platform also integrates with the VirusTotal API to retrieve threat intelligence reports.

## Features

- **IOC Extraction:** Extracts IP addresses, domains, URLs, and file hashes from input text.
- **IOC Normalization:** Normalizes extracted indicators for consistent processing.
- **IOC Validation:** Validates supported IOC formats.
- **Risk Scoring:** Assigns heuristic risk scores to extracted indicators.
- **VirusTotal Integration:** Retrieves threat intelligence reports using the VirusTotal API.
- **Modular Architecture:** Separates extraction, normalization, validation, scoring, and API integration.
- **Unit Testing:** Includes automated tests using pytest.

## Technology Stack

- Python
- Requests
- Python-dotenv
- Pytest
- VirusTotal API v3

## Project Structure

```text
Advanced-Threat-Intelligence/
│
├── modules/
│   ├── ioc_extractor.py
│   ├── ioc_normalizer.py
│   ├── ioc_validator.py
│   ├── risk_scorer.py
│   └── virustotal_client.py
│
├── main.py
├── test_ioc.py
├── test_normalizer.py
├── test_risk_scorer.py
├── test_validator.py
├── test_virustotal.py
├── .gitignore
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/priyankasolanki16/Advanced-Threat-Intelligence.git
cd Advanced-Threat-Intelligence
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install requests python-dotenv pytest
```

### 4. Configure VirusTotal API

Create a `.env` file in the project root:

```env
VT_API_KEY=your_virustotal_api_key
```

Replace the placeholder with your own VirusTotal API key.

**Security:** Never upload your `.env` file or expose your API key publicly.

## Usage

Run the application:

```bash
python main.py
```

Enter the text containing potentially suspicious indicators. Type `END` on a separate line to finish the input.

Example input:

```text
Suspicious activity detected from IP 8.8.8.8
Visit https://example.com/login
Contact domain example.org
END
```

The application processes the input and displays extracted indicators, validation results, and risk assessments.

## Testing

Run the automated test suite:

```bash
python -m pytest -v
```

The project currently includes tests for IOC extraction, normalization, risk scoring, validation, and VirusTotal integration.

## Risk Scoring Disclaimer

The platform uses local heuristic logic to assign risk scores. These scores are preliminary indicators and do not independently establish whether an IOC is malicious.

VirusTotal analysis results are retrieved separately through its API and should be interpreted in their own context.

## Project Status

**Current Version:** CLI-based Python application.

Future development may include a web-based dashboard, enhanced threat intelligence analysis, and additional integrations.

## Author

**Priyanka Solanki**

GitHub: [@priyankasolanki16](https://github.com/priyankasolanki16)

Project Repository: [Advanced Threat Intelligence Platform](https://github.com/priyankasolanki16/Advanced-Threat-Intelligence)

---

*Developed as a cybersecurity project focused on IOC analysis and threat intelligence automation.*
