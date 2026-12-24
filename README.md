# SentinelScope

A lightweight SIEM-inspired security monitoring platform for threat
detection, event correlation, and incident investigation.

## Overview

SentinelScope is a Blue Team cybersecurity project focused on security
monitoring, detection engineering, and incident response.

The platform aims to transform security logs into actionable security
alerts through rule-based detection and event correlation.

## Implemented Features

- Structured CSV security log ingestion
- Normalized authentication event model
- UTC timestamp normalization
- IP address validation
- Authentication outcome normalization
- Required field validation
- Duplicate event ID detection
- Structured log parsing errors
- Synthetic authentication dataset
- Automated unit tests

## Planned Features

- Brute-force and password spraying detection
- Rule-based event correlation
- Incident severity classification
- MITRE ATT&CK technique mapping
- SQLite event and incident persistence
- Interactive SOC dashboard
- Automated incident reporting
- Detection performance evaluation
- Docker and continuous integration

## Getting Started

### Requirements

- Python 3.11 or later
- Git

### Installation (Windows PowerShell)

```powershell
git clone https://github.com/MelissaPosluoglu/SentinelScope.git
cd SentinelScope
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

### Run Tests

```bash
python -m pytest -v
```

## Documentation

- [Software Requirements](docs/requirements.md)
- [Log Ingestion and Normalization](docs/ingestion.md)

## Security and Ethical Scope

SentinelScope is intended for defensive security research and educational
purposes. Development and testing use synthetic security events and
controlled environments.

## Project Status

Authentication log ingestion and normalization implemented.
The next development phase focuses on rule-based threat detection.