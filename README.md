# 📜 Contract Risk Scanner

> **A production-grade AI agent that scans B2B contracts for risky clauses — combining deterministic rule-matching with LLM analysis — and delivers a traffic-light risk report with exact redline recommendations.**

---

## 📸 Overview

Legal review is slow and expensive. This agent reads any contract PDF, flags risky clauses across 15 categories (liability, indemnity, auto-renewal, IP ownership, and more), and produces a one-page traffic-light digest — 🔴 Do Not Sign, 🟡 Proceed with Caution, 🟢 Protected — with the exact redline language to propose back.

Hybrid approach: deterministic regex rules catch known dangerous patterns instantly; an LLM layer catches nuanced risks the rules miss.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│       FastAPI · Google Drive watcher · Slack webhook         │
└────────────────────────┬────────────────────────────────────┘
                         │
┌────────────────────────▼────────────────────────────────────┐
│                  ContractAnalyzer Pipeline                  │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  1. PdfTextExtractor — extracts text per page         │   │
│  └──────────────────────┬───────────────────────────────┘   │
│                         │                                   │
│  ┌──────────────────────▼───────────────────────────────┐   │
│  │  2. ClauseExtractor — splits into clause candidates   │   │
│  │     with page-range tracking                          │   │
│  └──────────────────────┬───────────────────────────────┘   │
│                         │                                   │
│  ┌──────────────────────▼───────────────────────────────┐   │
│  │  3. RuleBasedRiskScanner — deterministic regex rules  │   │
│  │     across 15 risk categories, each with confidence   │   │
│  │     score + recommended redline                       │   │
│  └──────────────────────┬───────────────────────────────┘   │
│                         │                                   │
│  ┌──────────────────────▼───────────────────────────────┐   │
│  │  4. LlmRiskAnalyzer — catches nuanced risks the       │   │
│  │     regex rules miss, same structured output schema  │   │
│  └──────────────────────┬───────────────────────────────┘   │
│                         │                                   │
│  ┌──────────────────────▼───────────────────────────────┐   │
│  │  5. Reporting — generates JSON, HTML & Markdown        │   │
│  │     traffic-light digest                               │   │
│  └──────────────────────┬───────────────────────────────┘   │
│                         │                                   │
│  ┌──────────────────────▼───────────────────────────────┐   │
│  │  6. Slack notification — alerts on 🔴 critical risks  │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## 🚦 Risk Categories Scanned (15)

`payment_terms` · `liability` · `indemnity` · `auto_renewal` · `termination` · `non_compete` · `ip_ownership` · `confidentiality` · `data_security` · `audit` · `governing_law` · `dispute_resolution` · `assignment` · `warranty` · `other`

---

## 🤖 Sample Finding

```json
{
  "title": "Uncapped liability",
  "category": "liability",
  "severity": "critical",
  "traffic_light": "red",
  "exact_language": "...liability shall not be limited...",
  "issue": "The agreement exposes the company to uncapped financial liability.",
  "business_impact": "A single breach or claim could exceed contract value and become balance-sheet material.",
  "recommended_redline": "Cap aggregate liability at fees paid in the prior 12 months, with narrow carve-outs for willful misconduct, confidentiality breach, and IP infringement.",
  "confidence": 0.93,
  "source": "rules"
}
```

Every contract gets an `overall_status` (🔴/🟡/🟢), counts of red/yellow/green findings, an executive summary, and a recommended next action.

---

## 📁 Folder Structure

```
contract-risk-scanner/
├── src/contract_risk_scanner/
│   ├── pdf.py               # PDF text extraction
│   ├── clause_extractor.py  # Splits contract into clause candidates
│   ├── risk_rules.py        # 15-category deterministic rule engine
│   ├── llm.py               # LLM-based nuanced risk analyzer
│   ├── analyzer.py          # End-to-end pipeline orchestration
│   ├── reporting.py         # JSON/HTML/Markdown report generation
│   ├── drive.py             # Google Drive watcher (auto-scan new uploads)
│   ├── slack.py             # Slack alerts on critical findings
│   ├── storage.py           # Report persistence
│   ├── security.py          # API auth
│   ├── models.py            # Pydantic models (ClauseRisk, ContractRiskReport, etc.)
│   ├── config.py            # Settings
│   └── app.py                # FastAPI app
├── tests/
│   └── test_risk_rules.py
├── .env.example
├── Dockerfile
└── pyproject.toml
```

---

## ⚡ Quick Start

### 1. Clone & Configure
```bash
git clone <repo-url>
cd contract-risk-scanner
cp .env.example .env
# Add OPENAI_API_KEY, optionally Google Drive + Slack credentials
```

### 2. Install & Run
```bash
pip install -e .
python -m contract_risk_scanner
```

### 3. Run with Docker
```bash
docker build -t contract-risk-scanner .
docker run -p 8000:8000 --env-file .env contract-risk-scanner
```

### 4. Scan a Contract
```bash
curl -X POST http://localhost:8000/scan \
  -F "file=@sample_contract.pdf"
```

---

## 📡 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/scan` | Upload a PDF contract → get risk report |
| `GET` | `/contracts/{id}` | Get a previous scan result |
| `GET` | `/contracts/{id}/report.html` | HTML traffic-light digest |
| `GET` | `/contracts/{id}/report.md` | Markdown digest |
| `POST` | `/webhook/slack` | Slack URL verification / events |
| `GET` | `/health` | Health check |

### POST `/scan` Response
```json
{
  "contract_id": "uuid",
  "overall_status": "red",
  "red_count": 3,
  "yellow_count": 5,
  "green_count": 2,
  "report_json_url": "/contracts/uuid/report.json",
  "report_html_url": "/contracts/uuid/report.html",
  "report_markdown_url": "/contracts/uuid/report.md"
}
```

---

## ⚙️ Configuration

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | LLM risk analysis layer |
| `GOOGLE_DRIVE_FOLDER_ID` | Optional — auto-scan new contracts uploaded here |
| `SLACK_WEBHOOK_URL` | Critical-risk alerts |
| `RULES_ONLY_MODE` | Skip LLM, use only deterministic rules (faster, cheaper) |

---

## 🚀 Scaling Path

| Stage | Upgrade |
|-------|---------|
| **Now** | Single contract upload + JSON storage |
| **Legal team** | PostgreSQL contract history, redline tracking over negotiation rounds |
| **SaaS** | Per-client risk policy customization, e-signature integration |
| **Enterprise** | Clause library benchmarking, multi-jurisdiction governing law analysis |

---

## 📦 Built With

- **FastAPI** — REST API
- **Deterministic Rule Engine** — 15-category regex-based risk detection
- **LLM Layer (GPT-4o)** — Catches nuanced risks rules miss
- **Pydantic v2** — Strictly typed risk findings
- **Google Drive API** — Auto-scan new contract uploads
- **Slack API** — Critical risk alerts
- **pytest** — Risk rule test coverage
- **Docker** — Reproducible deployment

---

*Day 13/27 — Built by Pranav | IIT Kharagpur · AI Automation Agency*