# 🛡️ Open Threat Intelligence Hub

A lightweight, self-hosted threat intelligence platform for collecting, normalizing, scoring, and analyzing Indicators of Compromise (IOCs). Built with Python and FastAPI, it provides both a REST API and a web UI for searching, viewing, and exporting threat indicators.

Open Threat Intelligence Hub ingests IOCs from configurable threat feeds (including real feeds like **URLhaus** and **FeodoTracker**), normalizes values (lowercasing domains, stripping whitespace, etc.), computes risk scores based on source count and recency, and stores everything in a local SQLite database. It's designed to be simple to deploy, easy to extend with new feeds, and useful for security analysts who need a quick way to aggregate and query IOC data.

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

---

## ✨ Features

- **IOC Normalization & Scoring** — Automatically normalizes IOC values and computes risk scores (0–100) based on type, number of sources, and recency
- **Multi-Type IOC Support** — Handles IPs, domains, URLs, and file hashes (MD5, SHA1, SHA256)
- **Real Threat Feeds** — Built-in support for URLhaus (malicious URLs) and FeodoTracker (botnet C2 IPs)
- **SQLite Database** — Lightweight, file-based storage with SQLAlchemy ORM
- **REST API** — Full CRUD operations for IOCs with filtering and pagination
- **Web Search UI** — Bootstrap-based interface for searching and viewing IOCs
- **Interactive Charts** — Statistics dashboard with Chart.js visualizations (type distribution, score bands, timeline)
- **Bulk Upload** — Import IOCs from CSV or JSON files via web UI or API
- **Export Functionality** — Download IOCs as JSON or CSV for use in SIEM/firewall tools
- **Extensible Feed System** — Pluggable feed client architecture for ingesting from external threat intel sources
- **Source Tracking** — Many-to-many relationships between IOCs and their sources

---

## 📸 Screenshots

### Search Interface
Filter and browse IOCs by type, score, and keywords with a clean Bootstrap UI.

### Statistics Dashboard
Interactive charts showing IOC distribution by type, source, score bands, and activity timeline.

### Bulk Upload
Import thousands of IOCs at once via CSV or JSON file upload.

---

## 🏗️ Architecture

```
open-threat-intel-hub/
├── app/
│   ├── main.py           # FastAPI application entrypoint
│   ├── db.py             # SQLAlchemy engine, session, Base
│   ├── models.py         # SQLAlchemy models (IOC, Source, ioc_sources)
│   ├── schemas.py        # Pydantic request/response models
│   ├── repository.py     # CRUD operations and feed ingestion logic
│   ├── scoring.py        # IOC normalization and scoring functions
│   ├── stats.py          # Statistics helper functions
│   ├── feeds/
│   │   ├── base.py       # Abstract BaseFeedClient class
│   │   ├── demo_feed.py  # Demo feed client (loads from local JSON)
│   │   ├── urlhaus.py    # URLhaus malicious URL feed
│   │   └── feodotracker.py # FeodoTracker botnet C2 feed
│   ├── routes/
│   │   ├── api_iocs.py   # /api/iocs endpoints (CRUD, export, bulk upload)
│   │   ├── api_stats.py  # /api/stats endpoints
│   │   └── ui.py         # HTML page routes
│   └── templates/
│       ├── base.html     # Base template with navbar
│       ├── search.html   # IOC search page
│       ├── ioc_detail.html # Single IOC detail page
│       ├── stats.html    # Statistics dashboard with Chart.js
│       └── upload.html   # Bulk IOC upload page
├── collector/
│   └── run_collector.py  # CLI script to run feed ingestion
├── data/
│   ├── db.sqlite3        # SQLite database (created on first run)
│   └── demo_feed.json    # Sample IOC data for demo feed
├── cli_seed_demo.py      # Demo seeding script
├── requirements.txt      # Python dependencies
├── .gitignore           # Git ignore rules
└── README.md
```

### Key Components

| Component | Description |
|-----------|-------------|
| **FastAPI Backend** | Async web framework handling API and UI routes |
| **SQLAlchemy Models** | IOC and Source models with many-to-many relationship |
| **Repository Layer** | Data access functions with normalization and deduplication |
| **Scoring Engine** | Computes 0–100 risk scores based on configurable heuristics |
| **Feed Clients** | Pluggable classes for fetching IOCs from external sources |
| **Collector Script** | CLI tool to run batch ingestion from all configured feeds |
| **Jinja2 Templates** | Server-side rendered HTML pages with Bootstrap styling |
| **Chart.js Visualizations** | Interactive charts for statistics dashboard |

---

## 🔌 Included Threat Feeds

| Feed | Source | IOC Types | Description |
|------|--------|-----------|-------------|
| **URLhaus** | abuse.ch | URLs | Malicious URLs used for malware distribution |
| **FeodoTracker** | abuse.ch | IPs | Botnet C2 servers (Emotet, Dridex, TrickBot, etc.) |
| **Demo Feed** | Local | Mixed | Sample IOCs for testing |

---

## 📦 Installation

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)

### Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/Neder-h/open-threat-intel-hub.git
   cd open-threat-intel-hub
   ```

2. **Create a virtual environment**
   ```bash
   python -m venv venv
   
   # On Linux/macOS:
   source venv/bin/activate
   
   # On Windows:
   venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

---

## 🚀 Quick Start

### 1. Seed the Database with Demo Data

```bash
python cli_seed_demo.py
```

This initializes the SQLite database and ingests sample IOCs from the demo feed.

### 2. (Optional) Ingest Real Threat Feeds

```bash
python -m collector.run_collector
```

This fetches live IOCs from URLhaus and FeodoTracker (may take a few minutes for ~30K+ IOCs).

### 3. Start the Web Server

```bash
uvicorn app.main:app --reload
```

### 4. Explore the Application

| URL | Description |
|-----|-------------|
| http://localhost:8000/ | Search UI — filter and browse IOCs |
| http://localhost:8000/stats | Statistics dashboard with charts |
| http://localhost:8000/upload | Bulk IOC upload page |
| http://localhost:8000/docs | Interactive API documentation (Swagger UI) |
| http://localhost:8000/redoc | Alternative API docs (ReDoc) |

---

## 📡 API Examples

### Create an IOC

```bash
curl -X POST http://localhost:8000/api/iocs \
  -H "Content-Type: application/json" \
  -d '{
    "type": "ip",
    "value": "192.168.1.100",
    "tags": ["malware", "c2"]
  }'
```

### List IOCs with Filters

```bash
# Get all IOCs
curl http://localhost:8000/api/iocs

# Filter by type
curl "http://localhost:8000/api/iocs?type=domain"

# Filter by minimum score
curl "http://localhost:8000/api/iocs?min_score=70"

# Search by value substring
curl "http://localhost:8000/api/iocs?value_contains=malicious"

# Combine filters
curl "http://localhost:8000/api/iocs?type=ip&min_score=50&limit=20"
```

### Get a Single IOC

```bash
curl http://localhost:8000/api/iocs/1
```

### Get Statistics

```bash
curl http://localhost:8000/api/stats/summary
```

### Export IOCs

```bash
# Export as JSON
curl "http://localhost:8000/api/iocs/export?format=json" -o iocs.json

# Export as CSV
curl "http://localhost:8000/api/iocs/export?format=csv" -o iocs.csv

# Export filtered subset
curl "http://localhost:8000/api/iocs/export?format=csv&type=ip&min_score=50" -o high_risk_ips.csv
```

### Bulk Upload IOCs

```bash
# Upload CSV file
curl -X POST "http://localhost:8000/api/iocs/upload?source_name=my_upload" \
  -F "file=@my_iocs.csv"

# Upload JSON file
curl -X POST "http://localhost:8000/api/iocs/upload?source_name=incident_response" \
  -F "file=@iocs.json"
```

**CSV Format:**
```csv
type,value,tags
ip,192.168.1.1,"malware,c2"
domain,evil.com,phishing
url,http://bad.com/mal,trojan
```

**JSON Format:**
```json
[
  {"type": "ip", "value": "192.168.1.1", "tags": ["malware", "c2"]},
  {"type": "domain", "value": "evil.com", "tags": ["phishing"]}
]
```

---

## 🔌 Extending with Custom Feeds

The platform uses a pluggable feed client system. To add a new threat feed:

### 1. Create a New Feed Client

Create a new file in `app/feeds/`, e.g., `app/feeds/alienvault_otx.py`:

```python
from typing import Any
import httpx
from .base import BaseFeedClient

class AlienVaultOTXClient(BaseFeedClient):
    """Client for AlienVault OTX threat feed."""
    
    name = "alienvault_otx"
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    
    def __init__(self, api_key: str):
        self.api_key = api_key
    
    def fetch_raw(self) -> list[dict[str, Any]]:
        """Fetch pulses from OTX API."""
        headers = {"X-OTX-API-KEY": self.api_key}
        response = httpx.get(self.url, headers=headers, timeout=30)
        response.raise_for_status()
        return response.json().get("results", [])
    
    def parse_iocs(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse OTX pulses into normalized IOC dicts."""
        iocs = []
        for pulse in raw_items:
            for indicator in pulse.get("indicators", []):
                iocs.append({
                    "type": self._map_type(indicator["type"]),
                    "value": indicator["indicator"],
                    "tags": pulse.get("tags", []),
                    "meta": {"pulse_name": pulse.get("name")},
                })
        return iocs
    
    def _map_type(self, otx_type: str) -> str:
        """Map OTX indicator types to our types."""
        type_map = {
            "IPv4": "ip", "domain": "domain", "URL": "url",
            "FileHash-SHA256": "sha256", "FileHash-MD5": "md5",
        }
        return type_map.get(otx_type, otx_type.lower())
```

### 2. Register the Feed in the Collector

Edit `collector/run_collector.py` and add your client to the `FEED_CLIENTS` list:

```python
from app.feeds.alienvault_otx import AlienVaultOTXClient

FEED_CLIENTS: list[BaseFeedClient] = [
    DemoFeedClient(),
    AlienVaultOTXClient(api_key="your-api-key-here"),
]
```

### 3. Run the Collector

```bash
python -m collector.run_collector
```

### Popular Threat Feeds to Consider

| Feed | Type | API Key Required |
|------|------|------------------|
| **AlienVault OTX** | Community threat intel | Yes (free) |
| **AbuseIPDB** | IP reputation | Yes (free tier) |
| **VirusTotal** | File/URL analysis | Yes (free tier) |
| **Shodan** | Internet scanning | Yes (paid) |
| **MISP** | Threat intel sharing | Self-hosted |
| **ThreatFox** | Malware IOCs | No |
| **PhishTank** | Phishing URLs | No |

---

## 🧮 Scoring Algorithm

IOC scores (0–100) are computed based on:

| Factor | Points |
|--------|--------|
| **Base score by type** | IP/Domain/URL: 40, Hash: 60 |
| **Source count bonus** | +10 per additional source (max +30) |
| **Recency bonus** | +10 if last seen within 7 days |

The score is clamped between 0 and 100. This simple heuristic can be customized in `app/scoring.py`.

---

## 🗄️ Database Schema

### IOC Table

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| type | VARCHAR(32) | IOC type (ip, domain, url, sha256, etc.) |
| value | VARCHAR(1024) | Normalized IOC value |
| score | INTEGER | Risk score (0–100) |
| first_seen | DATETIME | When first ingested |
| last_seen | DATETIME | When last seen/updated |
| tags | VARCHAR(1024) | Comma-separated tags |
| created_at | DATETIME | Record creation time |
| updated_at | DATETIME | Record update time |

### Source Table

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER | Primary key |
| name | VARCHAR(255) | Unique source name |
| url | VARCHAR(2048) | Source URL or description |
| reliability | INTEGER | Source reliability (0–100) |
| created_at | DATETIME | Record creation time |

### IOC-Source Link Table

Many-to-many relationship tracking which sources reported each IOC.

---

## 🛠️ Development

### Running Tests

```bash
# Install test dependencies
pip install pytest pytest-asyncio httpx

# Run tests
pytest
```

### Code Style

The project uses standard Python conventions. Consider using:

```bash
pip install black isort
black app/ collector/
isort app/ collector/
```

---

## ⚠️ Disclaimer

**This is an educational and personal project**, not a production-grade threat intelligence platform.

- **No warranty** — Use at your own risk
- **External feeds** — Respect the terms of service of any external threat feeds you integrate
- **IOC data** — Indicators of Compromise should be handled responsibly and used only for legitimate security purposes
- **Not a substitute** — This tool is not a replacement for commercial TI platforms or professional security services

---

## 📄 License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📬 Contact

For questions or suggestions, please open an issue on GitHub.

---

*Built with ❤️ using Python, FastAPI, and SQLAlchemy*
