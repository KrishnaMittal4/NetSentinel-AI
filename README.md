# NetSentinel AI

**Intelligent Network Monitoring & Intrusion Detection System** — a portfolio-grade networking + security + AI project built for hands-on system-integration practice.

## What it demonstrates

- **Networking:** TCP/UDP/ICMP-aware telemetry, IP/port analysis, packet/byte rates, port-scan patterns.
- **Security:** suspicious service detection, SYN-flood-like behavior, anomaly scoring, severity/alerts.
- **AI/ML:** locally trained Random Forest binary intrusion classifier with reproducible training and evaluation.
- **Backend:** FastAPI REST API, validation, SQLAlchemy persistence.
- **Data Engineering:** event ingestion, feature extraction, structured storage, aggregation and statistics.
- **DevOps:** Docker, Docker Compose, PostgreSQL and GitHub Actions CI.
- **Frontend:** responsive live SOC-style dashboard.

> The default monitor is a **safe synthetic traffic generator**. It demonstrates the complete pipeline without sniffing third-party traffic or requiring privileged packet capture. Only monitor networks you own or are explicitly authorized to test.

## Architecture

```text
Network telemetry / Safe demo generator
              |
              v
       Feature extraction
              |
       +------+------+
       |             |
 Rule detector    ML model
       |             |
       +------+------+
              |
        Risk fusion
              |
          FastAPI
              |
       PostgreSQL/SQLite
              |
        SOC Dashboard
```

## ML model

`ml/train_model.py` creates a reproducible labelled synthetic networking dataset and trains a `RandomForestClassifier`. The feature vector contains source/destination ports, packet size, packet rate, byte rate, destination-port diversity, protocol encoding and SYN flag.

The generated dataset is intentionally synthetic so the repository can run immediately. For research-quality results, replace it with a recognized IDS dataset such as CIC-IDS2017/UNSW-NB15 and document preprocessing/licensing.

### Train

```bash
pip install -r backend/requirements.txt
python ml/train_model.py
```

This creates `ml/models/intrusion_model.joblib` and `ml/models/metrics.txt`.

## Run locally

```bash
cd backend
pip install -r requirements.txt
cd ..
python ml/train_model.py
cd backend
uvicorn app.main:app --reload
```

Open `frontend/index.html` with a local static server, or use Docker Compose.

## Docker

```bash
docker compose up --build
```

- API / Swagger: `http://localhost:8000/docs`
- Dashboard: `http://localhost:8080`
- PostgreSQL runs inside Compose.

Click **Start monitoring** to generate safe live telemetry.

## API

| Endpoint | Purpose |
|---|---|
| `GET /health` | API/model/monitor health |
| `POST /api/events` | Ingest network telemetry |
| `GET /api/events` | Recent events |
| `GET /api/alerts` | Suspicious events |
| `GET /api/stats` | Aggregated network statistics |
| `POST /api/capture/start` | Start safe demo monitor |
| `POST /api/capture/stop` | Stop monitor |

## Detection logic

The final risk score fuses an explainable rule score and ML probability. Rules flag patterns such as many destination ports in a short interval, sensitive destination services, high packet/byte rates, and SYN-heavy traffic. Every event stores a human-readable reason so alerts are explainable.

## Tests

```bash
PYTHONPATH=backend pytest -q backend/tests
```

## Suggested next production upgrades

1. Authorized live capture adapter using Scapy/PyShark or Zeek logs.
2. CIC-IDS2017/UNSW-NB15 preprocessing notebook and comparative model evaluation.
3. WebSocket live event streaming.
4. JWT/RBAC for analyst/admin accounts.
5. Redis/Kafka event queue for higher throughput.
6. Prometheus/Grafana observability.
7. Cloud deployment and Terraform infrastructure.

## Interview explanation

> NetSentinel AI is a hybrid network intrusion-monitoring system. I designed a telemetry schema for IP, port, protocol and traffic-rate features, built rule-based detectors for explainable network anomalies, trained a Random Forest classifier, fused both signals into a risk score, exposed the pipeline through FastAPI, persisted events in PostgreSQL and built a live monitoring dashboard. Docker Compose makes the API, database and dashboard reproducible.

## Ethics

Use only on systems and networks you own or have explicit permission to monitor. The project is designed for defensive monitoring and learning.

## NetSentinel AI v2 networking features

The v2 upgrade adds five portfolio-focused networking capabilities:

1. **Live packet capture** using Scapy with selectable network interfaces. Live capture may require Administrator/root privileges. Safe demo mode remains available.
2. **PCAP/PCAPNG offline analysis** so Wireshark captures can be uploaded and passed through the same detection pipeline.
3. **DNS, protocol, connection and top-talker analytics** for practical traffic visibility.
4. **Enhanced intrusion rules** for port scans, SYN-flood-like traffic, high-rate DoS/DDoS patterns, sensitive services and repeated authentication/brute-force-like connection attempts.
5. **WebSocket event streaming** so the SOC dashboard refreshes immediately when new telemetry is processed.

### Live capture

```bash
# Start the API first, then use the dashboard or:
curl -X POST "http://localhost:8000/api/capture/start?mode=live"
```

On Windows, run the terminal as Administrator and install Npcap if Scapy cannot access the interface. On Linux/macOS, packet capture may require elevated capture permissions. Use `mode=demo` when raw capture is unavailable.

### PCAP analysis

```bash
curl -X POST http://localhost:8000/api/pcap/analyze \
  -F "file=@sample.pcap"
```

Only analyze traffic/captures you own or are authorized to inspect.
