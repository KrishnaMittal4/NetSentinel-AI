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

## Oracle Database support

NetSentinel AI supports **SQLite, PostgreSQL, and Oracle Database** through the same SQLAlchemy persistence layer. SQLite remains the zero-setup default, so Oracle is optional and does not break local/demo usage.

### Why Oracle fits this project

Oracle can persist structured SOC/network telemetry such as network events, source/destination IPs, ports, protocol metadata, ML/rule scores, severity, labels, and detection reasons. This makes the database integration part of the actual monitoring pipeline rather than a disconnected demo.

### Option A — Oracle Free locally with Docker

1. Copy `.env.example` to `.env` and choose strong local passwords.
2. Start Oracle Free:

```bash
docker compose --profile oracle up -d oracle
```

3. For a backend running directly on your host, remove/comment `DATABASE_URL` and set:

```env
DATABASE_PROVIDER=oracle
ORACLE_USER=netsentinel
ORACLE_PASSWORD=your_password
ORACLE_HOST=localhost
ORACLE_PORT=1521
ORACLE_SERVICE=FREEPDB1
```

4. Install dependencies and start FastAPI:

```bash
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload
```

The application creates the `network_events` table through SQLAlchemy when it starts. The `/health` endpoint reports the active database provider and whether a test query succeeds.

### Option B — Existing Oracle server / Oracle Cloud

Use the same environment variables with the host, port, service name, username, and password supplied for that database. You can alternatively set a complete SQLAlchemy URL:

```env
DATABASE_URL=oracle+oracledb://USER:PASSWORD@HOST:1521/?service_name=SERVICE_NAME
```

An explicit `DATABASE_URL` takes precedence over `DATABASE_PROVIDER` and the `ORACLE_*` settings.

### Oracle implementation details

- Driver: `python-oracledb` (thin mode; no Oracle Instant Client is required for normal TCP connections)
- ORM/persistence: SQLAlchemy 2
- Connection health: Oracle uses `SELECT 1 FROM DUAL`
- Connection pooling: configurable with `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, and `DB_POOL_RECYCLE`
- Existing SQLite/PostgreSQL support remains available

Do not commit real database passwords. Keep credentials in `.env` locally or in the secret manager/environment configuration of the deployment platform.
