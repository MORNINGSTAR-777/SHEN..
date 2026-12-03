# SHEN — Secure Hybrid Environment Network

> **Full Project Title:** Privacy-Preserving Federated Learning for Multi-Cloud Kubernetes Runtime Threat Detection and Adaptive Security Enforcement.  
> **Tagline:** *One Intelligence. Multiple Clouds. Unified Defence.*

---

## 1. Executive Summary

Modern multi-cloud Kubernetes architectures present a fundamental cybersecurity trade-off: organizations need unified intelligence to defend against coordinated multi-cloud cyber campaigns, but regulations (GDPR, HIPAA, SOC 2, cross-border data transfer restrictions) strictly prohibit centralizing raw container audit logs or application telemetry.

**SHEN** resolves this dilemma through **Privacy-Preserving Federated Learning (FL)** and **Adaptive Zero-Trust Security Enforcement**:
1. **Three Independent Simulated Cloud Tenants:** AWS (`T001`, namespace `tenant-aws`), Azure (`T002`, namespace `tenant-azure`), and GCP (`T003`, namespace `tenant-gcp`).
2. **Local Runtime Threat Ingestion:** Container runtime activity monitored via Falco eBPF kernel probes, normalized into a canonical 8-feature vector.
3. **Federated Threat Detection (ThreatMLP):** Tenants train local neural networks ($8 \to 64 \to 32 \to 2$) exclusively on tenant-local telemetry. Only model weight updates are transmitted to the coordinator using **Weighted FedAvg** (Flower / custom aggregator); raw logs never leave tenant boundaries.
4. **Real Cybersecurity Research Datasets:** Ingestion and training pipelines for public cybersecurity datasets (**ToN-IoT**, **CSE-CIC-IDS2018**, and **UNSW-NB15**) with schema inspection, label mapping, and leakage-free preprocessing.
5. **Cross-Tenant Threat Intelligence:** Lightweight correlation engine matches sanitized threat signatures across clouds within a 300-second sliding window to detect coordinated multi-cloud campaigns.
6. **Transparent Composite Risk Scoring:** Scores incidents on a normalized 0–100 scale:
   $$\text{Risk Score } R = 0.5 \times M + 0.3 \times S + 0.2 \times C$$
   Where $M$ is ML model confidence, $S$ is Falco event severity, and $C$ is cross-cloud contextual risk.
7. **Adaptive Calico NetworkPolicy Enforcement:** Generates zero-trust isolation manifests gated behind authenticated administrator review and approval.
8. **Unified Vertically Scrollable SOC Dashboard:** Single-page dark cybersecurity interface featuring 3 animated 2D cloud architectures, animated live request flows, AI explainability panels, Recharts security analytics, executive reports, a complete interactive architecture diagram, and a floating context-aware AI chatbot.

---

## 2. End-to-End Architecture Flow

```text
[AWS T001 / Azure T002 / GCP T003]
               │
               ▼ (Runtime Events)
       [Falco eBPF Sensor]
               │
               ▼ (Webhook)
    [Event Normalization]
               │
               ▼
   [Canonical 8-Feature Vector] ──► [Explainability Engine]
               │
               ▼
      [ThreatMLP Neural Net] (8 -> 64 -> 32 -> 2)
        ├── 0: Normal
        └── 1: Suspicious
               │
               ▼
[Cross-Cloud Intelligence Engine] (Sliding 300s Window)
               │
               ▼
       [Composite Risk Engine] ──► R = 0.5M + 0.3S + 0.2C
               │
               ▼
 [Administrator Approval Gate]
               │
               ├── Approved ──► [Calico NetworkPolicy Applied]
               └── Rejected ──► [Action Logged & Retained]
               │
               ▼
 [FastAPI Backend + WebSocket] ──► [React SOC Dashboard & AI Chatbot]

         [Federated Learning (FedAvg)]
   AWS (T001) ──┐
   Azure (T002) ─┼──► [Weighted FedAvg] ──► [Global Checkpoint v2.1]
   GCP (T003) ──┘        (Weights Only)
```

---

## 3. Fixed 8-Feature Contract & Model Architecture

SHEN preserves a standardized feature contract across all tenant clients, datasets, and federated rounds (`ml/features.py`):

| Index | Feature Column | Data Type | Encoding / Description |
|:---:|---|:---:|---|
| **0** | `event_type_code` | `float32` | 0: normal, 1: process, 2: file, 3: network, 4: privilege, 5: unknown |
| **1** | `process_category_code` | `float32` | 0: web, 1: shell, 2: package_manager, 3: system, 4: other |
| **2** | `priority_code` | `float32` | 0: debug, 1: informational, 2: notice, 3: warning, 4: error, 5: critical, 6: alert, 7: emergency |
| **3** | `privilege_indicator` | `float32` | Binary flag: 1.0 if root/admin/privileged port (<1024), else 0.0 |
| **4** | `network_indicator` | `float32` | Binary flag: 1.0 if network connection/flow event, else 0.0 |
| **5** | `event_frequency` | `float32` | Event burst rate / flow packet rate per second (1.0 to 100.0) |
| **6** | `hour_of_day` | `float32` | Hour of timestamp (0.0 to 23.0) for time-of-day anomaly detection |
| **7** | `file_access_indicator` | `float32` | Binary flag: 1.0 if sensitive/shadow file access attempt, else 0.0 |

### Neural Network Architecture (`ml/model.py`)
- **Input Layer:** 8 canonical input features
- **Hidden Layer 1:** 64 units, Linear $\to$ ReLU $\to$ Dropout (0.2)
- **Hidden Layer 2:** 32 units, Linear $\to$ ReLU
- **Output Layer:** 2 logits (Class 0: Normal, Class 1: Suspicious)
- **Loss & Optimizer:** CrossEntropyLoss, Adam Optimizer ($\text{lr} = 0.005$, $\beta_1 = 0.9$, $\beta_2 = 0.999$)
- **Dual Execution Engine:** Native PyTorch `ThreatMLP` (when installed) with seamless pure-NumPy `ThreatNeuralNet` fallback.

---

## 4. Cybersecurity Research Datasets Pipeline

SHEN includes a dedicated dataset ingestion and benchmarking package under `datasets/`:

| Dataset | Focus | Source & Attribution | License |
|---|---|---|---|
| **ToN-IoT** *(Primary)* | Heterogeneous IoT, OS, Host & Network Telemetry | [UNSW Canberra Cyber ToN-IoT](https://research.unsw.edu.au/projects/toniot-datasets) | CC BY 4.0 |
| **CSE-CIC-IDS2018** | Realistic Network Attacks & Modern DDoS/Botnets | [UNB Communications Security / CIC](https://www.unb.ca/cic/datasets/ids-2018.html) | ODbL / Academic Use |
| **UNSW-NB15** *(Benchmark)* | Contemporary Network Attack Scenarios (IXIA) | [UNSW Canberra Cyber NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | UNSW Cyber Agreement |

### Pipeline Modules
- `datasets/loaders.py`: Safe chunked CSV loaders with automatic offline sample seed generation.
- `datasets/schema_inspector.py`: Column, missing value, and label distribution reporting.
- `datasets/label_mapper.py`: Maps complex multi-class attack categories to binary (`0 = Normal`, `1 = Suspicious`).
- `datasets/preprocess.py`: Stratified median imputation and feature standardization.
- `datasets/feature_mapper.py`: Translates raw network/host telemetry into the canonical 8-feature schema without fabricating missing host observations.
- `datasets/split_data.py`: Leakage-free train / validation / test partitioning.
- `datasets/train.py`: Trains `ThreatMLP` and outputs versioned checkpoints under `ml/checkpoints/`.
- `datasets/evaluate.py`: Generates precision, recall, F1, FPR, FNR, and confusion matrices against held-out splits.

---

## 5. Dashboard Sections Guide (React + Vite)

The frontend is a single-page vertically scrollable Security Operations Center (SOC) dashboard organized into 9 sections:

1. **Header:** SHEN shield logo, full project title, tagline, backend WebSocket status, simulation mode status, real-time clock, in-page navigation anchors.
2. **System KPI Cards:** Total Events Processed, Suspicious Detections, Active Incidents, System Risk Level, Federated Learning Model Version.
3. **Three Independent Cloud Environments:** Side-by-side 2D animated architecture diagrams for **AWS (T001)**, **Azure (T002)**, and **GCP (T003)** displaying compute instances, app pods, databases, Falco probes, and tenant-local FL clients with live telemetry counters.
4. **Live Request Flow & Simulation Controls:** Dedicated animated SVG pipeline (`Request` $\to$ `Virtual Server` $\to$ `Workload` $\to$ `Sensor` $\to$ `Normalizer` $\to$ `ThreatMLP` $\to$ `SHEN Intelligence`) with live color-coded packets (Blue: Normal, Red: Suspicious, Purple: FL update, Green: Healthy, Amber: Correlated). Includes Start, Pause, Resume, Stop, Reset, Mode, and Speed controls.
5. **AI Threat Analysis & Live Runtime Log (Dual-Pane):**
   - *Left Pane:* Active model checkpoint name, prediction badge, dual probability meters, 8 canonical features, explainability attribution breakdown.
   - *Right Pane:* Real-time event log with search, tenant filter, severity filter, class filter, risk badges, and "Inspect" button.
6. **Security Analytics:** 4 Recharts visualizations: Multi-Cloud Activity Over Time, Threat Distribution by Cloud Tenant, Federated Learning Convergence (Accuracy & F1 across rounds), and Model Confusion Matrix (TP, FP, FN, TN).
7. **Security Report & Adaptive Enforcement:** Executive security summary with JSON and Print/PDF export buttons; Calico NetworkPolicy quarantine list with YAML modal inspector and Approve / Reject decision buttons.
8. **Floating SHEN AI Chatbot:** Bottom-right floating assistant answering queries grounded in real backend data (e.g. *"Why was this AWS request suspicious?"*, *"Which cloud has the highest attacks?"*, *"Explain the latest cross-cloud incident"*).
9. **Complete SHEN Architecture Flow Diagram:** Interactive, expandable SVG diagram detailing the complete multi-cloud defense architecture, mathematical formulas, and active stage highlight animations.

---

## 6. Quick Start & Execution Guide (Windows / Linux)

### Prerequisites
- Python 3.10, 3.11, or 3.12 (Python 3.14 compatible)
- Node.js (v18+) & npm

### Terminal 1: Backend API & WebSocket Server
```powershell
cd Project_170_Updated_Architecture

# Install backend dependencies
pip install -r requirements.txt

# Start FastAPI backend (Port 8000)
uvicorn backend.main:app --reload --port 8000
```
- API Base: `http://localhost:8000`
- Interactive Swagger Docs: `http://localhost:8000/docs`
- WebSocket Endpoint: `ws://localhost:8000/ws/simulation`

### Terminal 2: React SOC Dashboard
```powershell
cd Project_170_Updated_Architecture\frontend\react-dashboard

# Install React dependencies (if not already installed)
npm install

# Start Vite Development Server
npm run dev
```
- Dashboard URL: `http://localhost:5173`

### Terminal 3: Automated CLI Demo
To run the automated console demonstration executing all phases:
```powershell
cd Project_170_Updated_Architecture
python demo.py
```

### Running Test Suite
```powershell
cd Project_170_Updated_Architecture
python -m pytest -q
```
*Result: 27 passed tests covering feature extraction, model operations, FedAvg aggregation, risk scoring, Calico policy generation, database persistence, MITRE ATT&CK catalogue & heuristics, attack graph topology & incident paths, and full pipeline execution.*

---

## 7. REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | System health check and tagline |
| `GET` | `/api/stats` | System summary KPIs and tenant breakdown |
| `GET` | `/api/tenants` | Live status, requests, and sensor state per cloud tenant |
| `POST` | `/api/simulation/start` | Start autonomous simulation session |
| `POST` | `/api/simulation/pause` | Pause event generation |
| `POST` | `/api/simulation/resume` | Resume event generation |
| `POST` | `/api/simulation/stop` | Stop simulation and generate final audit report |
| `POST` | `/api/simulation/reset` | Reset operational counters safely |
| `POST` | `/api/simulation/speed` | Adjust simulation speed factor (0.5x, 1x, 2x, 4x) |
| `GET` | `/api/simulation/timeline` | Retrieve chronological simulation milestones |
| `GET` | `/api/simulation/report` | Retrieve comprehensive executive security report |
| `GET` | `/api/detection/metrics` | Retrieve model confusion matrix and activity data |
| `GET` | `/api/detection/model-status` | Active model checkpoint, architecture, and feature count |
| `GET` | `/api/detection/datasets` | Cybersecurity datasets schema provenance and inspection report |
| `GET` | `/api/threat-intel/overview` | Aggregated threat intel metrics (mapped, unmapped, incidents, tactics) |
| `GET` | `/api/threat-intel/catalogue` | Curated MITRE ATT&CK Enterprise matrix techniques |
| `GET` | `/api/threat-intel/mappings` | Observed event-to-technique mappings with evidence & confidence |
| `GET` | `/api/threat-intel/incidents/{id}/detail` | Deep investigation details with linked telemetry and mappings |
| `GET` | `/api/attack-graph` | Filterable attack graph topology (nodes, edges, evidence) |
| `GET` | `/api/attack-graph/incident-path/{id}` | Chronological cross-cloud attack path sequence across AWS, Azure, GCP |
| `GET` | `/api/intelligence/incidents` | List cross-cloud correlated security incidents |
| `GET` | `/api/federated/status` | Federated learning rounds, convergence history, and clients |
| `POST` | `/api/federated/run-round` | Trigger an on-demand federated learning FedAvg round |
| `GET` | `/api/security/actions` | List proposed NetworkPolicy isolation actions |
| `POST` | `/api/security/actions/{id}/approve` | Authenticated administrator approval for quarantine policy |
| `POST` | `/api/security/actions/{id}/reject` | Administrator rejection of quarantine policy |
| `POST` | `/api/chat` | Context-aware AI chatbot assistant grounded in live telemetry |
| `WS` | `/ws/simulation` | Real-time WebSocket event stream |


---

## 8. Single-Platform Vercel Deployment Guide

SHEN is packaged as a **single-platform Vercel project**, serving both the compiled React frontend and the FastAPI backend under the **exact same Vercel domain** (`https://your-shen-app.vercel.app`).

### Architecture Overview

```text
React + Vite Frontend (dist/)
         │
         │ Same-origin HTTP requests (/api/*, /health, /docs)
         ▼
Vercel Serverless Function (api/index.py -> backend/main.py:app)
         │
         │ SQLAlchemy Engine with Serverless Connection Pooling
         ▼
Persistent Managed PostgreSQL (Neon / Supabase / Vercel Postgres)
```

### 1. Prerequisites
- A GitHub repository containing this project folder.
- A free managed PostgreSQL database from [Neon](https://neon.tech), [Supabase](https://supabase.com), or [Vercel Postgres Marketplace](https://vercel.com/docs/storage/vercel-postgres).

### 2. Environment Variables in Vercel
In your Vercel Project Settings -> **Environment Variables**, configure:

| Variable | Example Value | Description |
|---|---|---|
| `DATABASE_URL` | `postgresql://user:pass@ep-cool.us-east-1.aws.neon.tech/neondb?sslmode=require` | Persistent PostgreSQL connection URI |
| `ALLOWED_ORIGINS` | `https://your-shen-app.vercel.app` | Optional CORS allowlist for your domain |

### 3. Vercel Project Configuration
When importing your repository in Vercel:
- **Framework Preset:** `Other` (or auto-detected Vite)
- **Root Directory:** `./` (or `Project_170_Updated_Architecture` if in subfolder)
- **Build Command:** `python build.py`
- **Output Directory:** `dist`
- **Install Command:** Leave default (or `pip install -r requirements.txt`)

### 4. Database Initialization & Migration
- Upon first request, SHEN's backend automatically runs `init_db()` to create all 13 PostgreSQL tables idempotently and seeds the baseline AWS, Azure, GCP tenants and MITRE ATT&CK catalogue.
- To migrate your local development records from SQLite into your cloud PostgreSQL database, run:
  ```bash
  python -m database.migrate_to_postgres "postgresql://user:pass@host/dbname?sslmode=require"
  ```
#   S H E N . .  
 #   S H E N _ f i n a l  
 #   S H E N _ f i n a l  
 