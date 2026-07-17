# NexusShield XDR: AI-Powered Banking Threat Intelligence Platform

NexusShield XDR is a premium, enterprise-grade Banking Security Operations Center (SOC) dashboard. It correlates cybersecurity telemetry (IP addresses, login devices, browser user-agents, failed attempts, locations, VPN footprints) with customer transaction behaviors (amount metrics, receiver accounts, time frequencies, location coordinates) in real-time. By leveraging a machine learning Anomaly Detection Engine (Scikit-Learn Isolation Forest), it identifies fraud patterns, detects quantum-related data exfiltration threats, reduces false positives, and provides fully explainable AI security indicators.

---

## Technical Architecture

- **Backend**: Python 3.12+ / Flask
- **AI & Analytics**: Scikit-Learn (Isolation Forest), Pandas, NumPy, Joblib
- **Database**: SQLite (default for zero-configuration startup), with MySQL support available via config
- **Frontend**: Vanilla HTML5, CSS3 (Glassmorphic dark design system), ES6+ JavaScript, Chart.js (analytics rendering), Font Awesome CDNs

---

## Directory Structure

```
nexusshield_xdr/
├── app.py                   # Main Flask backend server (API & Routing)
├── requirements.txt         # Project package dependencies
├── test_ai.py               # Automated testing script for the AI engine
├── README.md                # System documentation
├── database/
│   ├── connection.py        # Database manager (SQLite default with MySQL fallback)
│   ├── schema.sql           # SQL tables schemas creation script
│   └── seed.py              # Synthetic data generator (100+ customers, historical data, seeding & model training)
├── datasets/
│   └── behavior_data.csv    # Extracted features dataset for training ML model
├── models/
│   └── anomaly_model.joblib  # Trained Isolation Forest model binary
├── ai/
│   ├── __init__.py
│   └── engine.py            # AI Engine (Correlations, Similarity, Drift, Heuristics, XAI, Decisions)
├── templates/
│   └── index.html           # Main Single-Page App (SPA) UI
└── static/
    ├── css/
    │   └── styles.css       # Premium Glassmorphic CSS style rules
    └── js/
        ├── app.js           # Core UI controllers & API fetch handlers
        ├── charts.js        # Chart.js visualization renderer
        └── ai_details.js    # Slide-out AI insights panel & timelines builder
```

---

## Installation & Setup

### 1. Clone the project or navigate to the workspace
```powershell
cd c:\Users\madhu\OneDrive\Desktop\cyber
```

### 2. Install dependencies
```powershell
pip install -r requirements.txt
```
*(If compilation fails due to missing C++ compilers for Pandas/Numpy, run `pip install flask pandas numpy scikit-learn joblib` to retrieve pre-compiled wheels).*

### 3. Initialize the database & train the AI model
The database initialization, table seeding (105 customer records, 1000+ login logs/transactions), and Scikit-Learn Isolation Forest training are bundled in a single seed command:
```powershell
python database/seed.py
```
This generates:
- `nexusshield.db` (SQLite file containing all relational data)
- `models/anomaly_model.joblib` (Trained Isolation Forest model file)

### 4. Run automated tests
Verify the AI Engine correctly classifies telemetry profiles:
```powershell
python test_ai.py
```

### 5. Launch the Flask application
Start the local SecOps dashboard server:
```powershell
python app.py
```
Open your browser and navigate to: **`http://127.0.0.1:5000`**

---

## SOC Features Guide

### 1. Executive SOC Dashboard
Check active KPIs (Total Customers, Active Users, Transactions, Fraud Alerts, Quantum Threat counters, Threat Intelligence Score) and view the scrolling Live Threat Feed.

### 2. Threat Simulation Panel
Test how the AI Engine handles attacks in real-time by clicking one of the buttons in the simulator card:
- **Impossible Travel**: Simulates a login from NY and then Tokyo 5 minutes later, accompanied by a transaction. Flags "Impossible Travel" threat, blocks transaction, and updates the timeline.
- **Brute Force Login**: Triggers 5 failed logins followed by a successful access. Initiates an automated account freeze.
- **Credential Stuffing**: Triggers failed logins from a shared IP across multiple distinct accounts. Block IP address.
- **Large Transaction Fraud**: Initiates a wire transfer representing 15x the customer's average history. Puts the transfer on Hold.
- **HNDL Quantum Attack**: Simulates a critical quantum "Harvest Now Decrypt Later" exfiltration on central databases.

*When a simulation starts, the dashboard updates immediately, notifications pop up as toasts, and the AI Insights drawer slides open.*

### 3. Explainable AI Drawer (XAI)
Click **Inspect** on any alert in the table to slide out the AI Insights drawer. This panel displays:
- **Radial Risk Score Gauge** (Safe, Medium, High Risk classification)
- **Mathematical Metrics** (Behavior Similarity Index, Drift Index, Confidence Score)
- **Automated Recommendation** from the Decision Engine
- **Explainable AI reason tree** listing specific behavioral discrepancies
- **Correlated Event Timeline** visual flowchart tracing the security breach sequence from initial login to final block

### 4. Quantum Shield Tab
Monitor exfiltration indicators like database ledger dumps, SHA-1 legacy certificate handshakes, and cryptographic key harvest anomalies. Explores Target Post-Quantum Cryptography (PQC) recommendations like upgrading to **ML-KEM (Kyber-1024)**.

### 5. Analytics Tab
Visualize interactive statistics:
- Daily transactions volumes (Line)
- Threat pattern distributions (Horizontal Bar)
- System mitigation performance (Stacked Line)
- Browser, location, and device usage footprints (Pie/Doughnut)

### 6. Admin Panel
- Review customer profiles, average balances, and baseline parameters.
- Trigger database re-seeding and AI retraining on-the-fly.
- Download a structured executive Threat Intelligence JSON report.
