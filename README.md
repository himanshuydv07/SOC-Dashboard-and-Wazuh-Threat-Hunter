# 🛡️ Wazuh Threat Hunter – Phase 2

### Security Monitoring, Threat Detection & SOAR with Human-in-the-Loop Response

Wazuh Threat Hunter is a security monitoring and response platform built around **Wazuh SIEM** and **Security Orchestration, Automation and Response (SOAR)**. It provides centralized security alert monitoring, severity-based prioritization, MITRE ATT&CK mapping, NIST Cybersecurity Framework visibility, automated email notifications, and administrator-approved response actions.

The project extends traditional security monitoring by connecting threat detection with an approval-based response workflow.

---

## 📌 Project Overview

Security teams often receive large volumes of alerts from monitoring systems. Identifying critical events, notifying administrators, and coordinating appropriate responses can become time-consuming.

Wazuh Threat Hunter addresses this challenge by integrating security monitoring with automated notification and response orchestration.

The system collects alerts from Wazuh, processes and categorizes them, and generates response requests for qualifying security events. Administrators receive email notifications and can review and approve proposed actions through the dashboard.

## ✨ Key Features

- **Live Security Monitoring:** Retrieves security alerts from the Wazuh Indexer.
- **Alert Severity Analysis:** Categorizes alerts based on severity levels.
- **MITRE ATT&CK Mapping:** Associates security activity with relevant adversary tactics and techniques.
- **NIST CSF Mapping:** Organizes security activities across Identify, Protect, Detect, Respond, and Recover.
- **SOAR Automation:** Initiates response workflows based on configurable alert thresholds.
- **Email Notifications:** Sends security notifications through n8n with optional SMTP fallback.
- **Human-in-the-Loop Approval:** Allows administrators to review and approve or reject response requests.
- **IP Blocking and Unblocking:** Supports simulated and platform-specific firewall response actions.
- **Audit Logging:** Maintains response history and timing information using SQLite.
- **Dashboard:** Provides a centralized view of alerts, approvals, blocked IPs, and response activity.

## 🏗️ System Architecture

```text
              SECURITY EVENTS
                     |
                     v
              WAZUH MANAGER
                     |
                     v
              WAZUH INDEXER
                     |
                     v
          ALERT INGESTION & ANALYSIS
                     |
          +----------+----------+
          |                     |
          v                     v
     Severity Analysis    Threat Mapping
          |                MITRE ATT&CK
          |                NIST CSF
          +----------+----------+
                     |
                     v
                SOAR ENGINE
                     |
          +----------+----------+
          |                     |
          v                     v
     n8n Notification      SQLite Database
          |
          v
      EMAIL ALERT
          |
          v
   ADMINISTRATOR REVIEW
          |
          v
     APPROVAL REQUIRED
          |
          v
     FIREWALL RESPONSE
          |
          v
    AUDIT & STATUS UPDATE
```

## 🧰 Technology Stack

| Component | Technologies |
|---|---|
| Security Monitoring | Wazuh SIEM |
| Backend | Python, Flask |
| Alert Processing | Python |
| Security Frameworks | MITRE ATT&CK, NIST CSF |
| Workflow Automation | n8n |
| Notifications | n8n, SMTP |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Infrastructure | Docker, Docker Compose |
| Version Control | Git, GitHub |

## 🔄 SOAR Workflow

The response workflow follows these stages:

1. **Alert Collection:** Security alerts are retrieved from the Wazuh Indexer.
2. **Alert Evaluation:** The application evaluates alert severity and configured response policies.
3. **Response Request:** Qualifying alerts generate pending response requests.
4. **Notification:** n8n triggers an email notification to the configured administrator.
5. **Human Approval:** The administrator reviews the request through the dashboard or supported approval page.
6. **Response Execution:** An approved request is processed by the firewall response module.
7. **Audit Logging:** The application records the response status and associated timing information.

This workflow ensures that security response actions remain subject to administrator oversight.

## 📂 Project Structure

```text
wazuh-threat-hunter-phase2/
│
├── app.py
├── alert_sources.py
├── wazuh_threat_hunter.py
├── soar_engine.py
├── soar_store.py
├── firewall.py
├── notifier.py
├── mitre_mapper.py
│
├── check_wazuh.py
├── check_soar.py
│
├── templates/
│   └── dashboard.html
│
├── n8n/
│   └── workflow configuration
│
├── tests/
│   └── automated tests
│
├── wazuh-stack/
│   └── Wazuh deployment configuration
│
├── docs/
├── screenshots/
├── requirements.txt
├── Dockerfile
├── .gitignore
├── start_live.bat
├── start_live.sh
├── start_n8n.bat
├── start_n8n.sh
├── start_wazuh_stack.bat
├── start_wazuh_stack.sh
├── SETUP_GUIDE_PHASE2.md
└── README_PHASE2.md
```

## ⚙️ Prerequisites

Before running the project, ensure the following are installed:

- Python 3.10 or later (use the version supported by your dependencies).
- Docker Desktop.
- Git.
- Wazuh deployment configured and accessible.
- n8n workflow configured and active.
- Gmail App Password or another supported SMTP configuration if using email notifications.

## 🚀 Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/wazuh-threat-hunter-phase2.git
cd wazuh-threat-hunter-phase2
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure environment variables

Create a local `.env` file using the configuration required by the project.

Configure the required Wazuh API and Indexer credentials, administrator authentication, notification settings, and n8n webhook details.

**Important:** Never commit your `.env` file, passwords, API credentials, email app passwords, or private keys to GitHub.

### 5. Start Wazuh infrastructure

If you are setting up a fresh environment, use the provided deployment scripts and follow the setup guide:

**Windows:**

```powershell
.\start_wazuh_stack.bat
```

### 6. Start n8n

```powershell
.\start_n8n.bat
```

Import and activate the provided n8n workflow, and configure the required email credentials.

### 7. Run pre-flight checks

Verify the Wazuh connection:

```bash
python check_wazuh.py
```

Verify the SOAR configuration:

```bash
python check_soar.py
```

Both checks should complete successfully before starting the application.

### 8. Launch the application

**Windows:**

```powershell
.\start_live.bat
```

**Linux/macOS:**

```bash
./start_live.sh
```

Open the dashboard:

```text
http://127.0.0.1:8080
```

> Follow `SETUP_GUIDE_PHASE2.md` for detailed environment-specific configuration and setup instructions.

## 🧪 Testing & Validation

The project includes automated tests and pre-flight validation scripts.

| Test | Purpose |
|---|---|
| `check_wazuh.py` | Verifies Wazuh API, agents, Indexer, and alert connectivity. |
| `check_soar.py` | Checks administrator configuration, database, notifications, and n8n integration. |
| `tests/` | Contains automated tests for project functionality. |
| Test Alert Injection | Validates alert processing and approval generation. |
| Email Notification | Verifies n8n-based notification delivery. |
| Approval Workflow | Validates administrator-approved response handling. |
| Firewall Simulation | Validates response processing without applying real firewall changes. |

Run the automated tests using:

```bash
python -m pytest tests/
```

## 🔐 Security Considerations

- Sensitive credentials are maintained in local environment configuration.
- `.env` and `.venv/` are excluded through `.gitignore`.
- Administrator approval is required for supported response actions.
- IP response handling includes validation.
- Firewall simulation mode is recommended for demonstrations and testing.
- Real firewall operations require appropriate permissions and additional security review.

**Note:** Simulation mode records the response workflow without creating actual operating-system firewall rules.

## 📊 Current Implementation & Scope

Phase 2 Review 1 focuses on:

- Wazuh alert integration.
- Severity-based response triggering.
- MITRE ATT&CK and NIST CSF visibility.
- n8n email notification integration.
- Human approval workflow.
- Firewall response simulation and audit logging.
- Dashboard monitoring and response summaries.

The README and implementation should be updated as additional phases are completed.

## 🔮 Future Enhancements

Planned enhancements include:

- PDF-based forensic incident reporting.
- Machine-learning-based IP risk scoring.
- Software composition analysis and CVE visibility.
- Threat intelligence integration.
- Additional authentication and HTTPS hardening.
- Expanded security testing and deployment improvements.

## 👥 Project Team

**Institution:** VIT Bhopal University

**Project:** Wazuh Threat Hunter – Phase 2

**Team Members:**
- Himanshu Yadav
- Bhakti Chopra
- Muskaan Khatoon
- Gattrey Pandey
- Raj Rajput

**Supervisor:** Dr. Atul Onkarrao Thakare

---

## 📜 License

This project is intended for academic and educational purposes. Refer to the repository's `LICENSE` file for applicable licensing terms.

---

**Built as an academic cybersecurity project exploring SIEM integration, security automation, and human-approved incident response.**