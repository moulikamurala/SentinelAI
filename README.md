# Sentinel AI – AI-Powered Cybersecurity Operations Center

An intelligent cybersecurity monitoring and investigation platform built using Python and Flask. Sentinel AI helps analyze security logs, identify potential threats, assess risks, and support security investigations through an interactive dashboard.

## Features

- **Security Dashboard:** Centralized security monitoring interface.
- **CSV Log Analysis:** Upload and analyze security log files.
- **AI-Powered Investigation:** Generate AI-assisted security investigation insights.
- **Risk Assessment:** Evaluate security incidents using risk scores and severity levels.
- **Threat Detection:** Identify suspicious activities and potential threats.
- **Evidence Collection:** Organize investigation evidence.
- **Incident Response:** Provide response recommendations.
- **MITRE ATT&CK Mapping:** Display relevant attack technique information.
- **Threat Intelligence:** View threat intelligence insights.
- **Attack Simulation:** Test security monitoring using controlled simulations.
- **Reports:** Generate and download investigation reports.
- **Authentication:** Login and signup functionality.
## Application Dashboard

![Sentinel AI Dashboard](screenshots/dashboard.png.jpeg)

## Technologies Used

- Python
- Flask
- HTML5
- CSS3
- JavaScript
- SQLite
- Google Gemini API
- Chart.js
- Git and GitHub

## Project Structure

```text
SentinelAI/
│
├── app.py
├── agent_orchestrator.py
├── ai_agent.py
├── evidence_collection_agent.py
├── log_monitor_agent.py
├── response_agent.py
├── risk_analysis_agent.py
├── threat_detection_agent.py
│
├── templates/
│   ├── index.html
│   ├── login.html
│   ├── details.html
│   └── upload_result.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
│
├── .gitignore
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/moulikamurala/SentinelAI.git
```

### 2. Navigate to the project folder

```bash
cd SentinelAI
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate
```

### 5. Install dependencies

```bash
pip install flask python-dotenv google-generativeai werkzeug
```

Install any additional packages required by the project.

### 6. Configure environment variables

Create a `.env` file in the project root and configure the required values:

```env
FLASK_SECRET_KEY=your_secret_key
ADMIN_USERNAME=your_admin_username
ADMIN_PASSWORD_HASH=your_password_hash
GEMINI_API_KEY=your_gemini_api_key
```

Never upload your `.env` file or expose API keys publicly.

### 7. Run the application

```bash
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Security Notice

This project is an educational cybersecurity prototype. Use controlled test data and authorized environments when performing security analysis or simulations.

## Future Enhancements

- Advanced threat detection
- Real-time security monitoring
- Enhanced incident correlation
- Cloud-based deployment
- Advanced security analytics

## Author

**M. Moulika**

GitHub: https://github.com/moulikamurala

---

*Sentinel AI – Intelligent Security Monitoring and Investigation Platform.*