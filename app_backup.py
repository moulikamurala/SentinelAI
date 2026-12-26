import threading
import uuid
from flask import jsonify
import os
import csv
import io
import sqlite3
import random

from datetime import datetime
from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

from ai_agent import investigate_security_event
from agent_orchestrator import SentinelOrchestrator


app = Flask(__name__)
# Store Gemini background tasks
gemini_tasks = {}
latest_mitre_threats = []


DATABASE = "sentinel.db"

UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"csv"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# 1. Initialize Database
def init_db():

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            failed_attempts INTEGER,
            unknown_device INTEGER,
            unusual_location INTEGER,
            risk_score INTEGER,
            risk_level TEXT,
            evidence TEXT,
            action TEXT,
            created_at TEXT
        )
    """)

    cursor.execute("PRAGMA table_info(investigations)")
    columns = [row[1] for row in cursor.fetchall()]

    if "ai_analysis" not in columns:
        cursor.execute("""
            ALTER TABLE investigations
            ADD COLUMN ai_analysis TEXT
        """)

    conn.commit()
    conn.close()


# 2. Check CSV File
def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


# 3. Existing Agent Workflow
def run_agent_workflow(score, level, evidence, action):

    workflow = [
        {
            "agent": "Log Monitoring Agent",
            "status": "Completed",
            "description": "Security activity logs monitored."
        },
        {
            "agent": "Threat Detection Agent",
            "status": "Completed",
            "description": "Suspicious activities identified."
        },
        {
            "agent": "Evidence Collection Agent",
            "status": "Completed",
            "description": str(evidence)
        },
        {
            "agent": "Risk Analysis Agent",
            "status": "Completed",
            "description": f"Risk score: {score}/100. Risk level: {level}"
        },
        {
            "agent": "Response Agent",
            "status": "Completed",
            "description": str(action)
        }
    ]

    return workflow


# 4. Analyze Login Activity
def investigate_login(
    username,
    failed_attempts,
    unknown_device,
    unusual_location
):

    risk_score = 0
    evidence = []
    calculation = []

    if failed_attempts >= 5:

        risk_score += 40
        evidence.append(
            "Multiple failed login attempts detected (+40)"
        )
        calculation.append(40)

    if unknown_device:

        risk_score += 25
        evidence.append(
            "Login attempted from an unknown device (+25)"
        )
        calculation.append(25)

    if unusual_location:

        risk_score += 25
        evidence.append(
            "Unusual login location detected (+25)"
        )
        calculation.append(25)

    if risk_score >= 60:

        risk_level = "HIGH"
        action = "Human verification and investigation required"

    elif risk_score >= 30:

        risk_level = "MEDIUM"
        action = "Monitor this login activity"

    else:

        risk_level = "LOW"
        action = "Login activity appears normal"

    return {
        "username": username,
        "score": risk_score,
        "level": risk_level,
        "evidence": evidence,
        "calculation": (
            " + ".join(map(str, calculation))
            + " = "
            + str(risk_score)
        ),
        "action": action
    }


# 5. Get Investigation History
def get_history():

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM investigations
        ORDER BY id DESC
    """)

    records = cursor.fetchall()

    conn.close()

    return records


# 6. Dashboard Statistics
def get_stats():

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            COUNT(*),

            SUM(CASE
                WHEN risk_level IN ('HIGH', 'MEDIUM')
                THEN 1 ELSE 0 END),

            SUM(CASE
                WHEN risk_level = 'MEDIUM'
                THEN 1 ELSE 0 END),

            SUM(CASE
                WHEN risk_level = 'HIGH'
                THEN 1 ELSE 0 END),

            SUM(CASE
                WHEN risk_level = 'LOW'
                THEN 1 ELSE 0 END)

        FROM investigations
    """)

    data = cursor.fetchone()

    conn.close()

    return {
        "total": data[0] or 0,
        "suspicious": data[1] or 0,
        "medium": data[2] or 0,
        "high": data[3] or 0,
        "low": data[4] or 0
    }


# 7. Latest Threat Level
def get_latest_threat_level():

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()

    cursor.execute("""
        SELECT risk_level
        FROM investigations
        ORDER BY id DESC
        LIMIT 1
    """)

    latest = cursor.fetchone()

    conn.close()

    if latest:
        return latest["risk_level"]

    return "LOW"


# 8. Security Recommendations
def get_security_recommendations(level):

    if level == "HIGH":

        return [
            "Immediately verify suspicious login.",
            "Review unfamiliar device activity.",
            "Enable Multi-Factor Authentication."
        ]

    elif level == "MEDIUM":

        return [
            "Monitor login activity.",
            "Verify unfamiliar device.",
            "Review unusual location."
        ]

    else:

        return [
            "Continue normal monitoring.",
            "Maintain strong passwords.",
            "Keep MFA enabled."
        ]


# 9. Main Dashboard
@app.route("/")
def home():

    threat_level = get_latest_threat_level()

    return render_template(
        "index.html",
        history=get_history(),
        stats=get_stats(),
        threat_level=threat_level,
        recommendations=get_security_recommendations(
            threat_level
        ),
        mitre_threats=latest_mitre_threats,
        csv_result=None
    )


# 10. Manual Login Investigation
@app.route("/investigate", methods=["POST"])
def investigate():

    username = request.form.get(
        "username", ""
    ).strip()

    failed_attempts = request.form.get(
        "failed_attempts", "0"
    )

    if not username:
        return "Please enter a username.", 400

    try:

        failed_attempts = int(failed_attempts)

        if failed_attempts < 0:
            raise ValueError

    except ValueError:

        return "Enter a valid non-negative number.", 400

    unknown_device = (
        request.form.get("unknown_device") == "yes"
    )

    unusual_location = (
        request.form.get("unusual_location") == "yes"
    )

    result = investigate_login(
        username,
        failed_attempts,
        unknown_device,
        unusual_location
    )

    # Gemini AI Investigation
    ai_event = {
        "username": username,
        "failed_attempts": failed_attempts,
        "unknown_device": unknown_device,
        "unusual_location": unusual_location,
        "risk_score": result["score"],
        "risk_level": result["level"],
        "evidence": result["evidence"],
        "calculation": result["calculation"]
    }

    result["ai_analysis"] = investigate_security_event(
        ai_event
    )

    workflow = run_agent_workflow(
        result["score"],
        result["level"],
        result["evidence"],
        result["action"]
    )

    result["workflow"] = workflow

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO investigations
        (
            username,
            failed_attempts,
            unknown_device,
            unusual_location,
            risk_score,
            risk_level,
            evidence,
            action,
            ai_analysis,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        username,
        failed_attempts,
        int(unknown_device),
        int(unusual_location),
        result["score"],
        result["level"],
        "; ".join(result["evidence"]),
        result["action"],
        result["ai_analysis"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()

    threat_level = get_latest_threat_level()

    return render_template(
        "index.html",
        result=result,
        history=get_history(),
        stats=get_stats(),
        threat_level=threat_level,
        recommendations=get_security_recommendations(
            threat_level
        ),
        csv_result=None
    )


# 11. CSV Upload and Five-Agent Analysis
@app.route("/upload-logs", methods=["POST"])
def upload_logs():

    if "log_file" not in request.files:
        return "No file selected.", 400

    file = request.files["log_file"]

    if file.filename == "":
        return "Please select a CSV file.", 400

    if not allowed_file(file.filename):
        return "Invalid file. Please upload a CSV file.", 400

    filename = secure_filename(file.filename)

    filepath = os.path.join(UPLOAD_FOLDER, filename)

    file.save(filepath)

    # Run Five-Agent Workflow
    orchestrator = SentinelOrchestrator()

    csv_result = orchestrator.run_workflow(filepath)
        # Store MITRE ATT&CK threat information
    global latest_mitre_threats

    if csv_result.get("status") == "success":

        latest_mitre_threats = (
            csv_result["threat_detection"].get("threats", [])
        )

    else:

        latest_mitre_threats = []

    # Start Gemini in background
    if csv_result.get("status") == "success":

        ai_event = {
            "source": "Uploaded CSV security logs",
            "total_logs": csv_result["log_monitoring"]["total_logs"],
            "failed_logins": len(
                csv_result["log_monitoring"]["failed_logins"]
            ),
            "successful_logins": len(
                csv_result["log_monitoring"]["successful_logins"]
            ),
            "threat_count": csv_result["threat_detection"]["threat_count"],
            "threat_details": csv_result["threat_detection"]["threats"],
            "risk_score": csv_result["risk_analysis"]["risk_score"],
            "risk_level": csv_result["risk_analysis"]["risk_level"],
            "risk_explanation": csv_result["risk_analysis"]["explanation"],
            "recommended_actions": csv_result["response"]["recommended_actions"],
            "human_approval_required": True
        }

        task_id = uuid.uuid4().hex

        gemini_tasks[task_id] = {
            "status": "running",
            "result": None
        }

        def run_gemini_analysis():

            try:
                analysis = investigate_security_event(ai_event)

                gemini_tasks[task_id] = {
                    "status": "completed",
                    "result": analysis
                }

            except Exception as error:

                gemini_tasks[task_id] = {
                    "status": "error",
                    "result": str(error)
                }

        thread = threading.Thread(
            target=run_gemini_analysis,
            daemon=True
        )

        thread.start()

        csv_result["ai_analysis"] = None

    else:

        task_id = None

        csv_result["ai_analysis"] = (
            "Gemini analysis skipped because the agent workflow failed."
        )

    return render_template(
        "upload_result.html",
        result=csv_result,
        gemini_task_id=task_id
    )
@app.route("/gemini-status/<task_id>")
def gemini_status(task_id):

    task = gemini_tasks.get(task_id)

    if task is None:
        return jsonify({
            "status": "error",
            "result": "Gemini task not found."
        }), 404

    return jsonify(task)


# 12. Download Investigation Report
@app.route("/download-report")
def download_report():

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            username,
            failed_attempts,
            unknown_device,
            unusual_location,
            risk_score,
            risk_level,
            evidence,
            action,
            created_at

        FROM investigations
        ORDER BY id DESC
    """)

    records = cursor.fetchall()

    conn.close()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Username",
        "Failed Attempts",
        "Unknown Device",
        "Unusual Location",
        "Risk Score",
        "Risk Level",
        "Evidence",
        "Recommended Action",
        "Date"
    ])

    writer.writerows(records)

    report = io.BytesIO()

    report.write(
        output.getvalue().encode("utf-8-sig")
    )

    report.seek(0)

    return send_file(
        report,
        mimetype="text/csv",
        as_attachment=True,
        download_name="Sentinel_AI_Investigation_Report.csv"
    )


# 13. Investigation Details
@app.route("/investigation/<int:investigation_id>")
def view_investigation(investigation_id):

    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row

    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM investigations WHERE id = ?",
        (investigation_id,)
    )

    investigation = cursor.fetchone()

    conn.close()

    if investigation is None:
        return "Investigation record not found.", 404

    return render_template(
        "details.html",
        investigation=investigation
    )


# 14. Safe Attack Simulation
@app.route("/simulate-attack", methods=["POST"])
def simulate_attack():

    usernames = [
        "test_user01",
        "admin_test",
        "employee_demo",
        "guest_test"
    ]

    username = random.choice(usernames)

    failed_attempts = random.choice([
        2, 5, 7, 10
    ])

    unknown_device = random.choice([
        True, False
    ])

    unusual_location = random.choice([
        True, False
    ])

    result = investigate_login(
        username,
        failed_attempts,
        unknown_device,
        unusual_location
    )

    # Gemini AI Investigation
    ai_event = {
        "username": username,
        "failed_attempts": failed_attempts,
        "unknown_device": unknown_device,
        "unusual_location": unusual_location,
        "risk_score": result["score"],
        "risk_level": result["level"],
        "evidence": result["evidence"],
        "calculation": result["calculation"]
    }

    result["ai_analysis"] = investigate_security_event(
        ai_event
    )

    workflow = run_agent_workflow(
        result["score"],
        result["level"],
        result["evidence"],
        result["action"]
    )

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO investigations
        (
            username,
            failed_attempts,
            unknown_device,
            unusual_location,
            risk_score,
            risk_level,
            evidence,
            action,
            ai_analysis,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        username,
        failed_attempts,
        int(unknown_device),
        int(unusual_location),
        result["score"],
        result["level"],
        "; ".join(result["evidence"]),
        result["action"],
        result["ai_analysis"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()

    result["workflow"] = workflow

    threat_level = get_latest_threat_level()

    return render_template(
        "index.html",
        result=result,
        history=get_history(),
        stats=get_stats(),
        threat_level=threat_level,
        recommendations=get_security_recommendations(
            threat_level
        ),
        csv_result=None
    )


# 15. Start Flask Application
if __name__ == "__main__":

    init_db()

    app.run(debug=True)
