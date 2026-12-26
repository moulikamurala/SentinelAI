
import threading
import uuid
import os
import csv
import io
import sqlite3
import random
import secrets

from datetime import datetime
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, send_file,
    session, redirect, url_for, jsonify
)
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash

from ai_agent import investigate_security_event
from agent_orchestrator import SentinelOrchestrator


# =========================================================
# 1. LOAD ENVIRONMENT VARIABLES
# =========================================================

load_dotenv()


# =========================================================
# 2. FLASK APPLICATION CONFIGURATION
# =========================================================

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "FLASK_SECRET_KEY is missing. Run 'python setup_login.py' first."
    )

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)


# =========================================================
# 3. GLOBAL LOGIN PROTECTION
# =========================================================

@app.before_request
def require_login():

    allowed_endpoints = [
        "login",
        "signup",
        "static"
    ]

    if request.endpoint in allowed_endpoints:
        return None

    if not session.get("logged_in"):
        session.clear()
        return redirect(url_for("login"))

    return None


# =========================================================
# 4. PREVENT DASHBOARD PAGE CACHING
# =========================================================

@app.after_request
def prevent_dashboard_cache(response):

    response.headers["Cache-Control"] = (
        "no-cache, no-store, must-revalidate"
    )

    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    return response


# =========================================================
# 5. BACKGROUND TASK STORAGE
# =========================================================

gemini_tasks = {}
latest_mitre_threats = []

DATABASE = "sentinel.db"
UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"csv"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# =========================================================
# 6. INITIALIZE DATABASE
# =========================================================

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

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# =========================================================
# 7. CHECK CSV FILE
# =========================================================

def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


# =========================================================
# 8. EXISTING AGENT WORKFLOW
# =========================================================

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


# =========================================================
# 9. ANALYZE LOGIN ACTIVITY
# =========================================================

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


# =========================================================
# 10. GET INVESTIGATION HISTORY
# =========================================================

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


# =========================================================
# 11. DASHBOARD STATISTICS
# =========================================================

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


# =========================================================
# 12. LATEST THREAT LEVEL
# =========================================================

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


# =========================================================
# 13. SECURITY RECOMMENDATIONS
# =========================================================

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


# =========================================================
# 14. LOGIN PROTECTION DECORATOR
# =========================================================

def login_required(view):

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        if not session.get("logged_in"):
            return redirect(url_for("login"))

        return view(*args, **kwargs)

    return wrapped_view


# =========================================================
# 15. LOGIN ROUTE
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("logged_in"):
        return redirect(url_for("home"))

    error = None

    success = (
        request.args.get("registered") == "1"
    )

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        # Check administrator credentials
        stored_username = os.environ.get(
            "ADMIN_USERNAME", ""
        )

        stored_password_hash = os.environ.get(
            "ADMIN_PASSWORD_HASH", ""
        )

        username_matches = (
            bool(stored_username)
            and secrets.compare_digest(
                username,
                stored_username
            )
        )

        password_matches = (
            bool(stored_password_hash)
            and check_password_hash(
                stored_password_hash,
                password
            )
        )

        if username_matches and password_matches:

            session.clear()

            session["logged_in"] = True
            session["username"] = username

            return redirect(url_for("home"))

        # Check registered users
        conn = sqlite3.connect(DATABASE)
        conn.row_factory = sqlite3.Row

        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        )

        user = cursor.fetchone()

        conn.close()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):

            session.clear()

            session["logged_in"] = True
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]

            return redirect(url_for("home"))

        error = "Invalid username or password."

    return render_template(
        "login.html",
        error=error,
        success=success
    )


# =========================================================
# 16. SIGN UP ROUTE
# =========================================================

@app.route("/signup", methods=["POST"])
def signup():

    if session.get("logged_in"):
        return redirect(url_for("home"))

    full_name = request.form.get(
        "full_name", ""
    ).strip()

    email = request.form.get(
        "email", ""
    ).strip().lower()

    username = request.form.get(
        "username", ""
    ).strip()

    password = request.form.get(
        "password", ""
    )

    if not full_name or not email or not username or not password:

        return render_template(
            "login.html",
            error="Please fill in all registration fields.",
            active_panel="signup"
        )

    if len(username) < 3:

        return render_template(
            "login.html",
            error="Username must contain at least 3 characters.",
            active_panel="signup"
        )

    if len(password) < 8:

        return render_template(
            "login.html",
            error="Password must contain at least 8 characters.",
            active_panel="signup"
        )

    password_hash = generate_password_hash(password)

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    try:

        cursor.execute("""
            INSERT INTO users
            (
                full_name,
                email,
                username,
                password_hash,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            full_name,
            email,
            username,
            password_hash,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()

    except sqlite3.IntegrityError:

        conn.close()

        return render_template(
            "login.html",
            error="That username or email is already registered.",
            active_panel="signup"
        )

    conn.close()

    return redirect(
        url_for("login", registered="1")
    )


# =========================================================
# 17. LOGOUT ROUTE
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    response = redirect(url_for("login"))
    response.delete_cookie("session")

    return response


# =========================================================
# 18. MAIN DASHBOARD
# =========================================================

@app.route("/")
@login_required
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


# =========================================================
# 19. MANUAL LOGIN INVESTIGATION
# =========================================================

@app.route("/investigate", methods=["POST"])
@login_required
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


# =========================================================
# 20. CSV UPLOAD AND FIVE-AGENT ANALYSIS
# =========================================================

@app.route("/upload-logs", methods=["POST"])
@login_required
def upload_logs():

    if "log_file" not in request.files:
        return "No file selected.", 400

    file = request.files["log_file"]

    if file.filename == "":
        return "Please select a CSV file.", 400

    if not allowed_file(file.filename):
        return "Invalid file. Please upload a CSV file.", 400

    filename = secure_filename(file.filename)

    filepath = os.path.join(
        UPLOAD_FOLDER,
        filename
    )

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


# =========================================================
# 21. GEMINI STATUS
# =========================================================

@app.route("/gemini-status/<task_id>")
@login_required
def gemini_status(task_id):

    task = gemini_tasks.get(task_id)

    if task is None:

        return jsonify({
            "status": "error",
            "result": "Gemini task not found."
        }), 404

    return jsonify(task)


# =========================================================
# 22. DOWNLOAD INVESTIGATION REPORT
# =========================================================

@app.route("/download-report")
@login_required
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


# =========================================================
# 23. INVESTIGATION DETAILS
# =========================================================

@app.route("/investigation/<int:investigation_id>")
@login_required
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


# =========================================================
# 24. SAFE ATTACK SIMULATION
# =========================================================

@app.route("/simulate-attack", methods=["POST"])
@login_required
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


# =========================================================
# 25. START FLASK APPLICATION
# =========================================================

if __name__ == "__main__":

    init_db()

    app.run(debug=True)
