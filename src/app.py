from pathlib import Path
from datetime import timedelta
import hmac
import json
import os
import re
import secrets

from flask import (
    Flask,
    jsonify,
    render_template,
    redirect,
    request,
    session,
    send_file,
    url_for
)
import mysql.connector
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash

from database.auth import (
    create_user,
    ensure_users_table,
    get_user_by_email
)
from database.scan_runs import (
    get_latest_duplicate_pairs_for_user,
    save_scan_run,
    update_duplicate_review,
)
from database.db import (
    get_all_findings,
    get_correlations,
    clear_pipeline_results
)

from src.pipeline import run_pipeline


PUBLIC_ENDPOINTS = {"home", "dashboard", "sign_in", "sign_up", "static"}
JSON_ENDPOINTS = {
    "findings",
    "duplicates",
    "review_duplicate",
    "correlations",
    "pipeline_summary",
    "clear_results",
    "upload_files",
    "run_pipeline_api",
    "download_report",
    "attack_graph.attack_graph_data",
    "attack_graph.attack_graph_runs"
}


BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_DIR = BASE_DIR / "input"
REPORTS_DIR = BASE_DIR / "reports"

INPUT_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

REPORT_FILE = REPORTS_DIR / "security_report.json"

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates")
)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def valid_csrf_token():
    expected = session.get("_csrf_token")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")

    return (
        isinstance(expected, str)
        and isinstance(submitted, str)
        and hmac.compare_digest(expected, submitted)
    )


def render_login(error_message=None, auth_mode="signin", status=200):
    return render_template(
        "login.html",
        error_message=error_message,
        auth_mode=auth_mode
    ), status


@app.context_processor
def inject_csrf_token():
    return {"csrf_token_value": csrf_token()}


@app.before_request
def require_authentication():
    endpoint = request.endpoint

    if endpoint is None:
        return None

    if endpoint in PUBLIC_ENDPOINTS:
        if (
            endpoint in {"home", "dashboard"}
            and session.get("user_id") is not None
        ):
            return redirect(url_for("dashboard_view"))

        if (
            request.method == "POST"
            and endpoint in {"sign_in", "sign_up"}
            and not valid_csrf_token()
        ):
            auth_mode = "signup" if endpoint == "sign_up" else "signin"
            return render_login(
                "Your session expired. Refresh the page and try again.",
                auth_mode,
                400
            )
        return None

    if session.get("user_id") is None:
        if endpoint in JSON_ENDPOINTS:
            return jsonify({
                "status": "error",
                "message": "Authentication required."
            }), 401
        return redirect(url_for("dashboard"))

    if request.method == "POST" and not valid_csrf_token():
        return jsonify({
            "status": "error",
            "message": "Invalid or expired CSRF token."
        }), 400

    return None


# ============================================================
# ATTACK SURFACE GRAPH
# The graph reads a user's saved pipeline-run snapshots and can
# filter findings to an individual scanner report.
# ============================================================

from src.attack_graph import attack_graph_bp
app.register_blueprint(attack_graph_bp)


# ============================================================
# HOME AND DASHBOARD
# ============================================================

@app.route("/")
def home():
    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    return render_template("login.html")


@app.route("/dashboard/view")
def dashboard_view():
    return render_template("dashboard.html")


@app.route("/auth/sign-up", methods=["POST"])
def sign_up():
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    password_confirmation = request.form.get("password_confirmation") or ""

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 254:
        return render_login("Enter a valid email address.", "signup", 400)

    if len(password) < 8 or len(password) > 256:
        return render_login(
            "Password must be between 8 and 256 characters.",
            "signup",
            400
        )

    if password != password_confirmation:
        return render_login("Passwords do not match.", "signup", 400)

    try:
        ensure_users_table()
        user_id = create_user(email, generate_password_hash(password))
    except mysql.connector.IntegrityError:
        return render_login(
            "An account with that email already exists.",
            "signup",
            409
        )
    except mysql.connector.Error:
        app.logger.exception("Unable to create account")
        return render_login(
            "Account storage is unavailable. Check that MySQL is running and configured.",
            "signup",
            503
        )

    session.clear()
    session["user_id"] = user_id
    session["user_email"] = email
    session.permanent = True
    return redirect(url_for("dashboard_view"))


@app.route("/auth/sign-in", methods=["POST"])
def sign_in():
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""

    if len(email) > 254 or not email or not password or len(password) > 256:
        return render_login("Invalid email or password.", "signin", 401)

    try:
        ensure_users_table()
        user = get_user_by_email(email)
    except mysql.connector.Error:
        app.logger.exception("Unable to access account storage")
        return render_login(
            "Account storage is unavailable. Check that MySQL is running and configured.",
            "signin",
            503
        )

    if user is None or not check_password_hash(user["password_hash"], password):
        return render_login("Invalid email or password.", "signin", 401)

    session.clear()
    session["user_id"] = user["id"]
    session["user_email"] = user["email"]
    session.permanent = True
    return redirect(url_for("dashboard_view"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("dashboard"))


# ============================================================
# DASHBOARD DATA
# ============================================================

@app.route("/findings")
def findings():
    return jsonify(get_all_findings())


@app.route("/duplicates")
def duplicates():
    return jsonify(get_latest_duplicate_pairs_for_user(session["user_id"]))


@app.route("/duplicates/review", methods=["POST"])
def review_duplicate():
    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "status": "error",
            "message": "A JSON review request is required."
        }), 400

    scan_run_id = payload.get("scan_run_id")
    finding1_id = payload.get("finding1_id")
    finding2_id = payload.get("finding2_id")
    review_status = payload.get("review_status")

    if (
        not isinstance(scan_run_id, int)
        or isinstance(scan_run_id, bool)
        or scan_run_id <= 0
        or not isinstance(finding1_id, str)
        or not finding1_id.strip()
        or not isinstance(finding2_id, str)
        or not finding2_id.strip()
        or review_status not in {
            "pending",
            "confirmed_duplicate",
            "not_duplicate"
        }
    ):
        return jsonify({
            "status": "error",
            "message": "The duplicate review details are invalid."
        }), 400

    updated = update_duplicate_review(
        scan_run_id,
        session["user_id"],
        finding1_id,
        finding2_id,
        review_status
    )

    if not updated:
        return jsonify({
            "status": "error",
            "message": "That duplicate candidate was not found in your scan."
        }), 404

    return jsonify({
        "status": "success",
        "review_status": review_status
    })


@app.route("/correlations")
def correlations():
    return jsonify(get_correlations())


@app.route("/pipeline-summary")
def pipeline_summary():

    if not REPORT_FILE.exists():
        return jsonify({
            "status": "no_report",
            "summary": {
                "original_findings": 0,
                "duplicate_matches": 0,
                "consolidated_findings": 0,
                "correlations": 0
            }
        })

    try:
        with open(REPORT_FILE, "r", encoding="utf-8") as file:
            report = json.load(file)

        return jsonify({
            "status": "success",
            "metadata": report.get("metadata", {}),
            "summary": report.get("summary", {})
        })

    except (json.JSONDecodeError, OSError) as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ============================================================
# CLEAR ALL PREVIOUS RESULTS AND INPUT FILES
# ============================================================

@app.route("/clear-results", methods=["POST"])
def clear_results():

    try:
        # 1. Clear previous database results
        clear_pipeline_results()

        # 2. Delete uploaded Nmap, Nuclei and Semgrep files
        input_files = [
            "nmap_results.json",
            "nmap_results.xml",
            "nuclei_results.json",
            "nuclei_results.jsonl",
            "semgrep_results.json"
        ]

        for filename in input_files:
            file_path = INPUT_DIR / filename

            if file_path.exists():
                file_path.unlink()

        # 3. Remove previous JSON report
        if REPORT_FILE.exists():
            REPORT_FILE.unlink()

        return jsonify({
            "status": "success",
            "message": "All previous results and uploaded input files cleared successfully."
        })

    except Exception as error:
        app.logger.exception("Failed to clear results")

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ============================================================
# UPLOAD SECURITY REPORTS
# ============================================================

@app.route("/upload-files", methods=["POST"])
def upload_files():

    try:
        uploaded_files = {
            "nmap": request.files.get("nmap_file"),
            "nuclei": request.files.get("nuclei_file"),
            "semgrep": request.files.get("semgrep_file")
        }

        allowed_formats = {
            "nmap": [".json", ".xml"],
            "nuclei": [".json", ".jsonl"],
            "semgrep": [".json"]
        }

        uploaded_count = 0

        for tool_name, uploaded_file in uploaded_files.items():

            if uploaded_file is None or not uploaded_file.filename:
                continue

            original_name = secure_filename(
                uploaded_file.filename
            )

            file_extension = Path(original_name).suffix.lower()

            if file_extension not in allowed_formats[tool_name]:
                return jsonify({
                    "status": "error",
                    "message": (
                        f"Unsupported {tool_name} format. "
                        f"Allowed formats: "
                        f"{', '.join(allowed_formats[tool_name])}"
                    )
                }), 400

            if tool_name == "nmap":
                destination = INPUT_DIR / f"nmap_results{file_extension}"
                other_extension = ".json" if file_extension == ".xml" else ".xml"
                old_file = INPUT_DIR / f"nmap_results{other_extension}"

            elif tool_name == "nuclei":
                destination = INPUT_DIR / f"nuclei_results{file_extension}"
                other_extension = ".jsonl" if file_extension == ".json" else ".json"
                old_file = INPUT_DIR / f"nuclei_results{other_extension}"

            else:
                destination = INPUT_DIR / "semgrep_results.json"
                old_file = None

            if old_file and old_file.exists():
                old_file.unlink()

            uploaded_file.save(destination)
            uploaded_count += 1

        if uploaded_count == 0:
            return jsonify({
                "status": "error",
                "message": "Please select at least one report file."
            }), 400

        return jsonify({
            "status": "success",
            "message": f"{uploaded_count} report file(s) uploaded successfully.",
            "uploaded_count": uploaded_count
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ============================================================
# RUN SECURITY PIPELINE
# ============================================================

@app.route("/run-pipeline", methods=["GET", "POST"])
def run_pipeline_api():

    try:
        nmap_xml = INPUT_DIR / "nmap_results.xml"
        nmap_json = INPUT_DIR / "nmap_results.json"

        nuclei_json = INPUT_DIR / "nuclei_results.json"
        nuclei_jsonl = INPUT_DIR / "nuclei_results.jsonl"

        semgrep_path = INPUT_DIR / "semgrep_results.json"

        nmap_file = nmap_xml if nmap_xml.exists() else (
            nmap_json if nmap_json.exists() else None
        )

        nuclei_file = nuclei_jsonl if nuclei_jsonl.exists() else (
            nuclei_json if nuclei_json.exists() else None
        )

        semgrep_file = semgrep_path if semgrep_path.exists() else None

        # The current multi_loader expects all three input files.
        missing_tools = []

        if nmap_file is None:
            missing_tools.append("Nmap")

        if nuclei_file is None:
            missing_tools.append("Nuclei")

        if semgrep_file is None:
            missing_tools.append("Semgrep")

        if missing_tools:
            return jsonify({
                "status": "error",
                "message": (
                    "Please upload reports for all three tools before "
                    "running the multi-tool pipeline. Missing: "
                    + ", ".join(missing_tools)
                )
            }), 400

        result = run_pipeline(
            (
                str(nmap_file),
                str(nuclei_file),
                str(semgrep_file)
            ),
            "multi"
        )
        scan_run_id = save_scan_run(session["user_id"], result)

        return jsonify({
            "status": "success",
            "message": (
                "Security finding pipeline executed successfully. "
                f"Saved as scan run #{scan_run_id}."
            ),
            "scan_run_id": scan_run_id,
            "original_count": result["original_count"],
            "duplicate_count": len(result["duplicate_pairs"]),
            "merged_count": len(result["merged_findings"]),
            "correlation_count": len(result["correlations"])
        })

    except Exception as error:
        app.logger.exception("Pipeline execution failed")

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ============================================================
# DOWNLOAD JSON REPORT
# ============================================================

@app.route("/download-report")
def download_report():

    if not REPORT_FILE.exists():
        return jsonify({
            "status": "error",
            "message": "Security report not found. Run the pipeline first."
        }), 404

    return send_file(
        REPORT_FILE,
        as_attachment=True,
        download_name="security_report.json",
        mimetype="application/json"
    )


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "status": "error",
        "message": "Upload too large. Maximum allowed size is 50 MB."
    }), 413


# ============================================================
# START APPLICATION
# ============================================================

if __name__ == "__main__":
    app.run(debug=True)