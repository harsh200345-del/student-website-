import argparse
import base64
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import unquote

from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    redirect,
    render_template_string,
    request,
    session,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EDUSPHERE_DB_PATH") or os.path.join(BASE_DIR, "students.db")
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")

ALLOWED_ROLES = {"student", "teacher", "admin"}
ALLOWED_COURSES = {"BTech", "MTech", "BBA", "BCA", "BCom", "MBA", "B Pharma"}
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".ppt", ".pptx", ".txt"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB per file
LOGIN_WINDOW_SECONDS = 60
LOGIN_MAX_FAILURES = 5
SESSION_TTL_HOURS = 12


def _load_secret_key():
    env_key = os.environ.get("EDUSPHERE_SECRET_KEY") or os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    # Ensure multi-worker Gunicorn instances share a single persisted key atomically via SQLite
    try:
        db_dir = os.path.dirname(os.path.abspath(DB_PATH))
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.execute("CREATE TABLE IF NOT EXISTS app_settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        generated = secrets.token_hex(32)
        conn.execute("INSERT OR IGNORE INTO app_settings (k, v) VALUES ('secret_key', ?)", (generated,))
        conn.commit()
        row = conn.execute("SELECT v FROM app_settings WHERE k = 'secret_key'").fetchone()
        conn.close()
        if row and row[0]:
            return row[0]
    except Exception:
        pass
    return secrets.token_hex(32)


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = _load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))


# =========================================================
# DATABASE CONNECTION & NON-DESTRUCTIVE MIGRATIONS
# =========================================================

def get_db():
    """Return a SQLite connection with row dictionary access."""
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _add_column_if_missing(conn, table, column, col_def):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def init_db():
    """Create missing tables and apply idempotent migrations without deleting existing data."""
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Legacy tables preserved for backward compatibility
    cur.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            course TEXT NOT NULL,
            year TEXT NOT NULL,
            specialization TEXT NOT NULL,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS teachers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            course TEXT NOT NULL,
            year TEXT NOT NULL,
            specialization TEXT NOT NULL,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Unified RBAC users & server-side sessions
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            course TEXT NOT NULL DEFAULT '',
            year TEXT NOT NULL DEFAULT '',
            specialization TEXT NOT NULL DEFAULT '',
            roll_no TEXT DEFAULT '',
            password TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            csrf_token TEXT NOT NULL,
            is_revoked INTEGER NOT NULL DEFAULT 0,
            expires_at TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rate_key TEXT NOT NULL,
            attempted_at REAL NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS subjects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            semester TEXT NOT NULL,
            code TEXT NOT NULL,
            subject_name TEXT NOT NULL,
            department TEXT NOT NULL,
            subject_type TEXT NOT NULL,
            lecture_link TEXT,
            notes_link TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS uploaded_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            mimetype TEXT NOT NULL,
            data BLOB NOT NULL,
            uploaded_by TEXT DEFAULT '',
            is_private INTEGER NOT NULL DEFAULT 0,
            owner_username TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    _add_column_if_missing(conn, "uploaded_files", "uploaded_by", "TEXT DEFAULT ''")
    _add_column_if_missing(conn, "uploaded_files", "is_private", "INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing(conn, "uploaded_files", "owner_username", "TEXT DEFAULT ''")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS materials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            course TEXT NOT NULL,
            year TEXT NOT NULL DEFAULT 'ALL',
            branch TEXT NOT NULL DEFAULT 'ALL',
            subject_code TEXT DEFAULT '',
            subject_name TEXT NOT NULL,
            unit_name TEXT DEFAULT 'Unit 1',
            material_type TEXT NOT NULL DEFAULT 'pdf',
            file_name TEXT DEFAULT '',
            file_url TEXT DEFAULT '',
            video_url TEXT DEFAULT '',
            uploaded_by TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            course TEXT NOT NULL,
            year TEXT NOT NULL DEFAULT 'ALL',
            subject_name TEXT NOT NULL,
            due_date TEXT NOT NULL,
            file_url TEXT DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS assignment_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assignment_id INTEGER NOT NULL,
            student_id INTEGER NOT NULL,
            student_username TEXT NOT NULL,
            student_name TEXT NOT NULL,
            submission_text TEXT DEFAULT '',
            file_name TEXT DEFAULT '',
            file_url TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Submitted',
            grade TEXT DEFAULT '',
            teacher_feedback TEXT DEFAULT '',
            submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(assignment_id, student_username)
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS attendance_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_username TEXT NOT NULL,
            student_name TEXT NOT NULL,
            course TEXT NOT NULL DEFAULT '',
            year TEXT NOT NULL DEFAULT '',
            subject_name TEXT NOT NULL,
            date_str TEXT NOT NULL,
            status TEXT NOT NULL,
            marked_by TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS notices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            course TEXT NOT NULL DEFAULT 'ALL',
            branch TEXT NOT NULL DEFAULT 'ALL',
            year TEXT NOT NULL DEFAULT 'ALL',
            roll_no TEXT DEFAULT '',
            date_str TEXT NOT NULL,
            file_name TEXT DEFAULT '',
            file_url TEXT DEFAULT '',
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS exams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            exam_type TEXT NOT NULL,
            course TEXT NOT NULL,
            semester TEXT NOT NULL,
            subject TEXT NOT NULL,
            date_str TEXT NOT NULL,
            file_name TEXT DEFAULT '',
            file_url TEXT DEFAULT '',
            description TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS help_tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL,
            student_email TEXT NOT NULL,
            query_type TEXT NOT NULL,
            subject_name TEXT NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            portal_name TEXT NOT NULL,
            student_name TEXT NOT NULL,
            student_id TEXT DEFAULT '',
            course TEXT DEFAULT '',
            year TEXT DEFAULT '',
            branch TEXT DEFAULT '',
            rating TEXT DEFAULT '',
            notes_arrangement TEXT DEFAULT '',
            lec_arrangement TEXT DEFAULT '',
            teacher_content TEXT DEFAULT '',
            comments TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS report_cards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            roll_no TEXT UNIQUE NOT NULL,
            enroll_no TEXT DEFAULT '',
            name TEXT NOT NULL,
            hindi_name TEXT DEFAULT '-',
            father_name TEXT DEFAULT '',
            gender TEXT DEFAULT 'M',
            degree TEXT NOT NULL,
            year TEXT NOT NULL,
            semester TEXT NOT NULL,
            marks_json TEXT NOT NULL DEFAULT '{}',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS course_applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fullname TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            program TEXT NOT NULL,
            branch TEXT NOT NULL,
            qualifications TEXT DEFAULT '',
            statement TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Submitted',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS kv_store (
            store_key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Migration v1: migrate any existing students/teachers rows into unified users table
    applied = {r["version"] for r in cur.execute("SELECT version FROM schema_migrations").fetchall()}
    if 1 not in applied:
        for row in cur.execute("SELECT * FROM students").fetchall():
            cur.execute(
                """
                INSERT OR IGNORE INTO users (fullname, username, email, role, course, year, specialization, roll_no, password)
                VALUES (?, ?, ?, 'student', ?, ?, ?, ?, ?)
                """,
                (
                    row["fullname"] or row["username"],
                    row["username"],
                    row["email"],
                    row["course"],
                    row["year"],
                    row["specialization"],
                    row["username"],
                    row["password"],
                ),
            )
        for row in cur.execute("SELECT * FROM teachers").fetchall():
            cur.execute(
                """
                INSERT OR IGNORE INTO users (fullname, username, email, role, course, year, specialization, roll_no, password)
                VALUES (?, ?, ?, 'teacher', ?, ?, ?, '', ?)
                """,
                (
                    row["fullname"] or row["username"],
                    row["username"],
                    row["email"],
                    row["course"],
                    row["year"],
                    row["specialization"],
                    row["password"],
                ),
            )
        cur.execute(
            "INSERT INTO schema_migrations (version, description) VALUES (1, 'Unified users RBAC table & session store')"
        )

    if 2 not in applied:
        _add_column_if_missing(conn, "users", "section", "TEXT NOT NULL DEFAULT 'A'")
        _add_column_if_missing(conn, "attendance_records", "section", "TEXT NOT NULL DEFAULT 'A'")
        _add_column_if_missing(conn, "notices", "created_by", "TEXT DEFAULT ''")
        _add_column_if_missing(conn, "exams", "created_by", "TEXT DEFAULT ''")
        # Remove any pre-existing duplicate (student_username, date_str) rows keeping newest id
        cur.execute(
            """
            DELETE FROM attendance_records
            WHERE id NOT IN (
                SELECT MAX(id) FROM attendance_records GROUP BY student_username, date_str
            )
            """
        )
        cur.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_att_student_date ON attendance_records(student_username, date_str)"
        )
        cur.execute(
            "INSERT INTO schema_migrations (version, description) VALUES (2, 'Section support, unique daily attendance, and edit metadata')"
        )

    # Optional env-based first admin bootstrap (only if no admin exists & env vars are provided)
    admin_user = (os.environ.get("EDUSPHERE_ADMIN_USERNAME") or "").strip()
    admin_pass = os.environ.get("EDUSPHERE_ADMIN_PASSWORD") or ""
    admin_email = (os.environ.get("EDUSPHERE_ADMIN_EMAIL") or "admin@edusphere.local").strip()
    if admin_user and admin_pass:
        has_admin = cur.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
        if has_admin == 0:
            cur.execute(
                """
                INSERT OR IGNORE INTO users (fullname, username, email, role, course, year, specialization, password, is_active)
                VALUES ('System Administrator', ?, ?, 'admin', 'ALL', 'ALL', 'Administration', ?, 1)
                """,
                (admin_user, admin_email, generate_password_hash(admin_pass)),
            )

    conn.commit()
    seed_defaults(conn)
    conn.close()


def seed_defaults(conn):
    """Populate initial sample notices, exams, and report card only when empty."""
    cur = conn.cursor()
    if cur.execute("SELECT COUNT(*) FROM notices").fetchone()[0] == 0:
        cur.executemany(
            """
            INSERT INTO notices (title, category, course, branch, year, roll_no, date_str, file_name, file_url, content)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "AKTU Odd Semester Examination Schedule",
                    "Academic",
                    "ALL",
                    "ALL",
                    "ALL",
                    "",
                    "2026-08-18",
                    "",
                    "",
                    "All affiliated college students are informed that the end-semester examinations will begin next month.",
                ),
                (
                    "TCS & Infosys Campus Drive for B.Tech CSE/IT",
                    "Placement",
                    "B.Tech",
                    "Computer Science & Engineering (CSE)",
                    "4th Year",
                    "",
                    "2026-08-17",
                    "",
                    "",
                    "Registration open for 4th-year B.Tech CSE and IT students through ERP login.",
                ),
            ],
        )

    if cur.execute("SELECT COUNT(*) FROM exams").fetchone()[0] == 0:
        cur.executemany(
            """
            INSERT INTO exams (title, exam_type, course, semester, subject, date_str, file_name, file_url, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "Data Structures Previous Year Question Paper (2024-25)",
                    "PYQ",
                    "B.Tech",
                    "Semester 3",
                    "Data Structures",
                    "2026-08-18",
                    "",
                    "",
                    "Official AKTU end-semester question paper covering Trees, Graphs, Sorting, and Dynamic Programming.",
                ),
                (
                    "Operating Systems Online Sessional Quiz",
                    "Quiz",
                    "B.Tech",
                    "Semester 4",
                    "Operating Systems",
                    "2026-08-17",
                    "",
                    "",
                    "Timed online quiz covering CPU scheduling algorithms and Deadlocks.",
                ),
            ],
        )

    if cur.execute("SELECT COUNT(*) FROM report_cards").fetchone()[0] == 0:
        sample_marks = {
            "BAS101": {"internal": 26, "external": 52},
            "BAS103": {"internal": 24, "external": 48},
            "BEC101": {"internal": 25, "external": 55},
            "BME101": {"internal": 27, "external": 50},
            "BAS151": {"internal": 28, "external": 42},
            "BEC151": {"internal": 26, "external": 45},
            "KCS301": {"internal": 25, "external": 58},
            "KCS302": {"internal": 24, "external": 52},
            "KAS301": {"internal": 26, "external": 56},
            "KOE031": {"internal": 27, "external": 50},
            "KCS351": {"internal": 28, "external": 44},
        }
        cur.execute(
            """
            INSERT INTO report_cards (roll_no, enroll_no, name, hindi_name, father_name, gender, degree, year, semester, marks_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "2501530100045",
                "R250153010045",
                "HARSH MANI PANDEY",
                "हर्ष मणि पांडेय",
                "RAKESH PANDEY",
                "M",
                "btech",
                "2",
                "3",
                json.dumps(sample_marks),
            ),
        )
    conn.commit()


init_db()


# =========================================================
# SECURITY, SESSION, CSRF, RATE LIMITING & RBAC HELPERS
# =========================================================

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _wants_json():
    return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"


def _error_response(message, status_code, login_href="/student.html", login_label="Go to Login"):
    if _wants_json():
        return jsonify({"success": False, "message": message}), status_code
    title = "Access Denied (403)" if status_code == 403 else "Authentication Required (401)"
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
    <title>{title} - EduSphere</title><script src="https://cdn.tailwindcss.com"></script></head>
    <body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-6">
      <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-8 text-center shadow-2xl space-y-4">
        <div class="text-4xl">{"⛔" if status_code == 403 else "🔒"}</div>
        <h1 class="text-2xl font-extrabold text-rose-400">{title}</h1>
        <p class="text-sm text-slate-300">{message}</p>
        <div class="flex flex-wrap justify-center gap-3 pt-2">
          <a href="/" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm font-semibold">Home</a>
          <a href="{login_href}" class="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-sm font-semibold">{login_label}</a>
        </div>
      </div>
    </body></html>"""
    return Response(html, status=status_code, mimetype="text/html")


def get_current_user():
    """Validate the server-side session token and confirm the user account is active."""
    if hasattr(g, "_cached_user"):
        return g._cached_user
    sid = session.get("sid")
    if not sid:
        g._cached_user = None
        return None
    conn = get_db()
    row = conn.execute(
        """
        SELECT u.*, s.csrf_token AS session_csrf, s.expires_at
        FROM user_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND s.is_revoked = 0 AND u.is_active = 1
        """,
        (sid,),
    ).fetchone()
    if not row:
        conn.close()
        session.clear()
        g._cached_user = None
        return None

    try:
        exp = datetime.fromisoformat(row["expires_at"])
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            conn.execute("UPDATE user_sessions SET is_revoked = 1 WHERE token = ?", (sid,))
            conn.commit()
            conn.close()
            session.clear()
            g._cached_user = None
            return None
    except Exception:
        conn.close()
        session.clear()
        g._cached_user = None
        return None

    conn.close()
    user = dict(row)
    g._cached_user = user
    return user


def get_csrf_token():
    user = get_current_user()
    if user and user.get("session_csrf"):
        return user["session_csrf"]
    if "_pre_csrf" not in session:
        session["_pre_csrf"] = secrets.token_urlsafe(24)
    return session["_pre_csrf"]


@app.before_request
def enforce_csrf():
    g.current_user = get_current_user()
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if g.current_user is not None:
            sent = request.headers.get("X-CSRF-Token") or request.form.get("_csrf_token")
            if not sent and request.is_json:
                sent = (request.get_json(silent=True) or {}).get("_csrf_token")
            expected = g.current_user.get("session_csrf")
            if not sent or not expected or not secrets.compare_digest(str(sent), str(expected)):
                return jsonify({"success": False, "message": "Invalid or missing CSRF token."}), 403


def require_roles(*roles, login_href="/student.html", login_label="Go to Login"):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                return _error_response("Authentication required. Please log in.", 401, login_href, login_label)
            if user["role"] not in roles:
                return _error_response(
                    f"Access forbidden for role '{user['role']}'. Required: {', '.join(roles)}.",
                    403,
                    login_href,
                    login_label,
                )
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def _rate_key(username):
    ip = request.remote_addr or "unknown"
    return f"{ip}:{(username or '').lower()}"


def _is_rate_limited(username):
    cutoff = time.time() - LOGIN_WINDOW_SECONDS
    key = _rate_key(username)
    conn = get_db()
    conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff,))
    cnt = conn.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE rate_key = ? AND attempted_at >= ?",
        (key, cutoff),
    ).fetchone()[0]
    conn.commit()
    conn.close()
    return cnt >= LOGIN_MAX_FAILURES


def _record_login_failure(username):
    conn = get_db()
    conn.execute(
        "INSERT INTO login_attempts (rate_key, attempted_at) VALUES (?, ?)",
        (_rate_key(username), time.time()),
    )
    conn.commit()
    conn.close()


def _clear_login_failures(username):
    conn = get_db()
    conn.execute("DELETE FROM login_attempts WHERE rate_key = ?", (_rate_key(username),))
    conn.commit()
    conn.close()


def _create_user_session(user):
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
    conn = get_db()
    conn.execute(
        "INSERT INTO user_sessions (token, user_id, role, csrf_token, expires_at) VALUES (?, ?, ?, ?, ?)",
        (token, user["id"], user["role"], csrf_token, expires_at),
    )
    conn.commit()
    conn.close()
    session.clear()
    session["sid"] = token
    session["csrf_token"] = csrf_token
    return csrf_token


def _public_user_dict(u):
    if not u:
        return None
    return {
        "id": u["id"],
        "role": u["role"],
        "username": u["username"],
        "fullname": u["fullname"],
        "email": u["email"],
        "course": u["course"],
        "year": u["year"],
        "specialization": u["specialization"],
        "section": u["section"] if "section" in u.keys() else "A",
        "roll_no": u["roll_no"],
        "is_active": bool(u["is_active"]),
    }


# =========================================================
# FILE UPLOAD, PDF GENERATION & HTML RESOLUTION HELPERS
# =========================================================

def _validate_upload(filename, raw_bytes):
    if not filename:
        return False, "Missing filename."
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False, f"File type '{ext}' is not allowed. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return False, "File exceeds 10 MB size limit."
    return True, ""


def save_uploaded_blob(filename, mimetype, raw_bytes, uploaded_by="", is_private=0, owner_username=""):
    safe_name = secure_filename(filename or "upload.bin") or "upload.bin"
    ok, err = _validate_upload(safe_name, raw_bytes)
    if not ok:
        raise ValueError(err)
    if not mimetype:
        mimetype = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO uploaded_files (filename, mimetype, data, uploaded_by, is_private, owner_username)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (safe_name, mimetype, raw_bytes, uploaded_by, int(is_private), owner_username),
    )
    file_id = cur.lastrowid
    conn.commit()
    conn.close()
    return file_id, safe_name, f"/api/files/{file_id}/{safe_name}"


def save_data_url_if_present(file_name, file_data, uploaded_by=""):
    if not file_data:
        return file_name or "", ""
    if file_data.startswith("/api/files/") or file_data.startswith("http"):
        return file_name or "", file_data
    match = re.match(r"^data:([^;]+);base64,(.+)$", file_data, re.S)
    if not match:
        return "", ""
    mimetype = match.group(1)
    try:
        raw = base64.b64decode(match.group(2))
    except Exception:
        return "", ""
    _, safe_name, url = save_uploaded_blob(file_name or "attachment.pdf", mimetype, raw, uploaded_by=uploaded_by)
    return safe_name, url


def _normalize_name(name):
    return re.sub(r"[\s_-]+", " ", name.lower()).strip()


def resolve_html_file(requested_name):
    """Resolve an HTML filename in BASE_DIR with exact, case-insensitive, and space/hyphen-normalized fallback."""
    clean_name = unquote(requested_name).lstrip("/")
    if not clean_name or ".." in clean_name or "/" in clean_name or "\\" in clean_name:
        return None
    if not clean_name.lower().endswith(".html"):
        return None

    direct = os.path.join(BASE_DIR, clean_name)
    if os.path.isfile(direct):
        return direct

    target_lower = clean_name.lower()
    target_norm = _normalize_name(clean_name)
    for entry in os.listdir(BASE_DIR):
        full = os.path.join(BASE_DIR, entry)
        if not os.path.isfile(full):
            continue
        if entry.lower() == target_lower or _normalize_name(entry) == target_norm:
            return full
    return None


PRIVATE_KV_PATTERNS = ("attendance", "attendence", "rkgit_", "uni_portal_db", "bpharm_attendance", "universal_attendance", "__")


def _is_private_kv_key(key):
    kl = (key or "").lower()
    return any(p in kl for p in PRIVATE_KV_PATTERNS)


def load_all_kv(include_private=False):
    conn = get_db()
    rows = conn.execute("SELECT store_key, value_json FROM kv_store").fetchall()
    conn.close()
    result = {}
    for row in rows:
        k = row["store_key"]
        if not include_private and _is_private_kv_key(k):
            continue
        try:
            result[k] = json.loads(row["value_json"])
        except Exception:
            pass
    return result


def inject_portal_bridge(html_text, filename):
    user = get_current_user()
    is_staff = bool(user and user["role"] in ("teacher", "admin"))
    kv_json = json.dumps(load_all_kv(include_private=is_staff)).replace("</", "<\\/")
    user_json = json.dumps(_public_user_dict(user) or {}).replace("</", "<\\/")
    csrf_json = json.dumps(get_csrf_token())
    bridge_head = (
        f"<script>window.__PORTAL_KV__={kv_json};"
        f"window.__PORTAL_USER__={user_json};"
        f"window.__PORTAL_CSRF__={csrf_json};"
        f"window.__PORTAL_PAGE__={json.dumps(filename)};</script>\n"
        f'<script src="/portal-bridge.js"></script>\n'
    )
    if re.search(r"<head[^>]*>", html_text, re.I):
        return re.sub(r"(<head[^>]*>)", lambda m: m.group(1) + "\n" + bridge_head, html_text, count=1, flags=re.I)
    return bridge_head + html_text


# =========================================================
# AUTHENTICATION ROUTES (RBAC + RATE LIMIT + SESSION STORE)
# =========================================================

def _register_account(forced_role):
    """Register a student or teacher account. Role is enforced server-side and can NEVER be admin."""
    data = request.get_json(silent=True) or {}
    fullname = (data.get("fullname") or "").strip()
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    course = (data.get("course") or "").strip()
    year = (data.get("year") or "").strip()
    specialization = (data.get("specialization") or "").strip()
    section = (data.get("section") or "A").strip().upper()[:10] or "A"
    password = data.get("password") or ""

    if not all([fullname, username, email, course, year, specialization, password]):
        return jsonify({"success": False, "message": "All fields are required."}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"success": False, "message": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"success": False, "message": "Password must be at least 6 characters."}), 400
    if len(username) > 60 or len(fullname) > 100:
        return jsonify({"success": False, "message": "Name or ID is too long."}), 400

    hashed = generate_password_hash(password)
    roll_no = username if forced_role == "student" else ""
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO users (fullname, username, email, role, course, year, specialization, section, roll_no, password, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (fullname, username, email, forced_role, course, year, specialization, section, roll_no, hashed),
        )
        legacy_table = "teachers" if forced_role == "teacher" else "students"
        conn.execute(
            f"""
            INSERT OR IGNORE INTO {legacy_table} (fullname, username, email, course, year, specialization, password)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (fullname, username, email, course, year, specialization, hashed),
        )
        conn.commit()
        return jsonify({"success": True, "message": "Registration successful!"})
    except sqlite3.IntegrityError:
        return jsonify({"success": False, "message": "ID or Email already exists."}), 400
    finally:
        conn.close()


def _login_account(expected_roles, require_academic_match=True):
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    course = (data.get("course") or "").strip()
    year = (data.get("year") or "").strip()
    specialization = (data.get("specialization") or "").strip()

    if not username or not password:
        return jsonify({"success": False, "message": "Username/ID and Password are required."}), 400
    if require_academic_match and not all([course, year, specialization]):
        return jsonify({"success": False, "message": "All academic profile fields are required."}), 400

    if _is_rate_limited(username):
        return jsonify({"success": False, "message": "Too many failed login attempts. Please wait 60 seconds and try again."}), 429

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if not user or not check_password_hash(user["password"], password):
        _record_login_failure(username)
        return jsonify({"success": False, "message": "Invalid ID or Password."}), 401

    if not user["is_active"]:
        return jsonify({"success": False, "message": "Your account has been deactivated by an administrator."}), 403

    if user["role"] not in expected_roles:
        _record_login_failure(username)
        return jsonify(
            {
                "success": False,
                "message": f"Account role '{user['role']}' cannot sign in through this portal.",
            }
        ), 403

    if require_academic_match:
        if user["course"] != course or user["year"] != year or user["specialization"] != specialization:
            return jsonify(
                {
                    "success": False,
                    "message": (
                        f"Course, Year, or Specialization does not match your registered profile "
                        f"({user['course']} / {user['year']} / {user['specialization']})."
                    ),
                }
            ), 400

    _clear_login_failures(username)
    csrf_token = _create_user_session(user)
    return jsonify(
        {
            "success": True,
            "message": "Login successful!",
            "csrf_token": csrf_token,
            "user": _public_user_dict(user),
        }
    )


@app.route("/api/register", methods=["POST"])
def register_student():
    return _register_account("student")


@app.route("/api/login", methods=["POST"])
def login_student():
    return _login_account(("student",), require_academic_match=True)


@app.route("/api/teacher/register", methods=["POST"])
def register_teacher():
    return _register_account("teacher")


@app.route("/api/teacher/login", methods=["POST"])
def login_teacher():
    return _login_account(("teacher", "admin"), require_academic_match=True)


@app.route("/api/admin/login", methods=["POST"])
def login_admin():
    return _login_account(("admin",), require_academic_match=False)


@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    role = data.get("role", "student")
    if role not in ("student", "teacher"):
        return jsonify({"success": False, "message": "Invalid account role."}), 400
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    new_password = data.get("new_password") or ""

    if not all([username, email, new_password]) or len(new_password) < 6:
        return jsonify({"success": False, "message": "ID, registered email, and a password of 6+ chars are required."}), 400

    conn = get_db()
    user = conn.execute(
        "SELECT id FROM users WHERE username = ? AND LOWER(email) = LOWER(?) AND role = ?",
        (username, email, role),
    ).fetchone()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "No matching account found for that ID and email."}), 404

    hashed = generate_password_hash(new_password)
    conn.execute("UPDATE users SET password = ? WHERE id = ?", (hashed, user["id"]))
    conn.execute("UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ?", (user["id"],))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Password updated successfully. Please log in with your new password."})


@app.route("/api/csrf-token", methods=["GET"])
def csrf_token_endpoint():
    return jsonify({"csrf_token": get_csrf_token()})


@app.route("/api/me", methods=["GET"])
def current_user_endpoint():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None, "csrf_token": get_csrf_token()})
    return jsonify({"authenticated": True, "user": _public_user_dict(user), "csrf_token": user["session_csrf"]})


@app.route("/api/logout", methods=["POST"])
def logout():
    sid = session.get("sid")
    if sid:
        conn = get_db()
        conn.execute("UPDATE user_sessions SET is_revoked = 1 WHERE token = ?", (sid,))
        conn.commit()
        conn.close()
    session.clear()
    return jsonify({"success": True, "message": "Logged out successfully."})


# =========================================================
# FILE UPLOAD, DOWNLOAD & STUDY GUIDE PDF ROUTES
# =========================================================

@app.route("/api/upload", methods=["POST"])
@require_roles("student", "teacher", "admin")
def upload_file():
    user = get_current_user()
    is_private = 1 if user["role"] == "student" else 0
    try:
        if "file" in request.files and request.files["file"].filename:
            f = request.files["file"]
            raw = f.read()
            file_id, safe_name, url = save_uploaded_blob(
                f.filename,
                f.mimetype,
                raw,
                uploaded_by=user["username"],
                is_private=is_private,
                owner_username=user["username"],
            )
            return jsonify({"success": True, "id": file_id, "filename": safe_name, "url": url})

        data = request.get_json(silent=True) or {}
        file_name = data.get("filename") or ""
        file_data = data.get("fileData") or ""
        if file_data:
            safe_name, url = save_data_url_if_present(file_name, file_data, uploaded_by=user["username"])
            if url:
                return jsonify({"success": True, "filename": safe_name, "url": url})
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    return jsonify({"success": False, "message": "No valid file provided."}), 400


@app.route("/api/files/<int:file_id>/<path:filename>", methods=["GET"])
def serve_uploaded_file(file_id, filename):
    conn = get_db()
    row = conn.execute("SELECT * FROM uploaded_files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    if not row:
        abort(404)
    if row["is_private"]:
        user = get_current_user()
        if not user or (user["role"] == "student" and user["username"] != row["owner_username"]):
            return _error_response("You are not authorized to access this uploaded file.", 403)
    ext = os.path.splitext(row["filename"])[1].lower()
    disp = "inline" if ext in {".pdf", ".png", ".jpg", ".jpeg"} else "attachment"
    return Response(
        row["data"],
        mimetype=row["mimetype"],
        headers={
            "Content-Disposition": f'{disp}; filename="{row["filename"]}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


def _pdf_escape(text):
    return (
        (text or "")
        .encode("latin-1", "replace")
        .decode("latin-1")
        .replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _wrap_lines(text, width=78):
    words = (text or "").split()
    lines, cur = [], ""
    for w in words:
        if len(cur) + len(w) + 1 <= width:
            cur = f"{cur} {w}".strip()
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def build_study_guide_pdf(code, subject, unit, topic, branch="AKTU B.Tech"):
    content_lines = [
        ("F2", 16, "EduSphere - AKTU Unit Study Notes"),
        ("F1", 10, f"Program / Branch: {branch}"),
        ("F2", 12, f"Subject: {code} - {subject}"),
        ("F2", 11, f"Module: {unit}"),
        ("F1", 10, "-" * 78),
        ("F2", 11, "Syllabus Topics Covered:"),
    ]
    for line in _wrap_lines(topic, 76):
        content_lines.append(("F1", 10, "  * " + line))
    content_lines.extend([
        ("F1", 10, ""),
        ("F2", 11, "Unit Preparation Summary:"),
        ("F1", 10, "  1. Review core definitions, formulas, and architecture diagrams."),
        ("F1", 10, "  2. Practice AKTU previous year 2-mark and 10-mark questions for this unit."),
        ("F1", 10, "  3. Complete related lab exercises / implementation problems where applicable."),
        ("F1", 10, "  4. Faculty can upload custom unit PDFs from the Teacher Dashboard."),
    ])
    stream_cmds = ["BT"]
    y = 755
    for font, size, txt in content_lines:
        if y < 60:
            break
        stream_cmds.append(f"/{font} {size} Tf")
        stream_cmds.append(f"1 0 0 1 50 {y} Tm")
        stream_cmds.append(f"({_pdf_escape(txt)}) Tj")
        y -= (size + 8)
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
        f"6 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("latin-1") + stream_bytes + b"\nendstream\nendobj\n",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_start = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("latin-1"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode("latin-1"))
    return bytes(pdf)


@app.route("/api/notes/pdf", methods=["GET"])
def serve_unit_study_pdf():
    code = (request.args.get("code") or "AKTU").strip()
    subject = (request.args.get("subject") or "Subject Notes").strip()
    unit = (request.args.get("unit") or "Unit 1").strip()
    topic = (request.args.get("topic") or "Syllabus unit overview and key concepts.").strip()
    branch = (request.args.get("branch") or "AKTU B.Tech").strip()
    pdf_bytes = build_study_guide_pdf(code, subject, unit, topic, branch)
    safe_fname = secure_filename(f"{code}_{unit}_Notes.pdf") or "Unit_Notes.pdf"
    return Response(pdf_bytes, mimetype="application/pdf", headers={"Content-Disposition": f'inline; filename="{safe_fname}"'})


# =========================================================
# MATERIALS, ASSIGNMENTS, ATTENDANCE & STUDENT OVERVIEW APIS
# =========================================================

@app.route("/api/materials", methods=["GET", "POST"])
def materials_collection():
    conn = get_db()
    if request.method == "GET":
        course = (request.args.get("course") or "").strip()
        q = (request.args.get("q") or "").strip().lower()
        rows = conn.execute("SELECT * FROM materials ORDER BY id DESC").fetchall()
        conn.close()
        items = [dict(r) for r in rows]
        if course and course.upper() != "ALL":
            items = [m for m in items if m["course"].lower() in (course.lower(), "all")]
        if q:
            items = [m for m in items if q in f"{m['title']} {m['subject_name']} {m['subject_code']} {m['unit_name']}".lower()]
        return jsonify({"success": True, "materials": items})

    user = get_current_user()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can upload materials."}), 403

    title = (request.form.get("title") or "").strip() if not request.is_json else (request.json.get("title") or "").strip()
    course = (request.form.get("course") or user["course"] or "BTech").strip() if not request.is_json else (request.json.get("course") or "BTech").strip()
    year = (request.form.get("year") or "ALL").strip() if not request.is_json else (request.json.get("year") or "ALL").strip()
    branch = (request.form.get("branch") or user["specialization"] or "ALL").strip() if not request.is_json else (request.json.get("branch") or "ALL").strip()
    subject_code = (request.form.get("subject_code") or "").strip() if not request.is_json else (request.json.get("subject_code") or "").strip()
    subject_name = (request.form.get("subject_name") or "").strip() if not request.is_json else (request.json.get("subject_name") or "").strip()
    unit_name = (request.form.get("unit_name") or "Unit 1").strip() if not request.is_json else (request.json.get("unit_name") or "Unit 1").strip()
    material_type = (request.form.get("material_type") or "pdf").strip() if not request.is_json else (request.json.get("material_type") or "pdf").strip()
    video_url = (request.form.get("video_url") or "").strip() if not request.is_json else (request.json.get("video_url") or "").strip()
    file_name, file_url = "", ""

    if not title or not subject_name:
        conn.close()
        return jsonify({"success": False, "message": "Title and subject name are required."}), 400

    if "file" in request.files and request.files["file"].filename:
        try:
            f = request.files["file"]
            _, file_name, file_url = save_uploaded_blob(f.filename, f.mimetype, f.read(), uploaded_by=user["username"])
        except ValueError as e:
            conn.close()
            return jsonify({"success": False, "message": str(e)}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO materials (title, course, year, branch, subject_code, subject_name, unit_name, material_type, file_name, file_url, video_url, uploaded_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (title, course, year, branch, subject_code, subject_name, unit_name, material_type, file_name, file_url, video_url, user["username"]),
    )
    mid = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": mid, "message": "Study material uploaded!"})


@app.route("/api/materials/<int:mat_id>", methods=["DELETE"])
@require_roles("teacher", "admin")
def delete_material(mat_id):
    conn = get_db()
    conn.execute("DELETE FROM materials WHERE id = ?", (mat_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


@app.route("/api/assignments", methods=["GET", "POST"])
@require_roles("student", "teacher", "admin")
def assignments_collection():
    user = get_current_user()
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM assignments ORDER BY id DESC").fetchall()
        items = [dict(r) for r in rows]
        if user["role"] == "student":
            items = [a for a in items if a["course"].lower() in (user["course"].lower(), "all")]
            subs = conn.execute(
                "SELECT * FROM assignment_submissions WHERE student_username = ?",
                (user["username"],),
            ).fetchall()
            sub_map = {s["assignment_id"]: dict(s) for s in subs}
            for item in items:
                item["my_submission"] = sub_map.get(item["id"])
        else:
            subs = conn.execute("SELECT * FROM assignment_submissions ORDER BY id DESC").fetchall()
            sub_by_aid = {}
            for s in subs:
                sub_by_aid.setdefault(s["assignment_id"], []).append(dict(s))
            for item in items:
                item["submissions"] = sub_by_aid.get(item["id"], [])
        conn.close()
        return jsonify({"success": True, "assignments": items})

    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can create assignments."}), 403

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    description = (data.get("description") or "").strip()
    course = (data.get("course") or user["course"] or "BTech").strip()
    year = (data.get("year") or "ALL").strip()
    subject_name = (data.get("subject_name") or "").strip()
    due_date = (data.get("due_date") or "").strip()

    if not all([title, description, subject_name, due_date]):
        conn.close()
        return jsonify({"success": False, "message": "Title, description, subject, and due date are required."}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO assignments (title, description, course, year, subject_name, due_date, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (title, description, course, year, subject_name, due_date, user["username"]),
    )
    aid = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": aid, "message": "Assignment created!"})


@app.route("/api/assignments/<int:assignment_id>/submit", methods=["POST"])
@require_roles("student", "admin")
def submit_assignment(assignment_id):
    user = get_current_user()
    submission_text = (request.form.get("submission_text") or "").strip() if not request.is_json else (request.json.get("submission_text") or "").strip()
    file_name, file_url = "", ""
    if "file" in request.files and request.files["file"].filename:
        try:
            f = request.files["file"]
            _, file_name, file_url = save_uploaded_blob(
                f.filename, f.mimetype, f.read(),
                uploaded_by=user["username"], is_private=1, owner_username=user["username"]
            )
        except ValueError as e:
            return jsonify({"success": False, "message": str(e)}), 400

    if not submission_text and not file_url:
        return jsonify({"success": False, "message": "Provide a submission answer or attach a file."}), 400

    conn = get_db()
    asgn = conn.execute("SELECT id FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
    if not asgn:
        conn.close()
        return jsonify({"success": False, "message": "Assignment not found."}), 404

    conn.execute(
        """
        INSERT INTO assignment_submissions (assignment_id, student_id, student_username, student_name, submission_text, file_name, file_url, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'Submitted')
        ON CONFLICT(assignment_id, student_username) DO UPDATE SET
            submission_text=excluded.submission_text,
            file_name=CASE WHEN excluded.file_name != '' THEN excluded.file_name ELSE assignment_submissions.file_name END,
            file_url=CASE WHEN excluded.file_url != '' THEN excluded.file_url ELSE assignment_submissions.file_url END,
            status='Submitted',
            submitted_at=CURRENT_TIMESTAMP
        """,
        (assignment_id, user["id"], user["username"], user["fullname"], submission_text, file_name, file_url),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Assignment submitted successfully!"})


@app.route("/api/submissions/<int:sub_id>", methods=["PATCH"])
@require_roles("teacher", "admin")
def review_submission(sub_id):
    data = request.get_json(silent=True) or {}
    grade = (data.get("grade") or "").strip()
    feedback_txt = (data.get("teacher_feedback") or "").strip()
    conn = get_db()
    conn.execute(
        "UPDATE assignment_submissions SET status = 'Reviewed', grade = ?, teacher_feedback = ? WHERE id = ?",
        (grade, feedback_txt, sub_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Submission reviewed."})


def _summarize_attendance(records):
    total = len(records)
    present = sum(1 for r in records if r["status"] == "Present")
    absent = total - present
    pct = round((present / total) * 100, 1) if total > 0 else 0.0
    monthly_map = {}
    student_map = {}
    for r in records:
        ym = (r.get("date_str") or "")[:7] or "Unknown"
        m = monthly_map.setdefault(ym, {"month": ym, "total": 0, "present": 0, "absent": 0})
        m["total"] += 1
        if r["status"] == "Present":
            m["present"] += 1
        else:
            m["absent"] += 1

        su = r["student_username"]
        st = student_map.setdefault(
            su,
            {
                "student_username": su,
                "student_name": r["student_name"],
                "course": r["course"],
                "year": r["year"],
                "section": r.get("section", "A"),
                "total": 0,
                "present": 0,
                "absent": 0,
            },
        )
        st["total"] += 1
        if r["status"] == "Present":
            st["present"] += 1
        else:
            st["absent"] += 1

    monthly_summary = []
    for ym in sorted(monthly_map.keys(), reverse=True):
        m = monthly_map[ym]
        m["percentage"] = round((m["present"] / m["total"]) * 100, 1) if m["total"] else 0.0
        monthly_summary.append(m)

    student_summaries = []
    for su in sorted(student_map.keys()):
        st = student_map[su]
        st["percentage"] = round((st["present"] / st["total"]) * 100, 1) if st["total"] else 0.0
        student_summaries.append(st)

    return {
        "total": total,
        "present": present,
        "absent": absent,
        "total_working_days": total,
        "present_days": present,
        "absent_days": absent,
        "percentage": pct,
    }, monthly_summary, student_summaries


@app.route("/api/attendance", methods=["GET", "POST"])
@require_roles("student", "teacher", "admin")
def attendance_collection():
    user = get_current_user()
    conn = get_db()
    if request.method == "GET":
        date_filter = (request.args.get("date") or "").strip()
        month_filter = (request.args.get("month") or "").strip()
        course_filter = (request.args.get("course") or "").strip()
        year_filter = (request.args.get("year") or "").strip()
        section_filter = (request.args.get("section") or "").strip()
        req_student = (request.args.get("student_username") or "").strip()

        if user["role"] == "student":
            if req_student and req_student != user["username"]:
                conn.close()
                return jsonify({"success": False, "message": "Students can only view their own attendance."}), 403
            where = ["student_username = ?"]
            params = [user["username"]]
        else:
            where = ["1=1"]
            params = []
            if req_student:
                where.append("student_username = ?")
                params.append(req_student)
            if course_filter and course_filter != "ALL":
                where.append("course = ?")
                params.append(course_filter)
            if year_filter and year_filter != "ALL":
                where.append("year = ?")
                params.append(year_filter)
            if section_filter and section_filter != "ALL":
                where.append("section = ?")
                params.append(section_filter)

        if date_filter:
            where.append("date_str = ?")
            params.append(date_filter)
        if month_filter:
            where.append("date_str LIKE ?")
            params.append(month_filter + "%")

        sql = f"SELECT * FROM attendance_records WHERE {' AND '.join(where)} ORDER BY date_str DESC, id DESC LIMIT 500"
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        records = [dict(r) for r in rows]
        summary, monthly_summary, student_summaries = _summarize_attendance(records)
        return jsonify({
            "success": True,
            "records": records,
            "summary": summary,
            "monthly_summary": monthly_summary,
            "student_summaries": student_summaries if user["role"] in ("teacher", "admin") else [],
        })

    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can mark attendance."}), 403

    data = request.get_json(silent=True) or {}
    student_username = (data.get("student_username") or "").strip()
    subject_name = (data.get("subject_name") or "Daily Attendance").strip()
    date_str = (data.get("date_str") or "").strip()
    status = (data.get("status") or "").strip()

    if not all([student_username, date_str]) or status not in ("Present", "Absent"):
        conn.close()
        return jsonify({"success": False, "message": "Valid student ID, date, and Present/Absent status required."}), 400

    stu = conn.execute("SELECT * FROM users WHERE username = ? AND role = 'student'", (student_username,)).fetchone()
    if not stu:
        conn.close()
        return jsonify({"success": False, "message": f"Student '{student_username}' not found."}), 404

    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO attendance_records (student_username, student_name, course, year, section, subject_name, date_str, status, marked_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (stu["username"], stu["fullname"], stu["course"], stu["year"], stu["section"] or "A", subject_name, date_str, status, user["username"]),
        )
        new_id = cur.lastrowid
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({
            "success": False,
            "message": f"Duplicate blocked: Attendance for {stu['username']} on {date_str} already exists. Use Edit/Update instead.",
        }), 409
    conn.close()
    return jsonify({"success": True, "id": new_id, "message": f"Marked {status} for {stu['fullname']} ({stu['username']}) on {date_str}."})


@app.route("/api/attendance/bulk", methods=["POST"])
@require_roles("teacher", "admin")
def attendance_bulk_mark():
    user = get_current_user()
    data = request.get_json(silent=True) or {}
    date_str = (data.get("date_str") or "").strip()
    subject_name = (data.get("subject_name") or "Daily Attendance").strip()
    entries = data.get("entries") or []
    if not date_str or not isinstance(entries, list) or not entries:
        return jsonify({"success": False, "message": "Date and attendance entries are required."}), 400

    conn = get_db()
    marked, skipped = 0, []
    for item in entries:
        su = (item.get("student_username") or "").strip()
        status = (item.get("status") or "").strip()
        if not su or status not in ("Present", "Absent"):
            continue
        stu = conn.execute("SELECT * FROM users WHERE username = ? AND role = 'student'", (su,)).fetchone()
        if not stu:
            continue
        try:
            conn.execute(
                """
                INSERT INTO attendance_records (student_username, student_name, course, year, section, subject_name, date_str, status, marked_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (stu["username"], stu["fullname"], stu["course"], stu["year"], stu["section"] or "A", subject_name, date_str, status, user["username"]),
            )
            marked += 1
        except sqlite3.IntegrityError:
            skipped.append(su)
    conn.commit()
    conn.close()
    msg = f"Marked {marked} student(s) for {date_str}."
    if skipped:
        msg += f" Skipped {len(skipped)} duplicate(s): {', '.join(skipped)}."
    return jsonify({"success": True, "marked": marked, "skipped_duplicates": skipped, "message": msg})


@app.route("/api/attendance/<int:att_id>", methods=["PATCH", "DELETE"])
@require_roles("teacher", "admin")
def attendance_item(att_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM attendance_records WHERE id = ?", (att_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "message": "Attendance record not found."}), 404

    if request.method == "DELETE":
        conn.execute("DELETE FROM attendance_records WHERE id = ?", (att_id,))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Attendance record deleted."})

    data = request.get_json(silent=True) or {}
    status = (data.get("status") or row["status"]).strip()
    subject_name = (data.get("subject_name") or row["subject_name"]).strip()
    if status not in ("Present", "Absent"):
        conn.close()
        return jsonify({"success": False, "message": "Status must be Present or Absent."}), 400
    conn.execute(
        "UPDATE attendance_records SET status = ?, subject_name = ?, marked_by = ? WHERE id = ?",
        (status, subject_name, get_current_user()["username"], att_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Attendance record updated."})


@app.route("/api/teacher/students", methods=["GET"])
@require_roles("teacher", "admin")
def teacher_assigned_students():
    user = get_current_user()
    course_f = (request.args.get("course") or "").strip()
    year_f = (request.args.get("year") or "").strip()
    section_f = (request.args.get("section") or "").strip()
    conn = get_db()
    rows = conn.execute(
        "SELECT id, fullname, username, email, course, year, specialization, section, roll_no, is_active FROM users WHERE role = 'student' ORDER BY id DESC"
    ).fetchall()
    conn.close()
    students_list = [dict(r) for r in rows]
    filtered = students_list
    if course_f and course_f != "ALL":
        filtered = [s for s in filtered if s["course"] == course_f]
    if year_f and year_f != "ALL":
        filtered = [s for s in filtered if s["year"] == year_f]
    if section_f and section_f != "ALL":
        filtered = [s for s in filtered if (s.get("section") or "A") == section_f]
    assigned = [s for s in students_list if s["course"] == user["course"]] if user["role"] == "teacher" else students_list
    return jsonify({"success": True, "assigned_students": assigned, "all_students": filtered})


# =========================================================
# ADMIN ROUTES (STRICTLY ADMIN-ONLY -> 403 FOR TEACHERS & STUDENTS)
# =========================================================

@app.route("/api/admin/overview", methods=["GET"])
@require_roles("admin", login_href="/admin-login.html", login_label="Admin Login")
def admin_overview():
    conn = get_db()
    users = [
        {
            "id": r["id"],
            "fullname": r["fullname"],
            "username": r["username"],
            "email": r["email"],
            "role": r["role"],
            "course": r["course"],
            "year": r["year"],
            "specialization": r["specialization"],
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
        }
        for r in conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    ]
    materials = [dict(r) for r in conn.execute("SELECT * FROM materials ORDER BY id DESC LIMIT 50").fetchall()]
    notices = [dict(r) for r in conn.execute("SELECT * FROM notices ORDER BY id DESC LIMIT 50").fetchall()]
    tickets = [dict(r) for r in conn.execute("SELECT * FROM help_tickets ORDER BY id DESC LIMIT 50").fetchall()]
    files = [
        {"id": r["id"], "filename": r["filename"], "mimetype": r["mimetype"], "uploaded_by": r["uploaded_by"], "created_at": r["created_at"]}
        for r in conn.execute("SELECT id, filename, mimetype, uploaded_by, created_at FROM uploaded_files ORDER BY id DESC LIMIT 50").fetchall()
    ]
    stats = {
        "total_users": len(users),
        "students": sum(1 for u in users if u["role"] == "student"),
        "teachers": sum(1 for u in users if u["role"] == "teacher"),
        "admins": sum(1 for u in users if u["role"] == "admin"),
        "active_users": sum(1 for u in users if u["is_active"]),
        "materials": conn.execute("SELECT COUNT(*) FROM materials").fetchone()[0],
        "assignments": conn.execute("SELECT COUNT(*) FROM assignments").fetchone()[0],
        "notices": conn.execute("SELECT COUNT(*) FROM notices").fetchone()[0],
        "uploads": conn.execute("SELECT COUNT(*) FROM uploaded_files").fetchone()[0],
        "tickets_open": conn.execute("SELECT COUNT(*) FROM help_tickets WHERE status != 'Resolved'").fetchone()[0],
    }
    conn.close()
    return jsonify({"success": True, "stats": stats, "users": users, "materials": materials, "notices": notices, "tickets": tickets, "files": files})


@app.route("/api/admin/users/<int:user_id>/role", methods=["PATCH"])
@require_roles("admin", login_href="/admin-login.html", login_label="Admin Login")
def admin_change_role(user_id):
    data = request.get_json(silent=True) or {}
    new_role = (data.get("role") or "").strip()
    if new_role not in ALLOWED_ROLES:
        return jsonify({"success": False, "message": "Invalid role."}), 400
    me = get_current_user()
    if me["id"] == user_id and new_role != "admin":
        return jsonify({"success": False, "message": "Cannot remove your own admin role."}), 400
    conn = get_db()
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
    conn.execute("UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"Role updated to {new_role}."})


@app.route("/api/admin/users/<int:user_id>/status", methods=["PATCH"])
@require_roles("admin", login_href="/admin-login.html", login_label="Admin Login")
def admin_toggle_user_status(user_id):
    data = request.get_json(silent=True) or {}
    is_active = 1 if data.get("is_active") else 0
    me = get_current_user()
    if me["id"] == user_id and not is_active:
        return jsonify({"success": False, "message": "Cannot deactivate your own admin account."}), 400
    conn = get_db()
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (is_active, user_id))
    if not is_active:
        conn.execute("UPDATE user_sessions SET is_revoked = 1 WHERE user_id = ?", (user_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Account status updated."})


# =========================================================
# NOTICES, EXAMS, TICKETS, FEEDBACK, REPORT CARDS, APPS, KV
# =========================================================

@app.route("/api/notices", methods=["GET", "POST"])
def notices_collection():
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM notices ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({
            "success": True,
            "notices": [
                {
                    "id": r["id"], "title": r["title"], "category": r["category"],
                    "course": r["course"], "branch": r["branch"], "year": r["year"],
                    "rollNo": r["roll_no"], "date": r["date_str"],
                    "fileName": r["file_name"], "fileData": r["file_url"], "content": r["content"],
                }
                for r in rows
            ],
        })

    user = get_current_user()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can publish notices."}), 403

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    category = (data.get("category") or "Academic").strip()
    course = (data.get("course") or "ALL").strip()
    branch = (data.get("branch") or "ALL").strip()
    year = (data.get("year") or "ALL").strip()
    roll_no = (data.get("rollNo") or "").strip()
    date_str = (data.get("date") or datetime.utcnow().strftime("%Y-%m-%d")).strip()
    content = (data.get("content") or "").strip()
    try:
        file_name, file_url = save_data_url_if_present(data.get("fileName", ""), data.get("fileData", ""), uploaded_by=user["username"])
    except ValueError as e:
        conn.close()
        return jsonify({"success": False, "message": str(e)}), 400

    if not title or not content:
        conn.close()
        return jsonify({"success": False, "message": "Title and content are required."}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO notices (title, category, course, branch, year, roll_no, date_str, file_name, file_url, content)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (title, category, course, branch, year, roll_no, date_str, file_name, file_url, content),
    )
    new_id = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "notice": {
            "id": new_id, "title": title, "category": category, "course": course,
            "branch": branch, "year": year, "rollNo": roll_no, "date": date_str,
            "fileName": file_name, "fileData": file_url, "content": content,
        },
    })


@app.route("/api/notices/<int:notice_id>", methods=["PATCH", "DELETE"])
@require_roles("teacher", "admin")
def notice_item(notice_id):
    conn = get_db()
    if request.method == "DELETE":
        conn.execute("DELETE FROM notices WHERE id = ?", (notice_id,))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Notice deleted."})

    data = request.get_json(silent=True) or {}
    row = conn.execute("SELECT * FROM notices WHERE id = ?", (notice_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "message": "Notice not found."}), 404
    title = (data.get("title") or row["title"]).strip()
    category = (data.get("category") or row["category"]).strip()
    course = (data.get("course") or row["course"]).strip()
    year = (data.get("year") or row["year"]).strip()
    content = (data.get("content") or row["content"]).strip()
    conn.execute(
        "UPDATE notices SET title = ?, category = ?, course = ?, year = ?, content = ? WHERE id = ?",
        (title, category, course, year, content, notice_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Notice updated."})


@app.route("/api/exams", methods=["GET", "POST"])
def exams_collection():
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM exams ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({
            "success": True,
            "exams": [
                {
                    "id": r["id"], "title": r["title"], "type": r["exam_type"],
                    "course": r["course"], "semester": r["semester"], "subject": r["subject"],
                    "date": r["date_str"], "fileName": r["file_name"], "fileData": r["file_url"], "desc": r["description"],
                }
                for r in rows
            ],
        })

    user = get_current_user()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can publish exams."}), 403

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    exam_type = (data.get("type") or data.get("exam_type") or "PYQ").strip()
    course = (data.get("course") or "").strip()
    semester = (data.get("semester") or "").strip()
    subject = (data.get("subject") or "").strip()
    date_str = (data.get("date") or datetime.utcnow().strftime("%Y-%m-%d")).strip()
    desc = (data.get("desc") if data.get("desc") is not None else (data.get("description") or "")).strip()
    try:
        file_name, file_url = save_data_url_if_present(data.get("fileName", ""), data.get("fileData", ""), uploaded_by=user["username"])
    except ValueError as e:
        conn.close()
        return jsonify({"success": False, "message": str(e)}), 400

    if not all([title, course, semester, subject]):
        conn.close()
        return jsonify({"success": False, "message": "Title, course, semester, and subject are required."}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO exams (title, exam_type, course, semester, subject, date_str, file_name, file_url, description)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (title, exam_type, course, semester, subject, date_str, file_name, file_url, desc),
    )
    new_id = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "exam": {
            "id": new_id, "title": title, "type": exam_type, "course": course,
            "semester": semester, "subject": subject, "date": date_str,
            "fileName": file_name, "fileData": file_url, "desc": desc,
        },
    })


@app.route("/api/exams/<int:exam_id>", methods=["PATCH", "DELETE"])
@require_roles("teacher", "admin")
def exam_item(exam_id):
    conn = get_db()
    if request.method == "DELETE":
        conn.execute("DELETE FROM exams WHERE id = ?", (exam_id,))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Exam deleted."})

    data = request.get_json(silent=True) or {}
    row = conn.execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "message": "Exam not found."}), 404
    title = (data.get("title") or row["title"]).strip()
    exam_type = (data.get("type") or data.get("exam_type") or row["exam_type"]).strip()
    course = (data.get("course") or row["course"]).strip()
    semester = (data.get("semester") or row["semester"]).strip()
    subject = (data.get("subject") or row["subject"]).strip()
    desc_raw = data.get("desc") if data.get("desc") is not None else data.get("description")
    desc = (desc_raw if desc_raw is not None else row["description"]).strip()
    conn.execute(
        "UPDATE exams SET title = ?, exam_type = ?, course = ?, semester = ?, subject = ?, description = ? WHERE id = ?",
        (title, exam_type, course, semester, subject, desc, exam_id),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Exam updated."})


@app.route("/api/tickets", methods=["GET", "POST"])
def tickets_collection():
    conn = get_db()
    if request.method == "GET":
        user = get_current_user()
        if not user:
            conn.close()
            return jsonify({"success": False, "message": "Authentication required."}), 401
        if user["role"] not in ("teacher", "admin"):
            conn.close()
            return jsonify({"success": False, "message": "Forbidden: only teachers or admins can view all tickets."}), 403
        rows = conn.execute("SELECT * FROM help_tickets ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({"success": True, "tickets": [dict(r) for r in rows]})

    data = request.get_json(silent=True) or {}
    student_name = (data.get("studentName") or "").strip()
    student_email = (data.get("studentEmail") or "").strip()
    query_type = (data.get("queryType") or "").strip()
    subject_name = (data.get("subjectName") or "").strip()
    message = (data.get("message") or "").strip()
    if not all([student_name, student_email, query_type, subject_name, message]):
        conn.close()
        return jsonify({"success": False, "message": "All ticket fields are required."}), 400

    cur = conn.cursor()
    cur.execute(
        "INSERT INTO help_tickets (student_name, student_email, query_type, subject_name, message) VALUES (?, ?, ?, ?, ?)",
        (student_name, student_email, query_type, subject_name, message),
    )
    ticket_id = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "ticket_id": ticket_id, "message": "Support ticket saved successfully."})


@app.route("/api/tickets/<int:ticket_id>", methods=["PATCH"])
@require_roles("teacher", "admin")
def update_ticket_status(ticket_id):
    data = request.get_json(silent=True) or {}
    status = (data.get("status") or "Resolved").strip()
    if status not in ("Open", "In Progress", "Resolved"):
        return jsonify({"success": False, "message": "Invalid status."}), 400
    conn = get_db()
    conn.execute("UPDATE help_tickets SET status = ? WHERE id = ?", (status, ticket_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "status": status})


@app.route("/api/feedback", methods=["GET", "POST"])
def feedback_collection():
    conn = get_db()
    if request.method == "GET":
        user = get_current_user()
        if not user:
            conn.close()
            return jsonify({"success": False, "message": "Authentication required."}), 401
        if user["role"] not in ("teacher", "admin"):
            conn.close()
            return jsonify({"success": False, "message": "Forbidden: only teachers or admins can view feedback list."}), 403
        rows = conn.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({"success": True, "feedback": [dict(r) for r in rows]})

    data = request.get_json(silent=True) or {}
    portal_name = (data.get("portalName") or "General").strip()
    student_name = (data.get("studentName") or data.get("name") or "Anonymous").strip()
    student_id = (data.get("studentId") or "").strip()
    course = (data.get("course") or "").strip()
    year = (data.get("year") or "").strip()
    branch = (data.get("branch") or "").strip()
    rating = str(data.get("rating") or data.get("overallRating") or "").strip()
    notes_arr = (data.get("notesArrangement") or "").strip()
    lec_arr = (data.get("lecArrangement") or "").strip()
    teacher_content = (data.get("teacherContent") or "").strip()
    comments = (data.get("suggestion") or data.get("comments") or "").strip()

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO feedback (
            portal_name, student_name, student_id, course, year, branch,
            rating, notes_arrangement, lec_arrangement, teacher_content, comments
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (portal_name, student_name, student_id, course, year, branch, rating, notes_arr, lec_arr, teacher_content, comments),
    )
    fid = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": fid, "message": "Feedback saved successfully."})


def _row_to_student_card(row):
    return {
        "rollNo": row["roll_no"],
        "enrollNo": row["enroll_no"],
        "name": row["name"],
        "hindiName": row["hindi_name"],
        "fatherName": row["father_name"],
        "gender": row["gender"],
        "degree": row["degree"],
        "year": row["year"],
        "semester": row["semester"],
        "marks": json.loads(row["marks_json"] or "{}"),
    }


@app.route("/api/report-cards", methods=["GET", "POST"])
@require_roles("student", "teacher", "admin")
def report_cards_collection():
    user = get_current_user()
    conn = get_db()
    if request.method == "GET":
        roll_no = (request.args.get("rollNo") or "").strip()
        if user["role"] == "student":
            own_roll = (user.get("roll_no") or user["username"]).strip()
            if roll_no and roll_no != own_roll:
                conn.close()
                return jsonify({"success": False, "message": "Students can only view their own report card."}), 403
            row = conn.execute("SELECT * FROM report_cards WHERE roll_no = ?", (own_roll,)).fetchone()
            conn.close()
            if not row:
                return jsonify({"success": True, "student": None, "students": []})
            card = _row_to_student_card(row)
            return jsonify({"success": True, "student": card, "students": [card]})

        if roll_no:
            row = conn.execute("SELECT * FROM report_cards WHERE roll_no = ?", (roll_no,)).fetchone()
            conn.close()
            if not row:
                return jsonify({"success": False, "message": "Student record not found."}), 404
            return jsonify({"success": True, "student": _row_to_student_card(row)})

        rows = conn.execute("SELECT * FROM report_cards ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({"success": True, "students": [_row_to_student_card(r) for r in rows]})

    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can publish or update results."}), 403

    data = request.get_json(silent=True) or {}
    roll_no = (data.get("rollNo") or "").strip()
    name = (data.get("name") or "").strip()
    degree = (data.get("degree") or "btech").strip()
    year = str(data.get("year") or "1").strip()
    semester = str(data.get("semester") or "1").strip()
    if not roll_no or not name:
        conn.close()
        return jsonify({"success": False, "message": "Roll number and name are required."}), 400

    enroll_no = (data.get("enrollNo") or f"R{roll_no}").strip()
    hindi_name = (data.get("hindiName") or "-").strip()
    father_name = (data.get("fatherName") or "").strip()
    gender = (data.get("gender") or "M").strip()
    incoming_marks = data.get("marks") or {}
    if data.get("merge"):
        existing = conn.execute("SELECT marks_json FROM report_cards WHERE roll_no = ?", (roll_no,)).fetchone()
        if existing:
            merged = json.loads(existing["marks_json"] or "{}")
            merged.update(incoming_marks)
            incoming_marks = merged
    marks_json = json.dumps(incoming_marks)

    conn.execute(
        """
        INSERT INTO report_cards (roll_no, enroll_no, name, hindi_name, father_name, gender, degree, year, semester, marks_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(roll_no) DO UPDATE SET
            enroll_no=excluded.enroll_no, name=excluded.name, hindi_name=excluded.hindi_name,
            father_name=excluded.father_name, gender=excluded.gender, degree=excluded.degree,
            year=excluded.year, semester=excluded.semester, marks_json=excluded.marks_json,
            updated_at=CURRENT_TIMESTAMP
        """,
        (roll_no, enroll_no, name, hindi_name, father_name, gender, degree, year, semester, marks_json),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Report card saved successfully."})


@app.route("/api/report-cards/<roll_no>", methods=["DELETE"])
@require_roles("teacher", "admin")
def delete_report_card(roll_no):
    conn = get_db()
    conn.execute("DELETE FROM report_cards WHERE roll_no = ?", (roll_no.strip(),))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Report card deleted."})


@app.route("/api/report-cards/<roll_no>/pdf", methods=["GET"])
@require_roles("student", "teacher", "admin")
def download_report_card_pdf(roll_no):
    user = get_current_user()
    target_roll = roll_no.strip()
    if user["role"] == "student":
        own_roll = (user.get("roll_no") or user["username"]).strip()
        if target_roll != own_roll:
            return jsonify({"success": False, "message": "Students can only download their own report card."}), 403
    conn = get_db()
    row = conn.execute("SELECT * FROM report_cards WHERE roll_no = ?", (target_roll,)).fetchone()
    conn.close()
    if not row:
        abort(404)
    marks = json.loads(row["marks_json"] or "{}")
    lines = [f"{code}: Internal={m.get('internal', 0)}, External={m.get('external', 0)}, Total={int(m.get('internal', 0)) + int(m.get('external', 0))}" for code, m in marks.items()]
    topic = " | ".join(lines) if lines else "No subject marks recorded."
    pdf_bytes = build_study_guide_pdf(
        row["roll_no"],
        f"Report Card - {row['name']} (Sem {row['semester']})",
        f"Degree: {row['degree'].upper()} | Enrollment: {row['enroll_no']}",
        topic,
        "EduSphere Official Academic Result",
    )
    safe_fname = secure_filename(f"ReportCard_{row['roll_no']}.pdf") or "ReportCard.pdf"
    return Response(pdf_bytes, mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="{safe_fname}"'})


@app.route("/api/applications", methods=["GET", "POST"])
def applications_collection():
    conn = get_db()
    if request.method == "GET":
        user = get_current_user()
        if not user:
            conn.close()
            return jsonify({"success": False, "message": "Authentication required."}), 401
        if user["role"] not in ("teacher", "admin"):
            conn.close()
            return jsonify({"success": False, "message": "Forbidden."}), 403
        rows = conn.execute("SELECT * FROM course_applications ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({"success": True, "applications": [dict(r) for r in rows]})

    data = request.get_json(silent=True) or {}
    fullname = (data.get("fullname") or "").strip()
    email = (data.get("email") or "").strip()
    phone = (data.get("phone") or "").strip()
    program = (data.get("program") or "MBA").strip()
    branch = (data.get("branch") or "").strip()
    qualifications = (data.get("qualifications") or "").strip()
    statement = (data.get("statement") or "").strip()
    if not all([fullname, email, phone, branch]):
        conn.close()
        return jsonify({"success": False, "message": "Name, email, phone, and specialization are required."}), 400

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO course_applications (fullname, email, phone, program, branch, qualifications, statement)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (fullname, email, phone, program, branch, qualifications, statement),
    )
    app_id = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": app_id, "message": "Application submitted successfully!"})


@app.route("/api/subjects", methods=["GET", "POST"])
def subjects_collection():
    conn = get_db()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM subjects ORDER BY id DESC").fetchall()
        conn.close()
        return jsonify({"success": True, "subjects": [dict(r) for r in rows]})

    user = get_current_user()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can modify subjects."}), 403

    data = request.get_json(silent=True) or {}
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO subjects (semester, code, subject_name, department, subject_type, lecture_link, notes_link)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            data.get("semester", ""), data.get("code", ""), data.get("subject_name", ""),
            data.get("department", ""), data.get("subject_type", "Theory"),
            data.get("lecture_link", ""), data.get("notes_link", ""),
        ),
    )
    sid = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"success": True, "id": sid})


@app.route("/api/kv", methods=["GET"])
def kv_list():
    user = get_current_user()
    is_staff = bool(user and user["role"] in ("teacher", "admin"))
    return jsonify({"success": True, "data": load_all_kv(include_private=is_staff)})


@app.route("/api/kv/<path:store_key>", methods=["GET", "PUT", "DELETE"])
def kv_item(store_key):
    conn = get_db()
    if request.method == "GET":
        if _is_private_kv_key(store_key):
            user = get_current_user()
            if not user:
                conn.close()
                return jsonify({"success": False, "message": "Authentication required."}), 401
            if user["role"] not in ("teacher", "admin"):
                conn.close()
                return jsonify({"success": False, "message": "Forbidden: private student records."}), 403
        row = conn.execute("SELECT value_json FROM kv_store WHERE store_key = ?", (store_key,)).fetchone()
        conn.close()
        if not row:
            return jsonify({"success": True, "value": None})
        return jsonify({"success": True, "value": json.loads(row["value_json"])})

    user = get_current_user()
    if not user:
        conn.close()
        return jsonify({"success": False, "message": "Authentication required."}), 401
    if user["role"] not in ("teacher", "admin"):
        conn.close()
        return jsonify({"success": False, "message": "Only teachers or admins can update portal resources."}), 403

    if request.method == "DELETE":
        conn.execute("DELETE FROM kv_store WHERE store_key = ?", (store_key,))
        conn.commit()
        conn.close()
        return jsonify({"success": True})

    data = request.get_json(silent=True) or {}
    value = data.get("value")
    if value is None:
        conn.close()
        return jsonify({"success": False, "message": "Missing value"}), 400
    value_json = value if isinstance(value, str) else json.dumps(value)
    conn.execute(
        """
        INSERT INTO kv_store (store_key, value_json, updated_at)
        VALUES (?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(store_key) DO UPDATE SET value_json=excluded.value_json, updated_at=CURRENT_TIMESTAMP
        """,
        (store_key, value_json),
    )
    conn.commit()
    conn.close()
    return jsonify({"success": True})


# =========================================================
# SHARED CLIENT BRIDGE SCRIPT (CSRF + RBAC-AWARE NAVBAR)
# =========================================================

PORTAL_BRIDGE_JS = r"""
(function () {
  if (window.__PORTAL_BRIDGE_LOADED__) return;
  window.__PORTAL_BRIDGE_LOADED__ = true;

  // 1. Attach X-CSRF-Token automatically on same-origin mutating fetch calls
  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    init = init || {};
    const method = (init.method || 'GET').toUpperCase();
    const urlStr = typeof input === 'string' ? input : (input && input.url) || '';
    const isSameOrigin = !urlStr.startsWith('http') || urlStr.startsWith(window.location.origin);
    if (isSameOrigin && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && window.__PORTAL_CSRF__) {
      const headers = new Headers(init.headers || {});
      if (!headers.has('X-CSRF-Token')) {
        headers.set('X-CSRF-Token', window.__PORTAL_CSRF__);
      }
      init.headers = headers;
    }
    return origFetch.call(this, input, init);
  };

  // 2. Hydrate localStorage synchronously from SQLite snapshot injected by Flask
  try {
    const kv = window.__PORTAL_KV__ || {};
    Object.keys(kv).forEach((k) => {
      const val = typeof kv[k] === 'string' ? kv[k] : JSON.stringify(kv[k]);
      Storage.prototype.setItem.call(window.localStorage, k, val);
    });
  } catch (e) {}

  // 3. Sync teacher/admin localStorage writes back to SQLite (/api/kv/<key>)
  const origSetItem = Storage.prototype.setItem;
  const origRemoveItem = Storage.prototype.removeItem;
  const syncTimers = {};

  Storage.prototype.setItem = function (key, value) {
    origSetItem.call(this, key, value);
    const user = window.__PORTAL_USER__ || {};
    if (this === window.localStorage && key && !key.startsWith('__') && (user.role === 'teacher' || user.role === 'admin')) {
      clearTimeout(syncTimers[key]);
      syncTimers[key] = setTimeout(() => {
        fetch('/api/kv/' + encodeURIComponent(key), {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ value: String(value) }),
        }).catch(() => {});
      }, 150);
    }
  };

  Storage.prototype.removeItem = function (key) {
    origRemoveItem.call(this, key);
    const user = window.__PORTAL_USER__ || {};
    if (this === window.localStorage && key && (user.role === 'teacher' || user.role === 'admin')) {
      fetch('/api/kv/' + encodeURIComponent(key), { method: 'DELETE' }).catch(() => {});
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    const pageName = (window.__PORTAL_PAGE__ || '').toLowerCase();
    const user = window.__PORTAL_USER__ || {};

    // Inject RBAC-aware compact navigation bar
    if (!document.getElementById('edusphere-quick-nav') && pageName !== 'student portal.html') {
      const bar = document.createElement('div');
      bar.id = 'edusphere-quick-nav';
      bar.style.cssText = [
        'position:sticky', 'top:0', 'z-index:9999',
        'background:rgba(15,23,42,0.95)', 'backdrop-filter:blur(10px)',
        'border-bottom:1px solid #334155', 'padding:8px 16px',
        'display:flex', 'flex-wrap:wrap', 'align-items:center',
        'justify-content:space-between', 'gap:8px',
        'font-family:Segoe UI,system-ui,sans-serif', 'font-size:13px', 'color:#f8fafc'
      ].join(';');

      let rightControls = '';
      if (user.role === 'admin') {
        rightControls = `<a href="/admin.html" style="background:#7c3aed;color:#fff;padding:4px 12px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Admin Panel (${user.username})</a>
          <a href="/dashboard.html" style="background:#059669;color:#fff;padding:4px 10px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Teacher Portal</a>`;
      } else if (user.role === 'teacher') {
        rightControls = `<a href="/dashboard.html" style="background:#059669;color:#fff;padding:4px 12px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Teacher Dashboard (${user.username})</a>`;
      } else if (user.role === 'student') {
        rightControls = `<a href="/student_dashboard.html" style="background:#2563eb;color:#fff;padding:4px 12px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Student Dashboard (${user.username})</a>`;
      } else {
        rightControls = `<a href="/student.html" style="background:#2563eb;color:#fff;padding:4px 10px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Student Login</a>
          <a href="/teacher-login.html" style="background:#334155;color:#e2e8f0;padding:4px 10px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Teacher Login</a>
          <a href="/admin-login.html" style="background:#1e293b;color:#cbd5e1;border:1px solid #475569;padding:4px 10px;border-radius:999px;text-decoration:none;font-weight:600;font-size:12px;">Admin</a>`;
      }

      bar.innerHTML = `
        <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
          <a href="/" style="color:#38bdf8;font-weight:800;text-decoration:none;font-size:14px;">🎓 EduSphere</a>
          <a href="/courses.html" style="color:#cbd5e1;text-decoration:none;">Courses</a>
          <a href="/attendance.html" style="color:#34d399;text-decoration:none;font-weight:600;">Attendance Portal</a>
          <a href="/notice portal .html" style="color:#cbd5e1;text-decoration:none;">Notices</a>
          <a href="/exam portal .html" style="color:#cbd5e1;text-decoration:none;">Exams</a>
          <a href="/student report card.html" style="color:#cbd5e1;text-decoration:none;">Report Card</a>
          <a href="/HELP DESK.HTML" style="color:#cbd5e1;text-decoration:none;">Help Desk</a>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">${rightControls}</div>
      `;
      document.body.insertBefore(bar, document.body.firstChild);
    }

    // Hide teacher-only publisher/upload controls on shared portals when user is not teacher/admin
    if (user.role !== 'teacher' && user.role !== 'admin') {
      ['btn-publisher', 'btn-admin', 'btnTeacherMode'].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.style.display = 'none';
      });
    }

    // Bind feedback forms to /api/feedback
    if (pageName.includes('feedback') || pageName.includes('thank you')) {
      document.querySelectorAll('form').forEach((form) => {
        if (form.dataset.apiBound) return;
        form.dataset.apiBound = '1';
        form.addEventListener('submit', () => {
          const val = (selectors) => {
            for (const s of selectors) {
              const el = form.querySelector(s) || document.getElementById(s.replace('#', ''));
              if (el && el.value !== undefined) return el.value;
            }
            return '';
          };
          const checkedVal = (name) => {
            const el = form.querySelector(`input[name="${name}"]:checked`);
            return el ? el.value : '';
          };
          fetch('/api/feedback', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              portalName: document.title || pageName,
              studentName: val(['#studentName', '#name']),
              studentId: val(['#studentId']),
              course: val(['#course']),
              year: val(['#year', '#btechYear', '#bcaYear', '#bcomYear', '#bbaYear', '#mtechYear', '#bpharmYear']),
              branch: val(['#branch', '#btechBranch', '#bcaBranch', '#bcomBranch', '#bbaBranch', '#mtechBranch', '#bpharmBranch']),
              rating: checkedVal('rating') || val(['#overallRating']),
              notesArrangement: checkedVal('notesArrangement'),
              lecArrangement: checkedVal('lecArrangement'),
              teacherContent: checkedVal('teacherContent'),
              suggestion: val(['#suggestionBox', '#suggestion', '#comments']),
            }),
          }).catch(() => {});
        });
      });
    }
  });
})();
"""


@app.route("/portal-bridge.js")
def portal_bridge_js():
    return Response(PORTAL_BRIDGE_JS, mimetype="application/javascript")


# =========================================================
# DASHBOARDS, ADMIN PORTAL & APPLICATION TEMPLATES
# =========================================================

COURSE_PAGE_MAP = {
    "BTech": "/btech branch.html", "B.Tech": "/btech branch.html",
    "MTech": "/MTECH HOME PAGE.HTML", "M.Tech": "/MTECH HOME PAGE.HTML",
    "BCA": "/bca.html", "BBA": "/bba.html", "MBA": "/mba.html",
    "BCom": "/bcom.html", "B.Com": "/bcom.html",
    "B Pharma": "/B PHARAMA COURSE.HTML", "B.Pharma": "/B PHARAMA COURSE.HTML",
}

ATTENDANCE_PAGE_MAP = {
    "BTech": "/Attendece 1st year portal .HTML",
    "MTech": "/attendence tracer of mtech 1st year.html",
    "BCA": "/attendence tracker of bca.html",
    "BBA": "/attendence tracker of bba.html",
    "BCom": "/attendence tracker of bcom.html",
    "B.Com": "/attendence tracker of bcom.html",
    "B Pharma": "/attendence tracker of b pharma.html",
    "MBA": "/mba.html",
}

STUDENT_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Student Dashboard - EduSphere</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
  <div class="flex min-h-screen">
    <aside class="w-64 bg-slate-900 border-r border-slate-800 p-5 hidden md:flex flex-col justify-between">
      <div class="space-y-6">
        <div>
          <a href="/" class="text-xl font-extrabold text-sky-400 block">🎓 EduSphere</a>
          <p class="text-xs text-slate-400 mt-1">Student Workspace</p>
        </div>
        <nav class="space-y-1 text-sm">
          <button onclick="showSection('overview')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl bg-sky-500/15 text-sky-300 font-semibold">🏠 Overview & Progress</button>
          <button onclick="showSection('materials')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📚 Notes, PDFs & Videos</button>
          <button onclick="showSection('assignments')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📝 Assignments</button>
          <button onclick="showSection('attendance')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📅 My Attendance</button>
          <button onclick="showSection('results')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📊 My Results</button>
          <button onclick="showSection('exams')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">🧾 Exam Papers</button>
          <button onclick="showSection('notices')" class="nav-tab w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📢 Notices</button>
          <a href="/attendance.html" class="block px-3 py-2.5 rounded-xl text-emerald-300 hover:bg-slate-800 font-semibold">✅ Attendance Portal</a>
          <a href="{{ course_link }}" class="block px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">🧭 Branch Subject Pages</a>
          <a href="/final feedback and thank you page.html" class="block px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">⭐ Feedback Portal</a>
          <a href="/HELP DESK.HTML" class="block px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">🆘 Help Desk</a>
        </nav>
      </div>
      <button onclick="logout()" class="w-full bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold py-2.5 rounded-xl transition">Sign Out</button>
    </aside>

    <div class="flex-1 flex flex-col">
      <header class="bg-slate-900/90 border-b border-slate-800 px-6 py-4 flex flex-wrap justify-between items-center gap-4">
        <div>
          <h1 class="text-lg font-bold">Welcome, {{ user.fullname }}</h1>
          <p class="text-xs text-slate-400">ID: {{ user.username }} · {{ user.course }} ({{ user.year }}) · {{ user.specialization }}</p>
        </div>
        <div class="flex items-center gap-2 md:hidden">
          <a href="/" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800">Home</a>
          <button onclick="logout()" class="text-xs px-3 py-1.5 rounded-lg bg-rose-600 font-bold">Logout</button>
        </div>
      </header>
      <div class="flex md:hidden gap-2 overflow-x-auto px-4 py-2 bg-slate-900/60 border-b border-slate-800 text-xs">
        <button onclick="showSection('overview')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Overview</button>
        <button onclick="showSection('materials')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Materials</button>
        <button onclick="showSection('assignments')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Assignments</button>
        <button onclick="showSection('attendance')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Attendance</button>
        <button onclick="showSection('results')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Results</button>
        <button onclick="showSection('exams')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Exams</button>
        <button onclick="showSection('notices')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Notices</button>
        <a href="/attendance.html" class="shrink-0 px-3 py-1.5 rounded-lg bg-emerald-700">Attendance Portal</a>
      </div>

      <main class="p-6 max-w-6xl w-full mx-auto space-y-6">
        <div id="toast" class="hidden p-3 rounded-xl text-sm font-semibold"></div>

        <!-- OVERVIEW -->
        <section id="sec-overview" class="space-y-6">
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
              <p class="text-xs text-slate-400 uppercase font-bold">My Attendance</p>
              <p class="text-3xl font-extrabold text-emerald-400 mt-1" id="statAttPct">{{ att_summary.percentage }}%</p>
              <p class="text-xs text-slate-500 mt-1">{{ att_summary.present }} / {{ att_summary.total }} classes attended</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
              <p class="text-xs text-slate-400 uppercase font-bold">Assignments Submitted</p>
              <p class="text-3xl font-extrabold text-sky-400 mt-1">{{ submitted_count }} / {{ total_assignments }}</p>
              <p class="text-xs text-slate-500 mt-1">Coursework progress</p>
            </div>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
              <p class="text-xs text-slate-400 uppercase font-bold">Course Resources</p>
              <p class="text-3xl font-extrabold text-purple-400 mt-1">{{ materials|length }}</p>
              <p class="text-xs text-slate-500 mt-1">Uploaded materials & videos</p>
            </div>
          </div>

          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-base mb-3">Quick Links</h2>
            <div class="flex flex-wrap gap-3">
              <a href="{{ course_link }}" class="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-xs font-bold">Open {{ user.course }} Portal</a>
              <a href="/btech 2nd year subject.html" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold">B.Tech 2nd Year Branches</a>
              <a href="/exam portal .html" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold">Exam & PYQ Portal</a>
              <a href="/final feedback and thank you page.html" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold">Submit Feedback</a>
            </div>
          </div>
        </section>

        <!-- MATERIALS -->
        <section id="sec-materials" class="hidden space-y-4">
          <div class="flex flex-wrap justify-between items-center gap-3">
            <h2 class="text-xl font-bold">Subject & Unit Materials</h2>
            <input id="matSearch" oninput="filterMaterials()" type="text" placeholder="Search subject, unit, or title..." class="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-sm outline-none focus:border-sky-500">
          </div>
          <div id="materialsList" class="grid grid-cols-1 md:grid-cols-2 gap-4">
            {% for m in materials %}
            <div class="mat-card bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-2" data-search="{{ (m.title ~ ' ' ~ m.subject_name ~ ' ' ~ m.subject_code ~ ' ' ~ m.unit_name)|lower }}">
              <div class="flex justify-between items-center text-xs">
                <span class="px-2.5 py-1 rounded-full bg-sky-500/15 text-sky-300 font-semibold">{{ m.subject_code or m.course }} · {{ m.unit_name }}</span>
                <span class="text-slate-500">By {{ m.uploaded_by }}</span>
              </div>
              <h3 class="font-bold text-base">{{ m.title }}</h3>
              <p class="text-xs text-slate-400">{{ m.subject_name }}</p>
              <div class="flex flex-wrap gap-2 pt-2">
                {% if m.file_url %}
                <a href="{{ m.file_url }}" target="_blank" class="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-bold">📄 Download / View File</a>
                {% endif %}
                {% if m.video_url %}
                <a href="{{ m.video_url }}" target="_blank" rel="noopener" class="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-xs font-bold">▶ Watch Video</a>
                {% endif %}
              </div>
            </div>
            {% else %}
            <p class="text-sm text-slate-400 col-span-2">No materials uploaded yet for {{ user.course }}. Check your branch page or ask faculty to upload.</p>
            {% endfor %}
          </div>
        </section>

        <!-- ASSIGNMENTS -->
        <section id="sec-assignments" class="hidden space-y-4">
          <h2 class="text-xl font-bold">Assignments & Submissions</h2>
          <div id="assignmentsList" class="space-y-4">Loading assignments...</div>
        </section>

        <!-- ATTENDANCE -->
        <section id="sec-attendance" class="hidden space-y-4">
          <h2 class="text-xl font-bold">My Attendance Records ({{ att_summary.percentage }}%)</h2>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden">
            <table class="w-full text-left text-sm">
              <thead class="bg-slate-950 text-xs uppercase text-slate-400">
                <tr><th class="p-3">Date</th><th class="p-3">Subject</th><th class="p-3">Status</th><th class="p-3">Marked By</th></tr>
              </thead>
              <tbody>
                {% for r in attendance_records %}
                <tr class="border-t border-slate-800">
                  <td class="p-3">{{ r.date_str }}</td>
                  <td class="p-3">{{ r.subject_name }}</td>
                  <td class="p-3"><span class="px-2.5 py-1 rounded-full text-xs font-bold {{ 'bg-emerald-500/20 text-emerald-300' if r.status == 'Present' else 'bg-rose-500/20 text-rose-300' }}">{{ r.status }}</span></td>
                  <td class="p-3 text-slate-400 text-xs">{{ r.marked_by }}</td>
                </tr>
                {% else %}
                <tr><td colspan="4" class="p-6 text-center text-slate-500">No attendance records marked for {{ user.username }} yet.</td></tr>
                {% endfor %}
              </tbody>
            </table>
          </div>
        </section>

        <!-- RESULTS -->
        <section id="sec-results" class="hidden space-y-4">
          <div class="flex flex-wrap justify-between items-center gap-3">
            <h2 class="text-xl font-bold">My Results & Report Card</h2>
            {% if report_card %}
            <a href="/api/report-cards/{{ report_card.rollNo }}/pdf" class="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-xs font-bold">⬇ Download Report Card PDF</a>
            {% endif %}
          </div>
          {% if report_card %}
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
            <div class="flex flex-wrap justify-between gap-2 text-sm">
              <div><strong>Name:</strong> {{ report_card.name }} · <strong>Roll No:</strong> {{ report_card.rollNo }}</div>
              <div><strong>Degree:</strong> {{ report_card.degree|upper }} · <strong>Semester:</strong> {{ report_card.semester }}</div>
            </div>
            <table class="w-full text-left text-sm border border-slate-800">
              <thead class="bg-slate-950 text-xs uppercase text-slate-400">
                <tr><th class="p-3">Subject Code</th><th class="p-3">Internal</th><th class="p-3">External</th><th class="p-3">Total</th></tr>
              </thead>
              <tbody>
                {% for code, m in report_card.marks.items() %}
                <tr class="border-t border-slate-800">
                  <td class="p-3 font-bold">{{ code }}</td>
                  <td class="p-3">{{ m.internal }}</td>
                  <td class="p-3">{{ m.external }}</td>
                  <td class="p-3 font-bold text-sky-400">{{ m.internal + m.external }}</td>
                </tr>
                {% endfor %}
              </tbody>
            </table>
          </div>
          {% else %}
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 text-sm text-slate-400">
            No report card published for your Roll Number ({{ user.username }}) yet.
          </div>
          {% endif %}
        </section>

        <!-- EXAMS -->
        <section id="sec-exams" class="hidden space-y-4">
          <div class="flex flex-wrap justify-between items-center gap-3">
            <h2 class="text-xl font-bold">Examination Papers & Quizzes</h2>
            <a href="/exam portal .html" class="text-xs text-sky-400 underline">Open Full Exam Portal →</a>
          </div>
          <div class="space-y-3">
            {% for ex in exams %}
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
              <div class="flex justify-between text-xs text-slate-400 mb-1">
                <span class="font-bold text-indigo-400">{{ ex.exam_type }} · {{ ex.course }} ({{ ex.semester }})</span>
                <span>{{ ex.date_str }}</span>
              </div>
              <h3 class="font-bold text-base">{{ ex.title }}</h3>
              <p class="text-xs text-slate-400 mt-1">{{ ex.subject }} — {{ ex.description }}</p>
              {% if ex.file_url %}<a href="{{ ex.file_url }}" target="_blank" class="inline-block mt-2 text-xs text-sky-400 underline">📎 Download Paper</a>{% endif %}
            </div>
            {% else %}
            <p class="text-sm text-slate-400">No exam papers published yet.</p>
            {% endfor %}
          </div>
        </section>

        <!-- NOTICES -->
        <section id="sec-notices" class="hidden space-y-4">
          <h2 class="text-xl font-bold">Academic & Placement Notices</h2>
          <div class="space-y-3">
            {% for n in notices %}
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
              <div class="flex justify-between text-xs text-slate-400 mb-1">
                <span class="font-bold text-sky-400">{{ n.category }} · {{ n.course }}</span>
                <span>{{ n.date_str }}</span>
              </div>
              <h3 class="font-bold text-base">{{ n.title }}</h3>
              <p class="text-sm text-slate-300 mt-1">{{ n.content }}</p>
              {% if n.file_url %}<a href="{{ n.file_url }}" target="_blank" class="inline-block mt-2 text-xs text-sky-400 underline">📎 Attachment</a>{% endif %}
            </div>
            {% endfor %}
          </div>
        </section>
      </main>
    </div>
  </div>

  <script>
    const CSRF = {{ csrf_token|tojson }};
    function showToast(msg, ok=true) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.className = 'p-3 rounded-xl text-sm font-semibold ' + (ok ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'bg-rose-500/20 text-rose-300 border border-rose-500/40');
      t.classList.remove('hidden');
      setTimeout(() => t.classList.add('hidden'), 4000);
    }
    function showSection(name) {
      ['overview','materials','assignments','attendance','results','exams','notices'].forEach(s => {
        document.getElementById('sec-' + s).classList.toggle('hidden', s !== name);
      });
      if (name === 'assignments') loadAssignments();
    }
    function filterMaterials() {
      const q = document.getElementById('matSearch').value.toLowerCase();
      document.querySelectorAll('.mat-card').forEach(el => {
        el.style.display = el.dataset.search.includes(q) ? '' : 'none';
      });
    }
    async function loadAssignments() {
      const wrap = document.getElementById('assignmentsList');
      const res = await fetch('/api/assignments');
      const data = await res.json();
      if (!data.success || !data.assignments.length) {
        wrap.innerHTML = '<div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 text-sm text-slate-400">No assignments posted yet.</div>';
        return;
      }
      wrap.innerHTML = data.assignments.map(a => {
        const sub = a.my_submission;
        return `<div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
          <div class="flex flex-wrap justify-between gap-2 text-xs">
            <span class="px-2.5 py-1 rounded-full bg-indigo-500/20 text-indigo-300 font-bold">${a.subject_name} · ${a.course}</span>
            <span class="text-amber-300 font-semibold">Due: ${a.due_date}</span>
          </div>
          <h3 class="font-bold text-base">${a.title}</h3>
          <p class="text-sm text-slate-300">${a.description}</p>
          ${sub ? `<div class="bg-emerald-950/50 border border-emerald-500/30 rounded-xl p-3 text-xs space-y-1">
            <div class="font-bold text-emerald-300">Status: ${sub.status} ${sub.grade ? '· Grade: ' + sub.grade : ''}</div>
            ${sub.submission_text ? `<div class="text-slate-300">Answer: ${sub.submission_text}</div>` : ''}
            ${sub.file_url ? `<div><a href="${sub.file_url}" target="_blank" class="text-sky-400 underline">📎 ${sub.file_name}</a></div>` : ''}
            ${sub.teacher_feedback ? `<div class="text-amber-300">Feedback: ${sub.teacher_feedback}</div>` : ''}
          </div>` : ''}
          <form onsubmit="submitAssignment(event, ${a.id})" class="flex flex-col sm:flex-row gap-2 pt-2">
            <input type="text" name="submission_text" placeholder="Enter your answer or notes link..." class="flex-1 px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-xs">
            <input type="file" name="file" class="text-xs text-slate-400">
            <button type="submit" class="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-xs font-bold">${sub ? 'Resubmit' : 'Submit'}</button>
          </form>
        </div>`;
      }).join('');
    }
    async function submitAssignment(e, id) {
      e.preventDefault();
      const fd = new FormData(e.target);
      const res = await fetch('/api/assignments/' + id + '/submit', { method: 'POST', headers: { 'X-CSRF-Token': CSRF }, body: fd });
      const data = await res.json();
      showToast(data.message || 'Done', res.ok && data.success);
      if (res.ok && data.success) loadAssignments();
    }
    async function logout() {
      await fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': CSRF } });
      window.location.href = '/student.html';
    }
  </script>
</body>
</html>"""

TEACHER_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Teacher Portal Dashboard - EduSphere</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
  <div class="flex min-h-screen">
    <aside class="w-64 bg-slate-900 border-r border-slate-800 p-5 hidden md:flex flex-col justify-between">
      <div class="space-y-6">
        <div>
          <a href="/" class="text-xl font-extrabold text-emerald-400">🎓 EduSphere Faculty</a>
          <p class="text-xs text-slate-400 mt-1">Teacher Control Center</p>
        </div>
        <nav class="space-y-1 text-sm">
          <button onclick="showTab('overview')" class="w-full text-left px-3 py-2.5 rounded-xl bg-emerald-500/15 text-emerald-300 font-semibold">🏠 Overview & Students</button>
          <button onclick="showTab('materials')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📚 Upload Materials</button>
          <button onclick="showTab('assignments')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📝 Assignments & Review</button>
          <button onclick="showTab('attendance')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📅 Update Attendance</button>
          <button onclick="showTab('results')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📊 Upload Results</button>
          <button onclick="showTab('exams')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📝 Exam Papers & Quizzes</button>
          <button onclick="showTab('notices')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">📢 Publish Notices</button>
          <button onclick="showTab('tickets')" class="w-full text-left px-3 py-2.5 rounded-xl text-slate-300 hover:bg-slate-800">🆘 Tickets & Feedback</button>
          <a href="/attendance.html" class="block px-3 py-2.5 rounded-xl text-sky-300 hover:bg-slate-800 font-semibold">📆 Attendance Portal</a>
          <a href="/HELP DESK.HTML" class="block px-3 py-2.5 rounded-xl text-amber-300 hover:bg-slate-800 font-semibold">🛟 Full Help Desk</a>
          {% if user.role == 'admin' %}
          <a href="/admin.html" class="block px-3 py-2.5 rounded-xl text-purple-300 hover:bg-slate-800 font-semibold">🛡️ Admin Panel</a>
          {% endif %}
        </nav>
      </div>
      <button onclick="logout()" class="w-full bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold py-2.5 rounded-xl transition">Sign Out</button>
    </aside>

    <div class="flex-1 flex flex-col">
      <header class="bg-slate-900/90 border-b border-slate-800 px-6 py-4 flex flex-wrap justify-between items-center gap-4">
        <div>
          <h1 class="text-lg font-bold">{{ user.fullname }}</h1>
          <p class="text-xs text-slate-400">Faculty ID: {{ user.username }} · Role: {{ user.role|upper }} · {{ user.course }} ({{ user.year }}) · {{ user.specialization }}</p>
        </div>
        <div class="flex items-center gap-2 md:hidden">
          <a href="/" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800">Home</a>
          <button onclick="logout()" class="text-xs px-3 py-1.5 rounded-lg bg-rose-600 font-bold">Logout</button>
        </div>
      </header>
      <div class="flex md:hidden gap-2 overflow-x-auto px-4 py-2 bg-slate-900/60 border-b border-slate-800 text-xs">
        <button onclick="showTab('overview')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Students</button>
        <button onclick="showTab('materials')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Materials</button>
        <button onclick="showTab('assignments')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Assignments</button>
        <button onclick="showTab('attendance')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Attendance</button>
        <button onclick="showTab('results')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Results</button>
        <button onclick="showTab('exams')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Exams</button>
        <button onclick="showTab('notices')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Notices</button>
        <button onclick="showTab('tickets')" class="shrink-0 px-3 py-1.5 rounded-lg bg-slate-800">Tickets</button>
        <a href="/attendance.html" class="shrink-0 px-3 py-1.5 rounded-lg bg-sky-600/30 text-sky-300">Attendance Portal</a>
        <a href="/HELP DESK.HTML" class="shrink-0 px-3 py-1.5 rounded-lg bg-amber-600/30 text-amber-300">Help Desk</a>
      </div>

      <main class="p-6 max-w-7xl w-full mx-auto space-y-6">
        <div id="toast" class="hidden p-3 rounded-xl text-sm font-semibold"></div>

        <!-- OVERVIEW & ASSIGNED STUDENTS -->
        <section id="tab-overview" class="space-y-6">
          <div class="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5"><p class="text-xs text-slate-400 uppercase font-bold">Students</p><p class="text-3xl font-extrabold text-sky-400 mt-1">{{ stats.students }}</p></div>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5"><p class="text-xs text-slate-400 uppercase font-bold">Materials</p><p class="text-3xl font-extrabold text-emerald-400 mt-1">{{ stats.materials }}</p></div>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5"><p class="text-xs text-slate-400 uppercase font-bold">Assignments</p><p class="text-3xl font-extrabold text-purple-400 mt-1">{{ stats.assignments }}</p></div>
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5"><p class="text-xs text-slate-400 uppercase font-bold">Open Tickets</p><p class="text-3xl font-extrabold text-rose-400 mt-1">{{ stats.tickets }}</p></div>
          </div>

          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Registered Students ({{ students|length }})</h2>
            <div class="overflow-x-auto">
              <table class="w-full text-left text-sm">
                <thead class="bg-slate-950 text-xs uppercase text-slate-400">
                  <tr><th class="p-3">ID / Roll No</th><th class="p-3">Name</th><th class="p-3">Course / Year</th><th class="p-3">Specialization</th><th class="p-3">Email</th></tr>
                </thead>
                <tbody>
                  {% for s in students %}
                  <tr class="border-t border-slate-800">
                    <td class="p-3 font-bold text-sky-400">{{ s.username }}</td>
                    <td class="p-3">{{ s.fullname }}</td>
                    <td class="p-3">{{ s.course }} ({{ s.year }})</td>
                    <td class="p-3 text-slate-400">{{ s.specialization }}</td>
                    <td class="p-3 text-slate-400 text-xs">{{ s.email }}</td>
                  </tr>
                  {% else %}
                  <tr><td colspan="5" class="p-6 text-center text-slate-500">No students registered yet.</td></tr>
                  {% endfor %}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <!-- UPLOAD MATERIALS -->
        <section id="tab-materials" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Upload Study Material (PDF / Notes / Video)</h2>
            <form id="matForm" onsubmit="uploadMaterial(event)" class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <input name="title" required placeholder="Material Title (e.g. Unit 1 Notes)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input name="subject_name" required placeholder="Subject Name (e.g. Data Structures)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input name="subject_code" placeholder="Subject Code (e.g. KCS301)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <select name="course" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="BTech">BTech</option><option value="MTech">MTech</option><option value="BCA">BCA</option>
                <option value="BBA">BBA</option><option value="BCom">BCom</option><option value="MBA">MBA</option><option value="B Pharma">B Pharma</option>
              </select>
              <input name="unit_name" value="Unit 1" placeholder="Unit (e.g. Unit 1)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input name="video_url" placeholder="Optional YouTube / Video URL" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input type="file" name="file" class="sm:col-span-2 text-xs text-slate-300">
              <button type="submit" class="sm:col-span-2 bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-2.5 rounded-xl text-sm">Publish Material</button>
            </form>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3" id="teacherMaterialsList"></div>
        </section>

        <!-- ASSIGNMENTS -->
        <section id="tab-assignments" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Create Assignment</h2>
            <form onsubmit="createAssignment(event)" class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <input id="asTitle" required placeholder="Assignment Title" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="asSubject" required placeholder="Subject Name" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <select id="asCourse" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="BTech">BTech</option><option value="MTech">MTech</option><option value="BCA">BCA</option>
                <option value="BBA">BBA</option><option value="BCom">BCom</option><option value="MBA">MBA</option><option value="B Pharma">B Pharma</option>
              </select>
              <input id="asDue" type="date" required class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <textarea id="asDesc" required rows="2" placeholder="Instructions..." class="sm:col-span-2 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></textarea>
              <button type="submit" class="sm:col-span-2 bg-blue-600 hover:bg-blue-500 font-bold py-2.5 rounded-xl text-sm">Publish Assignment</button>
            </form>
          </div>
          <div id="teacherAssignmentsList" class="space-y-4"></div>
        </section>

        <!-- ATTENDANCE -->
        <section id="tab-attendance" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
            <div class="flex flex-wrap justify-between items-center gap-3">
              <h2 class="font-bold text-lg">Mark Student Attendance</h2>
              <a href="/attendance.html" class="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-xs font-bold text-white">Open Dedicated Attendance Portal →</a>
            </div>
            <form onsubmit="markAttendance(event)" class="grid grid-cols-1 sm:grid-cols-4 gap-3">
              <input id="attStu" required placeholder="Student Username / Roll No" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="attSub" required placeholder="Subject Name" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="attDate" type="date" required class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <select id="attStatus" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="Present">Present</option><option value="Absent">Absent</option>
              </select>
              <button type="submit" class="sm:col-span-4 bg-emerald-600 hover:bg-emerald-500 font-bold py-2.5 rounded-xl text-sm">Save Attendance</button>
            </form>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6" id="teacherAttList">Loading attendance...</div>
        </section>

        <!-- RESULTS -->
        <section id="tab-results" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
            <div class="flex justify-between items-center">
              <h2 class="font-bold text-lg">Publish / Edit Student Result & Report Card</h2>
              <a href="/student report card.html" class="text-xs text-sky-400 underline">Open Full AKTU One-View Editor →</a>
            </div>
            <form onsubmit="saveResult(event)" class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input id="resRoll" required placeholder="Student Roll No / ID" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="resName" required placeholder="Student Full Name" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="resSem" value="3" placeholder="Semester" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="resCode" required placeholder="Subject Code (e.g. KCS301)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="resInt" type="number" min="0" max="30" required placeholder="Internal Marks (0-30)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="resExt" type="number" min="0" max="70" required placeholder="External Marks (0-70)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <button type="submit" class="sm:col-span-3 bg-indigo-600 hover:bg-indigo-500 font-bold py-2.5 rounded-xl text-sm">Save / Update Result</button>
            </form>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3" id="teacherResultsList">Loading report cards...</div>
        </section>

        <!-- EXAMS & QUESTION PAPERS -->
        <section id="tab-exams" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
            <div class="flex flex-wrap justify-between items-center gap-3">
              <h2 class="font-bold text-lg">Upload Examination Questions & Papers</h2>
              <a href="/exam portal .html" class="text-xs text-sky-400 underline">Open Full Exam Portal →</a>
            </div>
            <form onsubmit="publishExam(event)" class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input id="exTitle" required placeholder="Exam / Paper Title (e.g. KCS301 Mid-Sem Paper)" class="sm:col-span-2 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <select id="exType" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="Question Paper">Question Paper</option><option value="PYQ">PYQ</option><option value="Quiz">Quiz</option><option value="Model Paper">Model Paper</option>
              </select>
              <select id="exCourse" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="BTech">BTech</option><option value="MTech">MTech</option><option value="BCA">BCA</option>
                <option value="BBA">BBA</option><option value="BCom">BCom</option><option value="MBA">MBA</option><option value="B Pharma">B Pharma</option>
              </select>
              <input id="exSem" value="Sem 3" placeholder="Semester (e.g. Sem 3)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="exSub" required placeholder="Subject Name" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <input id="exLink" placeholder="Optional Paper Link / PDF URL" class="sm:col-span-3 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <textarea id="exDesc" rows="2" placeholder="Exam instructions, syllabus units, or questions..." class="sm:col-span-3 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></textarea>
              <button type="submit" class="sm:col-span-3 bg-indigo-600 hover:bg-indigo-500 font-bold py-2.5 rounded-xl text-sm">Publish Exam Paper</button>
            </form>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3" id="teacherExamsList">Loading examination papers...</div>
        </section>

        <!-- NOTICES -->
        <section id="tab-notices" class="hidden space-y-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Publish Notice</h2>
            <form onsubmit="publishNotice(event)" class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input id="notTitle" required placeholder="Notice Title" class="sm:col-span-2 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
              <select id="notCat" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
                <option value="Academic">Academic</option><option value="Placement">Placement</option>
              </select>
              <textarea id="notContent" required rows="3" placeholder="Notice content..." class="sm:col-span-3 px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></textarea>
              <button type="submit" class="sm:col-span-3 bg-sky-600 hover:bg-sky-500 font-bold py-2.5 rounded-xl text-sm">Publish Notice</button>
            </form>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3" id="teacherNoticesList"></div>
        </section>

        <!-- TICKETS & FEEDBACK -->
        <section id="tab-tickets" class="hidden grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Help Desk Tickets</h2>
            <div class="space-y-3 max-h-96 overflow-y-auto">
              {% for t in tickets %}
              <div class="bg-slate-950 border border-slate-800 rounded-xl p-4 flex justify-between gap-3">
                <div>
                  <div class="text-xs text-slate-400">{{ t.student_name }} ({{ t.student_email }})</div>
                  <div class="font-semibold text-sm">{{ t.subject_name }}</div>
                  <p class="text-xs text-slate-400 mt-1">{{ t.message }}</p>
                </div>
                <button onclick="toggleTicket({{ t.id }}, '{{ t.status }}')" class="shrink-0 text-xs font-bold px-3 py-1 rounded-lg {{ 'bg-emerald-500/20 text-emerald-300' if t.status == 'Resolved' else 'bg-amber-500/20 text-amber-300' }}">{{ t.status }}</button>
              </div>
              {% else %}<p class="text-sm text-slate-500">No tickets yet.</p>{% endfor %}
            </div>
          </div>
          <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6">
            <h2 class="font-bold text-lg mb-4">Student Feedback</h2>
            <div class="space-y-3 max-h-96 overflow-y-auto">
              {% for fb in feedbacks %}
              <div class="bg-slate-950 border border-slate-800 rounded-xl p-4">
                <div class="flex justify-between text-xs text-slate-400"><strong>{{ fb.student_name }}</strong><span>{{ fb.portal_name }}</span></div>
                <p class="text-xs text-slate-300 mt-1">{{ fb.comments }}</p>
              </div>
              {% else %}<p class="text-sm text-slate-500">No feedback yet.</p>{% endfor %}
            </div>
          </div>
        </section>
      </main>
    </div>
  </div>

  <script>
    const CSRF = {{ csrf_token|tojson }};
    function showToast(msg, ok=true) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.className = 'p-3 rounded-xl text-sm font-semibold ' + (ok ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'bg-rose-500/20 text-rose-300 border border-rose-500/40');
      t.classList.remove('hidden');
      setTimeout(() => t.classList.add('hidden'), 4000);
    }
    function showTab(name) {
      ['overview','materials','assignments','attendance','results','exams','notices','tickets'].forEach(t => {
        const el = document.getElementById('tab-' + t);
        if (el) el.classList.toggle('hidden', t !== name);
      });
      if (name === 'materials') loadTeacherMaterials();
      if (name === 'assignments') loadTeacherAssignments();
      if (name === 'attendance') loadTeacherAttendance();
      if (name === 'results') loadTeacherResults();
      if (name === 'exams') loadTeacherExams();
      if (name === 'notices') loadTeacherNotices();
    }
    function esc(s) {
      return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }
    async function loadTeacherNotices() {
      const box = document.getElementById('teacherNoticesList');
      box.innerHTML = '<p class="text-xs text-slate-400">Loading notices...</p>';
      const res = await fetch('/api/notices');
      const d = await res.json();
      box.innerHTML = (d.notices || []).map(n =>
        `<div class="flex flex-wrap justify-between items-center gap-3 bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs">
          <div><strong>${esc(n.title)}</strong> · <span class="text-sky-400">${esc(n.category)}</span> (${esc(n.date)})<p class="text-slate-400 mt-1">${esc(n.content)}</p></div>
          <div class="flex gap-3">
            <button onclick='editTeacherNotice(${JSON.stringify({id:n.id,title:n.title,category:n.category,content:n.content})})' class="text-sky-400 font-bold">Edit</button>
            <button onclick="delTeacherNotice(${n.id})" class="text-rose-400 font-bold">Delete</button>
          </div>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No notices published.</p>';
    }
    async function editTeacherNotice(n) {
      const title = prompt('Edit notice title:', n.title);
      if (title === null) return;
      const category = prompt('Edit category (Academic / Placement):', n.category) || n.category;
      const content = prompt('Edit notice content:', n.content);
      if (content === null) return;
      const res = await fetch('/api/notices/' + n.id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ title: title.trim(), category: category.trim(), content: content.trim() })
      });
      const d = await res.json();
      showToast(d.message || 'Notice updated!', res.ok && d.success);
      if (res.ok && d.success) loadTeacherNotices();
    }
    async function delTeacherNotice(id) {
      if (!confirm('Are you sure you want to delete this notice?')) return;
      const res = await fetch('/api/notices/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } });
      const d = await res.json();
      showToast(d.message || 'Deleted', res.ok && d.success);
      loadTeacherNotices();
    }
    async function loadTeacherResults() {
      const box = document.getElementById('teacherResultsList');
      box.innerHTML = '<p class="text-xs text-slate-400">Loading report cards...</p>';
      const res = await fetch('/api/report-cards');
      const d = await res.json();
      box.innerHTML = (d.report_cards || []).map(r =>
        `<div class="flex flex-wrap justify-between items-center gap-3 bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs">
          <div><strong>${esc(r.rollNo)}</strong> · ${esc(r.name)} <span class="text-slate-400">(Sem ${esc(r.semester)} · ${esc((r.degree || '').toUpperCase())})</span></div>
          <div class="flex gap-3">
            <a href="/api/report-cards/${encodeURIComponent(r.rollNo)}/pdf" target="_blank" class="text-emerald-400 font-bold underline">PDF</a>
            <button onclick="delReportCard('${esc(r.rollNo)}')" class="text-rose-400 font-bold">Delete</button>
          </div>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No report cards published yet.</p>';
    }
    async function delReportCard(rollNo) {
      if (!confirm('Delete report card for ' + rollNo + '?')) return;
      const res = await fetch('/api/report-cards/' + encodeURIComponent(rollNo), { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } });
      const d = await res.json();
      showToast(d.message || 'Deleted', res.ok && d.success);
      loadTeacherResults();
    }
    async function publishExam(e) {
      e.preventDefault();
      const res = await fetch('/api/exams', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          title: document.getElementById('exTitle').value.trim(),
          type: document.getElementById('exType').value,
          course: document.getElementById('exCourse').value,
          semester: document.getElementById('exSem').value.trim(),
          subject: document.getElementById('exSub').value.trim(),
          fileData: document.getElementById('exLink').value.trim(),
          desc: document.getElementById('exDesc').value.trim()
        })
      });
      const d = await res.json();
      showToast(d.success ? 'Examination paper published!' : (d.message || 'Error'), res.ok && d.success);
      if (res.ok && d.success) { e.target.reset(); loadTeacherExams(); }
    }
    async function loadTeacherExams() {
      const box = document.getElementById('teacherExamsList');
      box.innerHTML = '<p class="text-xs text-slate-400">Loading examination papers...</p>';
      const res = await fetch('/api/exams');
      const d = await res.json();
      box.innerHTML = (d.exams || []).map(ex =>
        `<div class="flex flex-wrap justify-between items-center gap-3 bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs">
          <div>
            <strong>${esc(ex.title)}</strong> · <span class="text-indigo-400">${esc(ex.type)} · ${esc(ex.course)} (${esc(ex.semester)})</span>
            <p class="text-slate-400 mt-1">${esc(ex.subject)} — ${esc(ex.desc)}</p>
          </div>
          <div class="flex gap-3">
            ${ex.fileData ? `<a href="${esc(ex.fileData)}" target="_blank" class="text-sky-400 underline font-bold">Open</a>` : ''}
            <button onclick='editTeacherExam(${JSON.stringify({id:ex.id,title:ex.title,subject:ex.subject,desc:ex.desc||""})})' class="text-sky-400 font-bold">Edit</button>
            <button onclick="delTeacherExam(${ex.id})" class="text-rose-400 font-bold">Delete</button>
          </div>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No examination papers published yet.</p>';
    }
    async function editTeacherExam(ex) {
      const title = prompt('Edit exam title:', ex.title);
      if (title === null) return;
      const subject = prompt('Edit subject:', ex.subject) || ex.subject;
      const desc = prompt('Edit description:', ex.desc || '');
      if (desc === null) return;
      const res = await fetch('/api/exams/' + ex.id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ title: title.trim(), subject: subject.trim(), desc: desc.trim() })
      });
      const d = await res.json();
      showToast(d.message || 'Exam updated!', res.ok && d.success);
      if (res.ok && d.success) loadTeacherExams();
    }
    async function delTeacherExam(id) {
      if (!confirm('Are you sure you want to delete this examination paper?')) return;
      const res = await fetch('/api/exams/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } });
      const d = await res.json();
      showToast(d.message || 'Deleted', res.ok && d.success);
      loadTeacherExams();
    }
    async function uploadMaterial(e) {
      e.preventDefault();
      const fd = new FormData(e.target);
      const res = await fetch('/api/materials', { method: 'POST', headers: { 'X-CSRF-Token': CSRF }, body: fd });
      const d = await res.json();
      showToast(d.message || 'Done', res.ok && d.success);
      if (res.ok && d.success) { e.target.reset(); loadTeacherMaterials(); }
    }
    async function loadTeacherMaterials() {
      const res = await fetch('/api/materials');
      const d = await res.json();
      document.getElementById('teacherMaterialsList').innerHTML = (d.materials || []).map(m =>
        `<div class="flex flex-wrap justify-between items-center gap-2 bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm">
          <div><strong>${m.title}</strong> · <span class="text-slate-400">${m.subject_name} (${m.unit_name})</span></div>
          <div class="flex gap-2">
            ${m.file_url ? `<a href="${m.file_url}" target="_blank" class="text-xs text-sky-400 underline">File</a>` : ''}
            <button onclick="delMaterial(${m.id})" class="text-xs text-rose-400 font-bold">Delete</button>
          </div>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No materials uploaded yet.</p>';
    }
    async function delMaterial(id) {
      if (!confirm('Are you sure you want to delete this material?')) return;
      const res = await fetch('/api/materials/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } });
      const d = await res.json();
      showToast(d.message || 'Deleted', res.ok && d.success);
      loadTeacherMaterials();
    }
    async function createAssignment(e) {
      e.preventDefault();
      const res = await fetch('/api/assignments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          title: document.getElementById('asTitle').value,
          subject_name: document.getElementById('asSubject').value,
          course: document.getElementById('asCourse').value,
          due_date: document.getElementById('asDue').value,
          description: document.getElementById('asDesc').value
        })
      });
      const d = await res.json();
      showToast(d.message || 'Done', res.ok && d.success);
      if (res.ok && d.success) { e.target.reset(); loadTeacherAssignments(); }
    }
    async function loadTeacherAssignments() {
      const res = await fetch('/api/assignments');
      const d = await res.json();
      document.getElementById('teacherAssignmentsList').innerHTML = (d.assignments || []).map(a =>
        `<div class="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
          <div class="flex justify-between text-xs text-slate-400"><strong>${a.subject_name} (${a.course})</strong><span>Due: ${a.due_date}</span></div>
          <h3 class="font-bold">${a.title}</h3>
          <div class="space-y-2">${(a.submissions || []).map(s =>
            `<div class="bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs space-y-2">
              <div class="flex justify-between"><strong>${s.student_name} (${s.student_username})</strong><span>${s.status} ${s.grade || ''}</span></div>
              <div>${s.submission_text || ''} ${s.file_url ? `<a href="${s.file_url}" target="_blank" class="text-sky-400 underline">📎 ${s.file_name}</a>` : ''}</div>
              <div class="flex gap-2">
                <input id="gr_${s.id}" placeholder="Grade (e.g. A)" value="${s.grade || ''}" class="px-2 py-1 rounded bg-slate-900 border border-slate-700 w-24">
                <input id="fb_${s.id}" placeholder="Feedback" value="${s.teacher_feedback || ''}" class="flex-1 px-2 py-1 rounded bg-slate-900 border border-slate-700">
                <button onclick="gradeSub(${s.id})" class="px-3 py-1 rounded bg-emerald-600 font-bold">Save Review</button>
              </div>
            </div>`
          ).join('') || '<p class="text-xs text-slate-500">No submissions yet.</p>'}</div>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No assignments yet.</p>';
    }
    async function gradeSub(id) {
      const res = await fetch('/api/submissions/' + id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ grade: document.getElementById('gr_' + id).value, teacher_feedback: document.getElementById('fb_' + id).value })
      });
      const d = await res.json();
      showToast(d.message, res.ok && d.success);
      loadTeacherAssignments();
    }
    async function markAttendance(e) {
      e.preventDefault();
      const res = await fetch('/api/attendance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          student_username: document.getElementById('attStu').value.trim(),
          subject_name: document.getElementById('attSub').value.trim(),
          date_str: document.getElementById('attDate').value,
          status: document.getElementById('attStatus').value
        })
      });
      const d = await res.json();
      showToast(d.message, res.ok && d.success);
      if (res.ok && d.success) loadTeacherAttendance();
    }
    async function loadTeacherAttendance() {
      const res = await fetch('/api/attendance');
      const d = await res.json();
      document.getElementById('teacherAttList').innerHTML = (d.records || []).slice(0, 20).map(r =>
        `<div class="flex justify-between py-2 border-b border-slate-800 text-xs">
          <span><strong>${r.student_username}</strong> · ${r.subject_name} (${r.date_str})</span>
          <span class="${r.status === 'Present' ? 'text-emerald-400' : 'text-rose-400'} font-bold">${r.status}</span>
        </div>`
      ).join('') || '<p class="text-sm text-slate-500">No attendance marked yet.</p>';
    }
    async function saveResult(e) {
      e.preventDefault();
      const code = document.getElementById('resCode').value.trim().toUpperCase();
      const marks = {};
      marks[code] = { internal: parseInt(document.getElementById('resInt').value) || 0, external: parseInt(document.getElementById('resExt').value) || 0 };
      const res = await fetch('/api/report-cards', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          rollNo: document.getElementById('resRoll').value.trim(),
          name: document.getElementById('resName').value.trim().toUpperCase(),
          semester: document.getElementById('resSem').value.trim(),
          degree: 'btech',
          year: '2',
          merge: true,
          marks
        })
      });
      const d = await res.json();
      showToast(d.message, res.ok && d.success);
      if (res.ok && d.success) loadTeacherResults();
    }
    async function publishNotice(e) {
      e.preventDefault();
      const res = await fetch('/api/notices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          title: document.getElementById('notTitle').value.trim(),
          category: document.getElementById('notCat').value,
          content: document.getElementById('notContent').value.trim()
        })
      });
      const d = await res.json();
      showToast(d.success ? 'Notice published!' : (d.message || 'Error'), res.ok && d.success);
      if (res.ok && d.success) { e.target.reset(); loadTeacherNotices(); }
    }
    async function toggleTicket(id, cur) {
      await fetch('/api/tickets/' + id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ status: cur === 'Resolved' ? 'Open' : 'Resolved' })
      });
      window.location.reload();
    }
    async function logout() {
      await fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': CSRF } });
      window.location.href = '/teacher-login.html';
    }
  </script>
</body>
</html>"""

ADMIN_LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin Login - EduSphere</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-6">
  <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl space-y-5">
    <div class="text-center">
      <div class="text-3xl mb-2">🛡️</div>
      <h1 class="text-2xl font-extrabold">EduSphere Admin Login</h1>
      <p class="text-xs text-slate-400 mt-1">Restricted to system administrators only</p>
    </div>
    <div id="err" class="hidden p-3 rounded-xl bg-rose-500/20 border border-rose-500/40 text-rose-300 text-xs font-semibold"></div>
    <form id="adminLoginForm" class="space-y-4">
      <div><label class="block text-xs font-bold uppercase text-slate-400 mb-1">Admin Username</label>
      <input id="username" required class="w-full px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></div>
      <div><label class="block text-xs font-bold uppercase text-slate-400 mb-1">Password</label>
      <input id="password" type="password" required class="w-full px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></div>
      <button type="submit" class="w-full bg-purple-600 hover:bg-purple-500 font-bold py-2.5 rounded-xl text-sm">Sign In as Admin</button>
    </form>
    <div class="text-center text-xs"><a href="/" class="text-sky-400 hover:underline">← Back to EduSphere Home</a></div>
  </div>
  <script>
    document.getElementById('adminLoginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('err');
      err.classList.add('hidden');
      const res = await fetch('/api/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: document.getElementById('username').value.trim(), password: document.getElementById('password').value })
      });
      const d = await res.json();
      if (!res.ok || !d.success) {
        err.textContent = d.message || 'Login failed.';
        err.classList.remove('hidden');
        return;
      }
      window.location.href = '/admin.html';
    });
  </script>
</body>
</html>"""

ADMIN_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Admin Portal - EduSphere</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
  <nav class="bg-slate-900 border-b border-slate-800 px-6 py-4 flex justify-between items-center">
    <div class="flex items-center gap-3">
      <a href="/" class="text-xl font-extrabold text-purple-400">🛡️ EduSphere Admin</a>
      <span class="text-xs px-2.5 py-1 rounded-full bg-purple-500/20 text-purple-300 font-bold">{{ user.username }}</span>
    </div>
    <div class="flex items-center gap-3">
      <a href="/dashboard.html" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700">Teacher View</a>
      <button onclick="logout()" class="text-xs px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 font-bold">Logout</button>
    </div>
  </nav>
  <main class="max-w-7xl mx-auto p-6 space-y-6">
    <div id="toast" class="hidden p-3 rounded-xl text-sm font-semibold"></div>
    <section class="grid grid-cols-2 sm:grid-cols-5 gap-4" id="statsGrid"></section>

    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <div class="flex flex-wrap justify-between items-center gap-3">
        <h2 class="text-lg font-bold">User & Role Management</h2>
        <input id="userFilter" oninput="renderUsers()" placeholder="Filter by name, ID, or role..." class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-xs">
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-950 text-slate-400 uppercase">
            <tr><th class="p-3">Username</th><th class="p-3">Full Name</th><th class="p-3">Email</th><th class="p-3">Role</th><th class="p-3">Status</th><th class="p-3">Actions</th></tr>
          </thead>
          <tbody id="usersBody"></tbody>
        </table>
      </div>
    </section>

    <section class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3">
        <h2 class="font-bold text-base">Monitor Uploaded Materials</h2>
        <div id="materialsMonitor" class="space-y-2 max-h-80 overflow-y-auto text-xs"></div>
      </div>
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-3">
        <h2 class="font-bold text-base">Monitor Notices</h2>
        <div id="noticesMonitor" class="space-y-2 max-h-80 overflow-y-auto text-xs"></div>
      </div>
    </section>
  </main>
  <script>
    const CSRF = {{ csrf_token|tojson }};
    let overviewData = null;
    function showToast(msg, ok=true) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.className = 'p-3 rounded-xl text-sm font-semibold ' + (ok ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'bg-rose-500/20 text-rose-300 border border-rose-500/40');
      t.classList.remove('hidden');
      setTimeout(() => t.classList.add('hidden'), 3500);
    }
    async function loadAdmin() {
      const res = await fetch('/api/admin/overview');
      overviewData = await res.json();
      const s = overviewData.stats;
      document.getElementById('statsGrid').innerHTML = [
        ['Total Users', s.total_users, 'text-sky-400'],
        ['Students', s.students, 'text-blue-400'],
        ['Teachers', s.teachers, 'text-emerald-400'],
        ['Materials', s.materials, 'text-purple-400'],
        ['Open Tickets', s.tickets_open, 'text-rose-400'],
      ].map(([k, v, c]) => `<div class="bg-slate-900 border border-slate-800 rounded-2xl p-4"><div class="text-xs text-slate-400 font-bold uppercase">${k}</div><div class="text-2xl font-extrabold ${c} mt-1">${v}</div></div>`).join('');
      renderUsers();
      document.getElementById('materialsMonitor').innerHTML = (overviewData.materials || []).map(m =>
        `<div class="flex justify-between items-center bg-slate-950 border border-slate-800 rounded-xl p-3">
          <span><strong>${m.title}</strong> (${m.course}) by ${m.uploaded_by}</span>
          <button onclick="delMat(${m.id})" class="text-rose-400 font-bold">Delete</button>
        </div>`
      ).join('') || '<p class="text-slate-500">None</p>';
      document.getElementById('noticesMonitor').innerHTML = (overviewData.notices || []).map(n =>
        `<div class="flex justify-between items-center bg-slate-950 border border-slate-800 rounded-xl p-3">
          <span><strong>${n.title}</strong> (${n.category})</span>
          <button onclick="delNotice(${n.id})" class="text-rose-400 font-bold">Delete</button>
        </div>`
      ).join('') || '<p class="text-slate-500">None</p>';
    }
    function renderUsers() {
      const q = document.getElementById('userFilter').value.toLowerCase();
      const rows = (overviewData.users || []).filter(u => (`${u.username} ${u.fullname} ${u.role}`).toLowerCase().includes(q));
      document.getElementById('usersBody').innerHTML = rows.map(u => `<tr class="border-t border-slate-800">
        <td class="p-3 font-bold">${u.username}</td>
        <td class="p-3">${u.fullname}</td>
        <td class="p-3 text-slate-400">${u.email}</td>
        <td class="p-3">
          <select onchange="changeRole(${u.id}, this.value)" class="bg-slate-950 border border-slate-700 rounded px-2 py-1">
            <option value="student" ${u.role === 'student' ? 'selected' : ''}>student</option>
            <option value="teacher" ${u.role === 'teacher' ? 'selected' : ''}>teacher</option>
            <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>admin</option>
          </select>
        </td>
        <td class="p-3">${u.is_active ? '<span class="text-emerald-400 font-bold">Active</span>' : '<span class="text-rose-400 font-bold">Disabled</span>'}</td>
        <td class="p-3">
          <button onclick="toggleActive(${u.id}, ${!u.is_active})" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 font-bold">${u.is_active ? 'Deactivate' : 'Activate'}</button>
        </td>
      </tr>`).join('');
    }
    async function changeRole(id, role) {
      const res = await fetch('/api/admin/users/' + id + '/role', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF }, body: JSON.stringify({ role }) });
      const d = await res.json();
      showToast(d.message, res.ok && d.success);
      loadAdmin();
    }
    async function toggleActive(id, is_active) {
      const res = await fetch('/api/admin/users/' + id + '/status', { method: 'PATCH', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF }, body: JSON.stringify({ is_active }) });
      const d = await res.json();
      showToast(d.message, res.ok && d.success);
      loadAdmin();
    }
    async function delMat(id) { await fetch('/api/materials/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } }); loadAdmin(); }
    async function delNotice(id) { await fetch('/api/notices/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } }); loadAdmin(); }
    async function logout() { await fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': CSRF } }); window.location.href = '/admin-login.html'; }
    loadAdmin();
  </script>
</body>
</html>"""

APPLY_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Program Application - EduSphere</title><script src="https://cdn.tailwindcss.com"></script></head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-6">
  <div class="max-w-lg w-full bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-2xl">
    <div class="mb-6">
      <a href="/mba.html" class="text-xs text-sky-400 hover:underline">← Back to MBA Specializations</a>
      <h1 class="text-2xl font-extrabold mt-2">MBA Specialization Application</h1>
      <p class="text-slate-400 text-sm mt-1">Submit your academic details to enroll or request counseling.</p>
    </div>
    <div id="applySuccess" class="hidden mb-4 p-4 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-sm font-semibold"></div>
    <div id="applyError" class="hidden mb-4 p-4 rounded-xl bg-rose-500/15 border border-rose-500/40 text-rose-300 text-sm font-semibold"></div>
    <form id="applyForm" class="space-y-4">
      <input id="fullname" type="text" required placeholder="Full Name" class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <input id="email" type="email" required placeholder="Email" class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <input id="phone" type="tel" required placeholder="Phone" class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
      </div>
      <select id="branch" required class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <option value="finance">Finance</option><option value="marketing">Marketing</option>
        <option value="hr">Human Resources (HR)</option><option value="operations">Operations & Supply Chain</option>
      </select>
      <input id="qualifications" type="text" placeholder="Academic Qualification" class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
      <textarea id="statement" rows="3" placeholder="Statement of Purpose" class="w-full px-4 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm"></textarea>
      <button type="submit" class="w-full bg-blue-600 hover:bg-blue-500 text-white font-bold py-3 rounded-xl text-sm">Submit Application</button>
    </form>
  </div>
  <script>
    const params = new URLSearchParams(window.location.search);
    const bp = (params.get('branch') || '').toLowerCase();
    if (bp) { const s = document.getElementById('branch'); if ([...s.options].some(o => o.value === bp)) s.value = bp; }
    document.getElementById('applyForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('applyError'), ok = document.getElementById('applySuccess');
      err.classList.add('hidden'); ok.classList.add('hidden');
      const res = await fetch('/api/applications', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullname: document.getElementById('fullname').value.trim(),
          email: document.getElementById('email').value.trim(),
          phone: document.getElementById('phone').value.trim(),
          program: 'MBA', branch: document.getElementById('branch').value,
          qualifications: document.getElementById('qualifications').value.trim(),
          statement: document.getElementById('statement').value.trim()
        })
      });
      const data = await res.json();
      if (!res.ok || !data.success) { err.textContent = data.message || 'Submission failed.'; err.classList.remove('hidden'); return; }
      ok.textContent = '✓ Application #' + data.id + ' submitted successfully!';
      ok.classList.remove('hidden'); e.target.reset();
    });
  </script>
</body>
</html>"""


ATTENDANCE_PORTAL_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Attendance Portal - EduSphere</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
  <header class="bg-slate-900/95 border-b border-slate-800 px-6 py-4 sticky top-0 z-30">
    <div class="max-w-7xl mx-auto flex flex-wrap justify-between items-center gap-4">
      <div>
        <a href="/" class="text-xl font-extrabold text-sky-400">📆 EduSphere Attendance Portal</a>
        <p class="text-xs text-slate-400 mt-0.5">{{ user.fullname }} ({{ user.username }}) · Role: <span class="text-emerald-400 font-bold">{{ user.role|upper }}</span> · {{ user.course }} ({{ user.year }}) · Section {{ user.section or 'A' }}</p>
      </div>
      <div class="flex flex-wrap items-center gap-2 text-xs">
        {% if is_staff %}
        <a href="/dashboard.html" class="px-3 py-2 rounded-xl bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 font-bold hover:bg-emerald-600/30">Teacher Dashboard</a>
        {% else %}
        <a href="/student_dashboard.html" class="px-3 py-2 rounded-xl bg-sky-600/20 border border-sky-500/40 text-sky-300 font-bold hover:bg-sky-600/30">Student Dashboard</a>
        {% endif %}
        <a href="/" class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 font-semibold">Home</a>
        <button onclick="logout()" class="px-3 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-bold">Sign Out</button>
      </div>
    </div>
  </header>

  <main class="max-w-7xl mx-auto p-6 space-y-6">
    <div id="toast" class="hidden p-3.5 rounded-xl text-sm font-semibold"></div>
    <div id="loadingBar" class="hidden p-3 rounded-xl bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-semibold">Loading attendance records...</div>

    <!-- SUMMARY KPI CARDS -->
    <section class="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
        <p class="text-xs text-slate-400 uppercase font-bold">Total Working Days</p>
        <p id="kpiTotal" class="text-3xl font-extrabold text-sky-400 mt-1">0</p>
      </div>
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
        <p class="text-xs text-slate-400 uppercase font-bold">Present Days</p>
        <p id="kpiPresent" class="text-3xl font-extrabold text-emerald-400 mt-1">0</p>
      </div>
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
        <p class="text-xs text-slate-400 uppercase font-bold">Absent Days</p>
        <p id="kpiAbsent" class="text-3xl font-extrabold text-rose-400 mt-1">0</p>
      </div>
      <div class="bg-slate-900 border border-slate-800 rounded-2xl p-5">
        <p class="text-xs text-slate-400 uppercase font-bold">Attendance Percentage</p>
        <p id="kpiPct" class="text-3xl font-extrabold text-purple-400 mt-1">0%</p>
      </div>
    </section>

    <!-- FILTERS -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-3">
      <h2 class="text-sm font-bold uppercase tracking-wider text-slate-400">Filter Attendance Records (Date-wise & Month-wise)</h2>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        {% if is_staff %}
        <select id="fCourse" onchange="refreshAll()" class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm">
          <option value="">All Courses</option>
          <option value="BTech">BTech</option><option value="MTech">MTech</option><option value="BCA">BCA</option>
          <option value="BBA">BBA</option><option value="BCom">BCom</option><option value="MBA">MBA</option><option value="B Pharma">B Pharma</option>
        </select>
        <select id="fYear" onchange="refreshAll()" class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm">
          <option value="">All Years</option>
          <option value="1st Year">1st Year</option><option value="2nd Year">2nd Year</option>
          <option value="3rd Year">3rd Year</option><option value="4th Year">4th Year</option>
        </select>
        <select id="fSection" onchange="refreshAll()" class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm">
          <option value="">All Sections</option>
          <option value="A">Section A</option><option value="B">Section B</option><option value="C">Section C</option>
        </select>
        {% endif %}
        <input id="fDate" type="date" onchange="document.getElementById('fMonth').value=''; refreshAttendance();" class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm" title="Filter by Date">
        <input id="fMonth" type="month" onchange="document.getElementById('fDate').value=''; refreshAttendance();" class="px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm" title="Filter by Month">
        <button type="button" onclick="resetFilters()" class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm font-bold">Reset Filters</button>
      </div>
    </section>

    {% if is_staff %}
    <!-- TEACHER BULK CLASS ATTENDANCE -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <div class="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h2 class="font-bold text-lg text-emerald-400">Mark Class Attendance (Bulk by Course & Section)</h2>
          <p class="text-xs text-slate-400">Duplicate attendance entries for the same student and date are automatically prevented.</p>
        </div>
        <div class="flex flex-wrap gap-2">
          <button type="button" onclick="setAllBulk('Present')" class="px-3 py-1.5 rounded-lg bg-emerald-600/20 text-emerald-300 border border-emerald-500/40 text-xs font-bold">Mark All Present</button>
          <button type="button" onclick="setAllBulk('Absent')" class="px-3 py-1.5 rounded-lg bg-rose-600/20 text-rose-300 border border-rose-500/40 text-xs font-bold">Mark All Absent</button>
        </div>
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <input id="bulkDate" type="date" required class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <input id="bulkSub" required placeholder="Subject Name (e.g. Data Structures)" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <button type="button" onclick="submitBulkAttendance()" class="bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-2.5 rounded-xl text-sm">Save Class Attendance</button>
      </div>
      <div class="overflow-x-auto border border-slate-800 rounded-xl">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-950 text-xs uppercase text-slate-400">
            <tr><th class="p-3">Student ID</th><th class="p-3">Name</th><th class="p-3">Course / Year</th><th class="p-3">Section</th><th class="p-3">Status</th></tr>
          </thead>
          <tbody id="classStudentsBody">
            <tr><td colspan="5" class="p-4 text-center text-slate-500">Loading students...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- SINGLE STUDENT ENTRY -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <h2 class="font-bold text-base">Quick Single Student Attendance Entry</h2>
      <form onsubmit="submitSingleAttendance(event)" class="grid grid-cols-1 sm:grid-cols-5 gap-3">
        <input id="sStu" required placeholder="Student Username / Roll No" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <input id="sSub" required placeholder="Subject Name" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <input id="sDate" type="date" required class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
        <select id="sStatus" class="px-3 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm">
          <option value="Present">Present</option><option value="Absent">Absent</option>
        </select>
        <button type="submit" class="bg-sky-600 hover:bg-sky-500 font-bold py-2.5 rounded-xl text-sm">Mark Entry</button>
      </form>
    </section>
    {% endif %}

    <!-- MONTH-WISE SUMMARY -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <h2 class="font-bold text-lg">Month-Wise Attendance Summary</h2>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-950 text-xs uppercase text-slate-400">
            <tr><th class="p-3">Month</th><th class="p-3">Working Days</th><th class="p-3">Present</th><th class="p-3">Absent</th><th class="p-3">Percentage</th></tr>
          </thead>
          <tbody id="monthlySummaryBody"></tbody>
        </table>
      </div>
    </section>

    {% if is_staff %}
    <!-- STUDENT-WISE SUMMARY -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <h2 class="font-bold text-lg">Student-Wise Attendance Percentage</h2>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-950 text-xs uppercase text-slate-400">
            <tr><th class="p-3">Student ID</th><th class="p-3">Name</th><th class="p-3">Class & Section</th><th class="p-3">Working Days</th><th class="p-3">Present</th><th class="p-3">Absent</th><th class="p-3">%</th></tr>
          </thead>
          <tbody id="studentSummaryBody"></tbody>
        </table>
      </div>
    </section>
    {% endif %}

    <!-- DATE-WISE ATTENDANCE LOG -->
    <section class="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
      <h2 class="font-bold text-lg">Date-Wise Attendance Records</h2>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-950 text-xs uppercase text-slate-400">
            <tr>
              <th class="p-3">Date</th>
              <th class="p-3">Student</th>
              <th class="p-3">Class / Section</th>
              <th class="p-3">Subject</th>
              <th class="p-3">Status</th>
              {% if is_staff %}<th class="p-3">Actions</th>{% endif %}
            </tr>
          </thead>
          <tbody id="recordsBody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const CSRF = {{ csrf_token|tojson }};
    const IS_STAFF = {{ 'true' if is_staff else 'false' }};
    const todayStr = new Date().toISOString().slice(0, 10);
    if (IS_STAFF) {
      document.getElementById('bulkDate').value = todayStr;
      document.getElementById('sDate').value = todayStr;
    }
    function esc(s) {
      return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }
    function showToast(msg, ok=true) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.className = 'p-3.5 rounded-xl text-sm font-semibold ' + (ok ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'bg-rose-500/20 text-rose-300 border border-rose-500/40');
      t.classList.remove('hidden');
      setTimeout(() => t.classList.add('hidden'), 5000);
    }
    function filterParams() {
      const p = new URLSearchParams();
      if (IS_STAFF) {
        const c = document.getElementById('fCourse').value;
        const y = document.getElementById('fYear').value;
        const sec = document.getElementById('fSection').value;
        if (c) p.set('course', c);
        if (y) p.set('year', y);
        if (sec) p.set('section', sec);
      }
      const d = document.getElementById('fDate').value;
      const m = document.getElementById('fMonth').value;
      if (d) p.set('date', d);
      if (m) p.set('month', m);
      return p.toString();
    }
    async function refreshStudents() {
      if (!IS_STAFF) return;
      const p = new URLSearchParams();
      const c = document.getElementById('fCourse').value;
      const y = document.getElementById('fYear').value;
      const sec = document.getElementById('fSection').value;
      if (c) p.set('course', c);
      if (y) p.set('year', y);
      if (sec) p.set('section', sec);
      const res = await fetch('/api/teacher/students?' + p.toString());
      const d = await res.json();
      const list = d.all_students || [];
      document.getElementById('classStudentsBody').innerHTML = list.map(s => `
        <tr class="border-t border-slate-800">
          <td class="p-3 font-bold text-sky-400">${esc(s.username)}</td>
          <td class="p-3">${esc(s.fullname)}</td>
          <td class="p-3 text-xs">${esc(s.course)} (${esc(s.year)})</td>
          <td class="p-3 text-xs">${esc(s.section || 'A')}</td>
          <td class="p-3">
            <select data-stu="${esc(s.username)}" class="bulk-status px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs font-bold">
              <option value="Present">Present</option>
              <option value="Absent">Absent</option>
            </select>
          </td>
        </tr>
      `).join('') || '<tr><td colspan="5" class="p-4 text-center text-slate-500">No students found for selected class/section.</td></tr>';
    }
    function setAllBulk(status) {
      document.querySelectorAll('.bulk-status').forEach(el => { el.value = status; });
    }
    async function submitBulkAttendance() {
      const date_str = document.getElementById('bulkDate').value;
      const subject_name = document.getElementById('bulkSub').value.trim();
      if (!date_str || !subject_name) { showToast('Please select a date and enter the subject name.', false); return; }
      const entries = [...document.querySelectorAll('.bulk-status')].map(el => ({ student_username: el.dataset.stu, status: el.value }));
      if (!entries.length) { showToast('No students listed to mark.', false); return; }
      const res = await fetch('/api/attendance/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ date_str, subject_name, entries })
      });
      const d = await res.json();
      showToast(d.message || 'Saved!', res.ok && d.success);
      refreshAttendance();
    }
    async function submitSingleAttendance(e) {
      e.preventDefault();
      const res = await fetch('/api/attendance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({
          student_username: document.getElementById('sStu').value.trim(),
          subject_name: document.getElementById('sSub').value.trim(),
          date_str: document.getElementById('sDate').value,
          status: document.getElementById('sStatus').value
        })
      });
      const d = await res.json();
      showToast(d.message || 'Done', res.ok && d.success);
      if (res.ok && d.success) refreshAttendance();
    }
    async function toggleRecordStatus(id, curStatus) {
      const next = curStatus === 'Present' ? 'Absent' : 'Present';
      const res = await fetch('/api/attendance/' + id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF },
        body: JSON.stringify({ status: next })
      });
      const d = await res.json();
      showToast(d.message || 'Updated', res.ok && d.success);
      if (res.ok && d.success) refreshAttendance();
    }
    async function deleteRecord(id) {
      if (!confirm('Are you sure you want to delete this attendance record?')) return;
      const res = await fetch('/api/attendance/' + id, { method: 'DELETE', headers: { 'X-CSRF-Token': CSRF } });
      const d = await res.json();
      showToast(d.message || 'Deleted', res.ok && d.success);
      if (res.ok && d.success) refreshAttendance();
    }
    async function refreshAttendance() {
      const lb = document.getElementById('loadingBar');
      lb.classList.remove('hidden');
      try {
        const res = await fetch('/api/attendance?' + filterParams());
        const d = await res.json();
        const s = d.summary || {};
        document.getElementById('kpiTotal').textContent = s.total_working_days ?? s.total ?? 0;
        document.getElementById('kpiPresent').textContent = s.present_days ?? s.present ?? 0;
        document.getElementById('kpiAbsent').textContent = s.absent_days ?? s.absent ?? 0;
        document.getElementById('kpiPct').textContent = (s.percentage ?? 0) + '%';

        document.getElementById('monthlySummaryBody').innerHTML = (d.monthly_summary || []).map(m => `
          <tr class="border-t border-slate-800">
            <td class="p-3 font-bold">${esc(m.month)}</td>
            <td class="p-3">${m.total}</td>
            <td class="p-3 text-emerald-400 font-bold">${m.present}</td>
            <td class="p-3 text-rose-400 font-bold">${m.absent}</td>
            <td class="p-3 font-bold text-purple-300">${m.percentage}%</td>
          </tr>
        `).join('') || '<tr><td colspan="5" class="p-4 text-center text-slate-500">No monthly data for current filters.</td></tr>';

        if (IS_STAFF) {
          document.getElementById('studentSummaryBody').innerHTML = (d.student_summaries || []).map(st => `
            <tr class="border-t border-slate-800">
              <td class="p-3 font-bold text-sky-400">${esc(st.student_username)}</td>
              <td class="p-3">${esc(st.student_name)}</td>
              <td class="p-3 text-xs">${esc(st.course)} (${esc(st.year)}) · Sec ${esc(st.section || 'A')}</td>
              <td class="p-3">${st.total}</td>
              <td class="p-3 text-emerald-400 font-bold">${st.present}</td>
              <td class="p-3 text-rose-400 font-bold">${st.absent}</td>
              <td class="p-3 font-bold text-purple-300">${st.percentage}%</td>
            </tr>
          `).join('') || '<tr><td colspan="7" class="p-4 text-center text-slate-500">No student attendance summaries available.</td></tr>';
        }

        const colspan = IS_STAFF ? 6 : 5;
        document.getElementById('recordsBody').innerHTML = (d.records || []).map(r => `
          <tr class="border-t border-slate-800">
            <td class="p-3 text-xs">${esc(r.date_str)}</td>
            <td class="p-3"><strong>${esc(r.student_username)}</strong> <span class="text-xs text-slate-400">${esc(r.student_name || '')}</span></td>
            <td class="p-3 text-xs text-slate-400">${esc(r.course || '')} ${esc(r.year || '')} · Sec ${esc(r.section || 'A')}</td>
            <td class="p-3">${esc(r.subject_name)}</td>
            <td class="p-3"><span class="px-2.5 py-1 rounded-full text-xs font-bold ${r.status === 'Present' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'}">${esc(r.status)}</span></td>
            ${IS_STAFF ? `<td class="p-3 flex gap-2 text-xs">
              <button onclick="toggleRecordStatus(${r.id}, '${esc(r.status)}')" class="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 font-bold">Flip</button>
              <button onclick="deleteRecord(${r.id})" class="px-2.5 py-1 rounded bg-rose-600/20 text-rose-300 hover:bg-rose-600/30 font-bold">Delete</button>
            </td>` : ''}
          </tr>
        `).join('') || `<tr><td colspan="${colspan}" class="p-4 text-center text-slate-500">No attendance records found.</td></tr>`;
      } finally {
        lb.classList.add('hidden');
      }
    }
    function resetFilters() {
      if (IS_STAFF) {
        document.getElementById('fCourse').value = '';
        document.getElementById('fYear').value = '';
        document.getElementById('fSection').value = '';
      }
      document.getElementById('fDate').value = '';
      document.getElementById('fMonth').value = '';
      refreshAll();
    }
    function refreshAll() { refreshStudents(); refreshAttendance(); }
    async function logout() {
      await fetch('/api/logout', { method: 'POST', headers: { 'X-CSRF-Token': CSRF } });
      window.location.href = IS_STAFF ? '/teacher-login.html' : '/student.html';
    }
    refreshAll();
  </script>
</body>
</html>"""


# =========================================================
# PAGE ROUTES (WITH SERVER-SIDE RBAC ENFORCEMENT)
# =========================================================

@app.route("/")
def home():
    path = resolve_html_file("student portal.html")
    if not path:
        return redirect("/student.html")
    html_text = open(path, "r", encoding="utf-8", errors="ignore").read()
    return Response(inject_portal_bridge(html_text, "student portal.html"), mimetype="text/html")


@app.route("/login")
@app.route("/student.html")
def student_login_page():
    user = get_current_user()
    if user and user["role"] == "teacher":
        return _error_response("Teachers cannot access the Student Portal. Please log out first.", 403, "/dashboard.html", "Back to Teacher Dashboard")
    path = resolve_html_file("student.html")
    if not path:
        abort(404)
    html_text = open(path, "r", encoding="utf-8", errors="ignore").read()
    return Response(inject_portal_bridge(html_text, os.path.basename(path)), mimetype="text/html")


@app.route("/teacher")
@app.route("/teacher/login")
@app.route("/teacher-portal")
@app.route("/teacher-login")
@app.route("/teacher-login.html")
@app.route("/teacher login.html")
def teacher_login_page():
    user = get_current_user()
    if user and user["role"] == "student":
        return _error_response("Students cannot access the Teacher Portal. Please log out first.", 403, "/student_dashboard.html", "Back to Student Dashboard")
    path = resolve_html_file("teacher-login.html")
    if not path:
        abort(404)
    html_text = open(path, "r", encoding="utf-8", errors="ignore").read()
    return Response(inject_portal_bridge(html_text, os.path.basename(path)), mimetype="text/html")


@app.route("/admin-login.html")
def admin_login_page():
    user = get_current_user()
    if user and user["role"] in ("student", "teacher"):
        return _error_response("Only administrators can access the Admin Portal.", 403, "/", "Back to Home")
    return Response(ADMIN_LOGIN_HTML, mimetype="text/html")


@app.route("/student_dashboard.html")
@require_roles("student", "admin", login_href="/student.html", login_label="Student Login")
def student_dashboard():
    user = get_current_user()
    course_link = COURSE_PAGE_MAP.get(user.get("course", "BTech"), "/courses.html")
    conn = get_db()
    notices = conn.execute("SELECT * FROM notices ORDER BY id DESC LIMIT 10").fetchall()
    materials = [
        dict(r) for r in conn.execute("SELECT * FROM materials ORDER BY id DESC LIMIT 30").fetchall()
        if r["course"].lower() in (user["course"].lower(), "all")
    ]
    att_rows = [
        dict(r) for r in conn.execute(
            "SELECT * FROM attendance_records WHERE student_username = ? ORDER BY date_str DESC, id DESC",
            (user["username"],),
        ).fetchall()
    ]
    att_total = len(att_rows)
    att_present = sum(1 for r in att_rows if r["status"] == "Present")
    att_absent = sum(1 for r in att_rows if r["status"] == "Absent")
    att_summary = {"total": att_total, "present": att_present, "absent": att_absent, "percentage": round((att_present / att_total) * 100, 1) if att_total else 0.0}

    exams = [dict(r) for r in conn.execute("SELECT * FROM exams ORDER BY id DESC LIMIT 15").fetchall()]
    own_roll = (user.get("roll_no") or user["username"]).strip()
    rc_row = conn.execute("SELECT * FROM report_cards WHERE roll_no = ?", (own_roll,)).fetchone()
    report_card = _row_to_student_card(rc_row) if rc_row else None

    total_assignments = sum(
        1 for a in conn.execute("SELECT course FROM assignments").fetchall()
        if a["course"].lower() in (user["course"].lower(), "all")
    )
    submitted_count = conn.execute(
        "SELECT COUNT(*) FROM assignment_submissions WHERE student_username = ?",
        (user["username"],),
    ).fetchone()[0]
    conn.close()

    return render_template_string(
        STUDENT_DASHBOARD_HTML,
        user=user,
        course_link=course_link,
        notices=notices,
        exams=exams,
        materials=materials,
        attendance_records=att_rows,
        att_summary=att_summary,
        report_card=report_card,
        total_assignments=total_assignments,
        submitted_count=submitted_count,
        csrf_token=get_csrf_token(),
    )


@app.route("/dashboard.html")
@app.route("/teacher/dashboard")
@require_roles("teacher", "admin", login_href="/teacher-login.html", login_label="Teacher Login")
def teacher_dashboard():
    user = get_current_user()
    conn = get_db()
    students = [
        dict(r) for r in conn.execute(
            "SELECT id, fullname, username, email, course, year, specialization FROM users WHERE role = 'student' ORDER BY id DESC"
        ).fetchall()
    ]
    stats = {
        "students": len(students),
        "materials": conn.execute("SELECT COUNT(*) FROM materials").fetchone()[0],
        "assignments": conn.execute("SELECT COUNT(*) FROM assignments").fetchone()[0],
        "tickets": conn.execute("SELECT COUNT(*) FROM help_tickets WHERE status != 'Resolved'").fetchone()[0],
    }
    tickets = conn.execute("SELECT * FROM help_tickets ORDER BY id DESC LIMIT 20").fetchall()
    feedbacks = conn.execute("SELECT * FROM feedback ORDER BY id DESC LIMIT 20").fetchall()
    conn.close()
    return render_template_string(
        TEACHER_DASHBOARD_HTML,
        user=user,
        stats=stats,
        students=students,
        tickets=tickets,
        feedbacks=feedbacks,
        csrf_token=get_csrf_token(),
    )


@app.route("/attendance.html")
@app.route("/attendance")
@app.route("/attendance-portal")
@require_roles("student", "teacher", "admin", login_href="/student.html", login_label="Sign In")
def attendance_portal_page():
    user = get_current_user()
    is_staff = user["role"] in ("teacher", "admin")
    return render_template_string(
        ATTENDANCE_PORTAL_HTML,
        user=user,
        is_staff=is_staff,
        csrf_token=get_csrf_token(),
    )


@app.route("/admin")
@app.route("/admin.html")
@require_roles("admin", login_href="/admin-login.html", login_label="Admin Login")
def admin_dashboard():
    return render_template_string(ADMIN_DASHBOARD_HTML, user=get_current_user(), csrf_token=get_csrf_token())


@app.route("/student/dashboard")
def student_dashboard_alias():
    return redirect("/student_dashboard.html")


@app.route("/apply.html")
def apply_page():
    return Response(APPLY_HTML, mimetype="text/html")


@app.route("/<path:filename>")
def serve_html_page(filename):
    resolved = resolve_html_file(filename)
    if not resolved:
        abort(404)
    html_text = open(resolved, "r", encoding="utf-8", errors="ignore").read()
    return Response(inject_portal_bridge(html_text, os.path.basename(resolved)), mimetype="text/html")


def create_admin_cli(username, email, password):
    if not all([username, email, password]) or len(password) < 6:
        raise SystemExit("Username, email, and password (6+ chars) are required.")
    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO users (fullname, username, email, role, course, year, specialization, password, is_active)
            VALUES ('System Administrator', ?, ?, 'admin', 'ALL', 'ALL', 'Administration', ?, 1)
            ON CONFLICT(username) DO UPDATE SET role='admin', password=excluded.password, is_active=1
            """,
            (username, email, generate_password_hash(password)),
        )
        conn.commit()
        print(f"Admin account '{username}' created/updated.")
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="EduSphere Portal Server")
    parser.add_argument("--create-admin", action="store_true", help="Create or promote the first admin user")
    parser.add_argument("--username", default="")
    parser.add_argument("--email", default="admin@edusphere.local")
    parser.add_argument("--password", default="")
    args, _ = parser.parse_known_args()

    if args.create_admin:
        create_admin_cli(args.username, args.email, args.password)
    else:
        port = int(os.environ.get("PORT", 5000))
        is_render = bool(os.environ.get("RENDER"))
        host = "0.0.0.0" if is_render else "127.0.0.1"
        debug = os.environ.get("FLASK_DEBUG", "0" if is_render else "1") == "1"
        app.run(host=host, port=port, debug=debug)
