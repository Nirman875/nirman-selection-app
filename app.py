import os, json, csv, io, secrets, sqlite3, time
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("NIRMAN_DATA_DIR", APP_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.environ.get("NIRMAN_DB_PATH", DATA_DIR / "nirman_selection.sqlite3"))
SECRET_KEY = os.environ.get("NIRMAN_SECRET_KEY")
if not SECRET_KEY:
    # Local development convenience only. Set a stable secret in production.
    SECRET_KEY = "dev-only-" + str((APP_DIR / ".dev-secret").resolve())
    secret_file = APP_DIR / ".dev-secret"
    if secret_file.exists():
        SECRET_KEY = secret_file.read_text().strip()
    else:
        SECRET_KEY = secrets.token_urlsafe(48)
        secret_file.write_text(SECRET_KEY)
        try: secret_file.chmod(0o600)
        except OSError: pass

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NIRMAN_HTTPS", "0") == "1",
    MAX_CONTENT_LENGTH=20 * 1024 * 1024,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

ROLES = {"Admin", "Associate", "Interviewer"}
PARTICIPANT_HEADERS = [
    "Participant ID", "Name", "Mobile", "Email", "College", "Location",
    "Application Date", "Interview Date & Time", "Interview Panel",
    "Assigned Person Email", "Assigned Interviewer",
    "Assigned Interviewer Email", "Participant Call Status",
    "Panel Notification Status", "Interview Attendance", "Interview Result",
    "Selection Call Status", "Pre-read PDF Status", "Batch Confirmation",
    "Fee Status", "Fee Follow-up Date", "Selected Batch", "Next Action",
    "Next Action Due Date", "Notes", "Schedule History", "Created At", "Updated At", "Updated By"
]
RESULTS = ["Selected", "Rejected", "On Hold", "Did Not Turn Up"]   # the only 4 outcomes (BRD)
RESULTS_L = {r.lower() for r in RESULTS}
PANELS = ["Panel 1", "Panel 2", "Panel 3", "Panel 4"]
BASE_FIELDS = {"Name", "Mobile", "Email", "College", "Location", "Application Date"}
ALIASES = {
    "Name": {"name","fullname","participantname","candidatename","studentname"},
    "Mobile": {"mobile","mobileno","mobilenumber","phone","phoneno","phonenumber","contact","contactno","contactnumber","whatsapp","whatsappnumber"},
    "Email": {"email","emailid","emailaddress","mail"},
    "College": {"college","collegename","institution","institute","university","organization"},
    "Location": {"location","city","district","place","address"},
}
ASSOCIATE_EDIT = {"Name","Mobile","Email","College","Location","Application Date",
    "Interview Date & Time", "Interview Panel", "Assigned Interviewer", "Assigned Interviewer Email",
    "Participant Call Status", "Panel Notification Status", "Selection Call Status", "Pre-read PDF Status",
    "Batch Confirmation", "Fee Status", "Fee Follow-up Date", "Selected Batch",
    "Next Action", "Next Action Due Date", "Notes"
}
INTERVIEWER_EDIT = {"Interview Result", "Notes"}
# Interviewers may register a new participant and route it to an Associate.
INTERVIEWER_CREATE = {
    "Name", "Mobile", "Email", "College", "Location", "Application Date",
    "Assigned Person", "Assigned Person Email", "Notes"
}
ROLE_TO_VIEW = {
    "Admin": {"dashboard", "participants", "followups", "rejected", "team", "profile", "history", "import"},
    "Associate": {"dashboard", "participants", "followups", "rejected", "profile", "history"},
    "Interviewer": {"dashboard", "participants", "rejected", "profile", "history"},
}
MAX_LOGIN_ATTEMPTS = 8
LOGIN_WINDOW = 900
login_attempts = {}

def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")

def db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('Admin','Associate','Interviewer')),
            active INTEGER NOT NULL DEFAULT 1,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS participants(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            participant_id TEXT NOT NULL UNIQUE,
            data_json TEXT NOT NULL,
            assigned_person_email TEXT NOT NULL DEFAULT '',
            assigned_interviewer_email TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            updated_by TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS activity_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            participant_id TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            user_email TEXT NOT NULL,
            user_name TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_participant_associate ON participants(assigned_person_email);
        CREATE INDEX IF NOT EXISTS idx_participant_interviewer ON participants(assigned_interviewer_email);
        CREATE INDEX IF NOT EXISTS idx_log_participant ON activity_log(participant_id);
        """)
        # First-run admin creation only; force a unique initial password from environment.
        if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            email = os.environ.get("NIRMAN_ADMIN_EMAIL", "").strip().lower()
            password = os.environ.get("NIRMAN_ADMIN_PASSWORD", "")
            name = os.environ.get("NIRMAN_ADMIN_NAME", "NIRMAN Administrator").strip()
            if email and password:
                if len(password) < 12:
                    raise RuntimeError("NIRMAN_ADMIN_PASSWORD must be at least 12 characters.")
                con.execute("INSERT INTO users(email,name,role,active,password_hash,created_at) VALUES(?,?,?,?,?,?)",
                            (email, name, "Admin", 1, generate_password_hash(password), now_iso()))

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with db() as con:
        row = con.execute("SELECT id,email,name,role,active FROM users WHERE id=?", (uid,)).fetchone()
    if not row or not row["active"]:
        session.clear()
        return None
    return dict(row)

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            if request.path.startswith("/api/"):
                return {"error": "Please sign in."}, 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            user = current_user()
            if user["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return deco

def log_activity(con, pid, action, user, details=""):
    con.execute("INSERT INTO activity_log(timestamp,participant_id,action,user_email,user_name,details) VALUES(?,?,?,?,?,?)",
                (now_iso(), str(pid or ""), action, user["email"], user["name"], details))

def json_data(row):
    return json.loads(row["data_json"])

def allowed_participant(user, row):
    if user["role"] == "Admin":
        return True
    if user["role"] == "Associate":
        return True
    if user["role"] == "Interviewer":
        assigned = (row["assigned_interviewer_email"] or "").lower() == user["email"].lower()
        # Keep records visible to the Interviewer who originally entered them,
        # even while an Associate is arranging the interview. This is a separate
        # visibility rule; it does not make that Interviewer the current assignee.
        try:
            record = json.loads(row["data_json"] or "{}")
        except (TypeError, ValueError, KeyError):
            record = {}
        created_by = str(record.get("Created By Email", "")).lower()
        return assigned or created_by == user["email"].lower()
    return False

def norm_mobile(v):
    d = "".join(ch for ch in str(v or "") if ch.isdigit())
    return d[-10:] if len(d) >= 10 else d

def find_duplicate(con, mobile, email, skip_pid=""):
    """Return (participant_id, name) of an existing record with same mobile or email, else None."""
    m = norm_mobile(mobile); e = str(email or "").strip().lower()
    if not m and not e: return None
    for r in con.execute("SELECT participant_id,data_json FROM participants").fetchall():
        if r["participant_id"] == skip_pid: continue
        d = json.loads(r["data_json"])
        if m and norm_mobile(d.get("Mobile")) == m: return r["participant_id"], d.get("Name","")
        if e and str(d.get("Email","")).strip().lower() == e: return r["participant_id"], d.get("Name","")
    return None

def result_blank(d):
    return str(d.get("Interview Result","")).strip().lower() in {"", "pending"}

def participant_rows(user):
    with db() as con:
        rows = con.execute("SELECT * FROM participants ORDER BY updated_at DESC, id DESC").fetchall()
    return [(r, json_data(r)) for r in rows if allowed_participant(user, r)]

def is_rejected(data):
    return str(data.get("Interview Result","")).strip().lower() in {"rejected","not selected"} or str(data.get("Selection Call Status","")).strip().lower()=="rejected"

def can_edit_field(role, key):
    if role == "Admin":
        return True
    if role == "Associate":
        return key in ASSOCIATE_EDIT
    if role == "Interviewer":
        return key in INTERVIEWER_EDIT
    return False

def ensure_csrf():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(24)
        session["_csrf"] = token
    return token

@app.before_request
def csrf_protect():
    if request.method == "POST" and request.endpoint not in {"login"}:
        expected = session.get("_csrf")
        supplied = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            abort(400, description="Invalid or expired request token. Refresh and try again.")

@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "csrf_token": ensure_csrf(), "app_name": "NIRMAN Selection Management", "PANELS": PANELS, "RESULTS": RESULTS}

@app.route("/login", methods=["GET","POST"])
def login():
    # Always show the login form, even when a session is already active.
    # This lets a shared browser switch between Admin, Associate, and Interviewer
    # accounts. Successful authentication clears the previous session below.
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        key = email
        attempts, first = login_attempts.get(key, (0, time.time()))
        if time.time() - first > LOGIN_WINDOW:
            attempts, first = 0, time.time()
        if attempts >= MAX_LOGIN_ATTEMPTS:
            flash("Too many login attempts. Wait 15 minutes and try again.", "error")
        else:
            with db() as con:
                user = con.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
            if user and user["active"] and check_password_hash(user["password_hash"], password):
                login_attempts.pop(key, None)
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = True
                ensure_csrf()
                return redirect(url_for("dashboard"))
            login_attempts[key] = (attempts+1, first)
            flash("Invalid email/password or inactive account.", "error")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@login_required
def dashboard():
    user = current_user()
    rows = participant_rows(user)
    all_data = [data for _, data in rows]
    active = [d for d in all_data if not is_rejected(d)]
    rejected = [d for d in all_data if is_rejected(d)]
    selected = [d for d in all_data if str(d.get("Interview Result", "")).strip().lower() == "selected"]
    pending = [d for d in active if result_blank(d)]
    due = [d for d in active if str(d.get("Next Action Due Date", "") or d.get("Fee Follow-up Date", "")).strip()]
    team_summary = []
    if user["role"] == "Admin":
        with db() as con:
            members = con.execute("SELECT id,email,name,role,active FROM users WHERE role IN ('Associate','Interviewer') ORDER BY role,name").fetchall()
            for member in members:
                assigned = con.execute(
                    "SELECT data_json,updated_at,updated_by FROM participants WHERE " +
                    ("assigned_person_email=? COLLATE NOCASE" if member["role"] == "Associate" else "assigned_interviewer_email=? COLLATE NOCASE"),
                    (member["email"],)
                ).fetchall()
                member_data = [json.loads(r["data_json"]) for r in assigned]
                log_count = con.execute("SELECT COUNT(*) FROM activity_log WHERE user_email=? COLLATE NOCASE", (member["email"],)).fetchone()[0]
                latest = con.execute("SELECT timestamp,action FROM activity_log WHERE user_email=? COLLATE NOCASE ORDER BY id DESC LIMIT 1", (member["email"],)).fetchone()
                team_summary.append({
                    "id": member["id"], "name": member["name"], "email": member["email"],
                    "role": member["role"], "active": member["active"], "assigned": len(assigned),
                    "completed": sum(1 for d in member_data if (str(d.get("Interview Result", "")).strip() or str(d.get("Selection Call Status", "")).strip().lower() in {"completed", "done", "selected", "rejected"})),
                    "pending": sum(1 for d in member_data if result_blank(d)),
                    "activity_count": log_count, "last_activity": latest["timestamp"] if latest else "No activity yet",
                    "last_action": latest["action"] if latest else ""
                })
    waiting_scheduling = []
    upcoming_interviews = []
    interviewer_completed = []
    if user["role"] == "Interviewer":
        for data in all_data:
            created_by_me = str(data.get("Created By Email", "")).lower() == user["email"].lower()
            assigned_to_me = str(data.get("Assigned Interviewer Email", "")).lower() == user["email"].lower()
            interview_date = str(data.get("Interview Date & Time", "")).strip()
            result = str(data.get("Interview Result", "")).strip().lower()
            if created_by_me and not interview_date:
                waiting_scheduling.append(data)
            if assigned_to_me and interview_date and result not in RESULTS_L:
                upcoming_interviews.append(data)
            if assigned_to_me and result in RESULTS_L:
                interviewer_completed.append(data)
    return render_template("dashboard.html", user=user, total=len(all_data), active=len(active),
                           rejected=len(rejected), selected=len(selected), pending=len(pending), due=len(due),
                           recent=all_data[:8], team_summary=team_summary,
                           waiting_scheduling=waiting_scheduling, upcoming_interviews=upcoming_interviews,
                           interviewer_completed=interviewer_completed)

@app.route("/profile")
@login_required
def profile():
    user=current_user()
    return render_template("profile.html", user=user)

@app.route("/participants")
@login_required
def participants():
    user=current_user()
    rows=participant_rows(user)
    rejected_only=request.args.get("view")=="rejected"
    # participant_rows() already returns (database_row, decoded_data) pairs.
    # Do not decode the tuple a second time; that caused the 500 error on this page.
    data=[(r,d) for r,d in rows]
    if rejected_only: data=[(r,d) for r,d in data if is_rejected(d)]
    else: data=[(r,d) for r,d in data if not is_rejected(d)]
    return render_template("participants.html", rows=data, headers=PARTICIPANT_HEADERS,
                           rejected_only=rejected_only, user=user)

@app.route("/followups")
@roles_required("Admin","Associate")
def followups():
    user=current_user()
    rows=participant_rows(user)
    items=[]
    today=datetime.now().date()
    for r,d in rows:
        if is_rejected(d): continue
        due=str(d.get("Next Action Due Date","") or d.get("Fee Follow-up Date","")).strip()
        action=str(d.get("Next Action","") or "Follow up").strip()
        if due:
            try:
                due_date=datetime.fromisoformat(due[:10]).date()
                status="Overdue" if due_date < today else ("Due today" if due_date == today else "Upcoming")
            except ValueError:
                status="Scheduled"
            items.append((r,d,due,action,status))
        elif str(d.get("Next Action","")).strip():
            items.append((r,d,"",action,"No due date"))
    items.sort(key=lambda x: x[2] or "9999-12-31")
    return render_template("followups.html", items=items)

@app.route("/participant/new")
@roles_required("Admin", "Associate")
def new_participant():
    with db() as con:
        team_users=con.execute("SELECT email,name,role FROM users WHERE active=1 ORDER BY name").fetchall()
    return render_template("participant_form.html", data={}, pid="", headers=PARTICIPANT_HEADERS, user=current_user(), team_users=team_users)

@app.route("/participant/<path:pid>")
@login_required
def edit_participant(pid):
    user=current_user()
    with db() as con:
        row=con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
    if not row or not allowed_participant(user,row): abort(404)
    data=json_data(row)
    with db() as con:
        team_users=con.execute("SELECT email,name,role FROM users WHERE active=1 ORDER BY name").fetchall()
    return render_template("participant_form.html", data=data, pid=pid, headers=PARTICIPANT_HEADERS, user=user, team_users=team_users)

@app.post("/participant/save")
@login_required
def save_participant():
    user=current_user()
    pid=request.form.get("participant_id","").strip()
    is_new = not bool(pid)
    before = {}
    if pid:
        with db() as con:
            row=con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
            if not row or not allowed_participant(user,row): abort(404)
            data=json_data(row); before=dict(data)
    else:
        if user["role"] not in {"Admin", "Associate"}: abort(403)
        data={}
        pid="NIR-" + secrets.token_hex(4).upper()
    incoming=request.form
    for key in PARTICIPANT_HEADERS:
        if key in {"Participant ID","Created At","Updated At","Updated By"}: continue
        editable = can_edit_field(user["role"], key)
        if is_new and user["role"] == "Associate" and (key in BASE_FIELDS or key == "Notes"):
            editable = True
        # An Interviewer who originally added the record can keep viewing it,
        # but only the currently assigned Interviewer may submit interview attendance/result.
        if user["role"] == "Interviewer" and not is_new and key in {"Interview Attendance", "Interview Result"}:
            assigned_email = str(row["assigned_interviewer_email"] or "").lower() if row else ""
            if assigned_email != user["email"].lower():
                editable = False
        if key in incoming and editable:
            data[key]=incoming.get(key,"").strip()

    # Route new Interviewer-entered records to an Associate; Associates can schedule
    # the interview and assign the appropriate Interviewer afterwards.
    assignment_checks = []
    if user["role"] == "Admin":
        assignment_checks = [("Assigned Person Email","Associate","Assigned Person"),
                             ("Assigned Interviewer Email","Interviewer","Assigned Interviewer")]
    elif is_new and user["role"] == "Interviewer":
        assignment_checks = [("Assigned Person Email","Associate","Assigned Person")]
    elif not is_new and user["role"] == "Associate":
        assignment_checks = [("Assigned Interviewer Email","Interviewer","Assigned Interviewer")]
    if assignment_checks:
        with db() as con:
            for email_key, role, name_key in assignment_checks:
                email=str(data.get(email_key,"")).strip().lower()
                if email:
                    assigned=con.execute("SELECT name,role,active FROM users WHERE email=? COLLATE NOCASE",(email,)).fetchone()
                    if not assigned or not assigned["active"] or assigned["role"]!=role:
                        flash(f"{email_key} must refer to an active {role} account.", "error")
                        return redirect(url_for("edit_participant",pid=pid) if request.form.get("participant_id") else url_for("new_participant"))
                    data[name_key]=assigned["name"]
                else:
                    data[name_key]=""
    if is_new:
        if not str(data.get("Name","")).strip():
            flash("Name is required.", "error"); return redirect(url_for("new_participant"))
        with db() as con:
            dup = find_duplicate(con, data.get("Mobile"), data.get("Email"))
        if dup:
            flash(f"Possible duplicate: {dup[1]} ({dup[0]}) already has this mobile/email. Open that record instead.", "error")
            return redirect(url_for("new_participant"))
        if user["role"] == "Associate":
            data["Assigned Person Email"] = user["email"]; data["Assigned Person"] = user["name"]
        data["Interview Attendance"] = "Not scheduled"
        data["Interview Result"] = ""
        data["Next Action"] = "Schedule interview"
    if is_new:
        # Preserve originator for traceability, even when current ownership changes.
        data["Created By Email"] = user["email"]
        data["Created By Name"] = user["name"]
    if is_new and user["role"] == "Interviewer":
        # The Interviewer registers the record; Associate owns the next action.
        # The creator can still see it in their waiting-for-scheduling list.
        data["Interview Attendance"] = "Awaiting scheduling"
        data["Interview Result"] = "Pending"
        data["Next Action"] = "Call participant and schedule interview"
    elif not is_new and user["role"] == "Associate":
        if str(data.get("Interview Date & Time", "")).strip() and str(data.get("Assigned Interviewer Email", "")).strip():
            if str(data.get("Interview Attendance", "")).strip().lower() in {"", "awaiting scheduling", "rescheduled"}:
                data["Interview Attendance"] = "Scheduled"
            data["Next Action"] = "Conduct interview"
            data["Panel Notification Status"] = "Pending"
    if not is_new and user["role"] in {"Admin", "Associate"}:
        old_dt = str(before.get("Interview Date & Time","")).strip()
        new_dt = str(data.get("Interview Date & Time","")).strip()
        if old_dt and new_dt and old_dt != new_dt:
            line = f"{now_iso()[:16].replace('T',' ')} - {old_dt.replace('T',' ')} -> {new_dt.replace('T',' ')} (by {user['name']})"
            data["Schedule History"] = (str(data.get("Schedule History","")) + "\n" + line).strip()
            data["Interview Attendance"] = "Rescheduled"
    if not is_new and user["role"] == "Interviewer":
        res = str(data.get("Interview Result","")).strip()
        if res in RESULTS:
            data["Interview Attendance"] = "Did Not Turn Up" if res == "Did Not Turn Up" else "Completed"
            data["Next Action"] = {"Selected":"Assign workshop batch and follow up","On Hold":"Follow up (On Hold)",
                                   "Did Not Turn Up":"Follow up / reschedule","Rejected":""}[res]

    data["Participant ID"]=pid
    now=now_iso()
    with db() as con:
        if not is_new:
            data["Created At"]=data.get("Created At") or row["created_at"]
            data["Updated At"]=now
            data["Updated By"]=user["email"]
            con.execute("UPDATE participants SET data_json=?, assigned_person_email=?, assigned_interviewer_email=?, updated_at=?, updated_by=? WHERE participant_id=?",
                        (json.dumps(data,ensure_ascii=False), str(data.get("Assigned Person Email","")).strip().lower(),
                         str(data.get("Assigned Interviewer Email","")).strip().lower(), now, user["email"], pid))
            changes = [f"{k}: '{before.get(k,'')}' -> '{data.get(k,'')}'" for k in PARTICIPANT_HEADERS
                       if k not in {"Created At","Updated At","Updated By","Schedule History"} and str(before.get(k,"")) != str(data.get(k,""))]
            log_activity(con,pid,"Participant updated",user,"; ".join(changes) or "Saved (no field changed)")
        else:
            data["Created At"]=now
            data["Updated At"]=now
            data["Updated By"]=user["email"]
            try:
                con.execute("INSERT INTO participants(participant_id,data_json,assigned_person_email,assigned_interviewer_email,created_at,updated_at,updated_by) VALUES(?,?,?,?,?,?,?)",
                            (pid,json.dumps(data,ensure_ascii=False),str(data.get("Assigned Person Email","")).strip().lower(),
                             str(data.get("Assigned Interviewer Email","")).strip().lower(),now,now,user["email"]))
            except sqlite3.IntegrityError:
                flash("Participant ID already exists. Please retry.", "error")
                return redirect(url_for("new_participant"))
            log_activity(con,pid,"Participant created",user,"New workshop participant created")
    if not is_new and user["role"] == "Associate" and str(data.get("Interview Date & Time", "")).strip() and str(data.get("Assigned Interviewer Email", "")).strip():
        flash("Interview schedule saved. The participant is now visible in the assigned Interviewer's login.", "success")
    else:
        flash("Participant saved successfully.", "success")
    return redirect(url_for("edit_participant",pid=pid))

@app.route("/history")
@login_required
def history():
    user=current_user()
    pid=request.args.get("pid","").strip()
    with db() as con:
        if user["role"]=="Admin" and not pid:
            rows=con.execute("SELECT * FROM activity_log ORDER BY id DESC LIMIT 200").fetchall()
        else:
            if not pid: abort(403)
            p=con.execute("SELECT * FROM participants WHERE participant_id=?",(pid,)).fetchone()
            if not p or not allowed_participant(user,p): abort(404)
            rows=con.execute("SELECT * FROM activity_log WHERE participant_id=? ORDER BY id DESC LIMIT 100",(pid,)).fetchall()
    return render_template("history.html", rows=rows, pid=pid)

@app.route("/team")
@roles_required("Admin")
def team():
    with db() as con:
        users=con.execute("SELECT id,email,name,role,active,created_at FROM users ORDER BY name").fetchall()
    return render_template("team.html", users=users)

@app.route("/team/<int:user_id>")
@roles_required("Admin")
def team_member_detail(user_id):
    with db() as con:
        member = con.execute("SELECT id,email,name,role,active,created_at FROM users WHERE id=?", (user_id,)).fetchone()
        if not member:
            abort(404)
        if member["role"] == "Associate":
            assigned_rows = con.execute("SELECT * FROM participants WHERE assigned_person_email=? COLLATE NOCASE ORDER BY updated_at DESC", (member["email"],)).fetchall()
        elif member["role"] == "Interviewer":
            assigned_rows = con.execute("SELECT * FROM participants WHERE assigned_interviewer_email=? COLLATE NOCASE ORDER BY updated_at DESC", (member["email"],)).fetchall()
        else:
            assigned_rows = []
        activities = con.execute("SELECT * FROM activity_log WHERE user_email=? COLLATE NOCASE ORDER BY id DESC LIMIT 100", (member["email"],)).fetchall()
    records = [(row, json_data(row)) for row in assigned_rows]
    assigned_data = [data for _, data in records]
    return render_template("team_member.html", member=member, records=records, activities=activities,
                           assigned_count=len(records), selected_count=sum(1 for d in assigned_data if str(d.get("Interview Result", "")).strip().lower()=="selected"),
                           pending_count=sum(1 for d in assigned_data if not str(d.get("Interview Result", "")).strip()),
                           rejected_count=sum(1 for d in assigned_data if is_rejected(d)))


@app.post("/team/save")
@roles_required("Admin")
def save_user():
    email=request.form.get("email","").strip().lower()
    name=request.form.get("name","").strip()
    role=request.form.get("role","").strip()
    password=request.form.get("password","")
    active=1 if request.form.get("active")=="1" else 0
    uid=request.form.get("id","").strip()
    if not email or "@" not in email or not name or role not in ROLES:
        flash("Enter a valid name, email and role.", "error"); return redirect(url_for("team"))
    with db() as con:
        if uid:
            old=con.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()
            if not old: abort(404)
            if int(uid)==current_user()["id"] and not active:
                flash("You cannot deactivate your own account.", "error"); return redirect(url_for("team"))
            if password and len(password)<12:
                flash("Password must contain at least 12 characters.", "error"); return redirect(url_for("team"))
            if password:
                con.execute("UPDATE users SET email=?,name=?,role=?,active=?,password_hash=? WHERE id=?",
                            (email,name,role,active,generate_password_hash(password),uid))
            else:
                con.execute("UPDATE users SET email=?,name=?,role=?,active=? WHERE id=?",(email,name,role,active,uid))
        else:
            if len(password)<12:
                flash("New users need a password of at least 12 characters.", "error"); return redirect(url_for("team"))
            try:
                con.execute("INSERT INTO users(email,name,role,active,password_hash,created_at) VALUES(?,?,?,?,?,?)",
                            (email,name,role,active,generate_password_hash(password),now_iso()))
            except sqlite3.IntegrityError:
                flash("That email already exists.", "error"); return redirect(url_for("team"))
        log_activity(con,"","Team account saved",current_user(),f"{email}; role={role}; active={active}")
    flash("Team account saved. Share the password securely with that team member.", "success")
    return redirect(url_for("team"))

@app.route("/import", methods=["GET","POST"])
@roles_required("Admin", "Associate")
def import_data():
    if request.method=="GET":
        return render_template("import.html")
    user=current_user(); is_admin = user["role"]=="Admin"
    uploaded=request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Choose an Excel (.xlsx) or CSV file.", "error")
        return redirect(url_for("import_data"))
    filename=secure_filename(uploaded.filename)
    raw=uploaded.read()
    try:
        tables={}
        if filename.lower().endswith(".csv"):
            tables["Participants"]=list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        elif filename.lower().endswith((".xlsx",".xlsm")):
            from openpyxl import load_workbook
            wb=load_workbook(io.BytesIO(raw),read_only=True,data_only=True)
            for ws in wb.worksheets:
                values=ws.iter_rows(values_only=True)
                headers=[str(x).strip() if x is not None else "" for x in next(values,[])]
                records=[]
                for vals in values:
                    if not any(v is not None and str(v).strip() for v in vals): continue
                    records.append({headers[i]: ("" if i>=len(vals) or vals[i] is None else str(vals[i])) for i in range(len(headers)) if headers[i]})
                tables[ws.title]=records
        else:
            flash("Unsupported file type. Upload .xlsx or .csv.", "error"); return redirect(url_for("import_data"))
        # participants sheet = the one named "Participants", otherwise the first sheet that is not Users/ActivityLog
        p_name = next((n for n in tables if n.lower()=="participants"), None) or next((n for n in tables if n.lower() not in {"users","activitylog"}), None)
        imported=0; logs=0; users=0; skipped_dup=0; skipped_blank=0; dup_names=[]
        replace = request.form.get("replace_existing")=="1"
        with db() as con:
            for sheet_name, records in tables.items():
                if sheet_name==p_name:
                    for rec in records:
                        data={str(k).strip(): ("" if v is None else str(v).strip()) for k,v in rec.items() if k}
                        # map common column names (Phone, Contact No, College Name ...) to our fields
                        for canon, names in ALIASES.items():
                            if not data.get(canon):
                                for k in list(data):
                                    if "".join(ch for ch in k.lower() if ch.isalnum()) in names and data[k]:
                                        data[canon]=data[k]; break
                        if not data.get("Name") and not data.get("Mobile"):
                            skipped_blank+=1; continue
                        pid=data.get("Participant ID","").strip()
                        now=now_iso()
                        exists=con.execute("SELECT id FROM participants WHERE participant_id=?",(pid,)).fetchone() if pid else None
                        if exists and not replace:
                            skipped_dup+=1; dup_names.append(data.get("Name","") or pid); continue
                        if not exists:
                            dup=find_duplicate(con, data.get("Mobile"), data.get("Email"))
                            if dup:
                                skipped_dup+=1; dup_names.append(data.get("Name","") or dup[0]); continue
                        if not pid:
                            pid="NIR-IMP-"+secrets.token_hex(4).upper(); data["Participant ID"]=pid
                        if not exists:
                            data.setdefault("Interview Attendance","Not scheduled"); data.setdefault("Next Action","Schedule interview")
                            data["Interview Result"]=data.get("Interview Result","") if data.get("Interview Result") in RESULTS else ""
                            if not data.get("Assigned Person Email") and user["role"]=="Associate":
                                data["Assigned Person Email"]=user["email"]; data["Assigned Person"]=user["name"]
                        ap=str(data.get("Assigned Person Email","")).strip().lower()
                        ai=str(data.get("Assigned Interviewer Email","")).strip().lower()
                        data["Created At"]=data.get("Created At") or now; data["Updated At"]=now; data["Updated By"]=user["email"]
                        if exists:
                            con.execute("UPDATE participants SET data_json=?,assigned_person_email=?,assigned_interviewer_email=?,updated_at=?,updated_by=? WHERE participant_id=?",
                                        (json.dumps(data,ensure_ascii=False),ap,ai,now,user["email"],pid))
                        else:
                            con.execute("INSERT INTO participants(participant_id,data_json,assigned_person_email,assigned_interviewer_email,created_at,updated_at,updated_by) VALUES(?,?,?,?,?,?,?)",
                                        (pid,json.dumps(data,ensure_ascii=False),ap,ai,now,now,user["email"]))
                        log_activity(con,pid,"Participant imported",user,"From file "+filename)
                        imported+=1
                elif sheet_name.lower()=="activitylog" and is_admin:
                    if request.form.get("import_logs")=="1":
                        for rec in records:
                            con.execute("INSERT INTO activity_log(timestamp,participant_id,action,user_email,user_name,details) VALUES(?,?,?,?,?,?)",
                                        (str(rec.get("Timestamp","") or now_iso()),str(rec.get("Participant ID","") or ""),
                                         str(rec.get("Action","") or "Imported history"),str(rec.get("User Email","") or "import"),
                                         str(rec.get("User Name","") or "Imported"),str(rec.get("Details","") or "")))
                            logs+=1
                elif sheet_name.lower()=="users" and is_admin:
                    for rec in records:
                        email=str(rec.get("Email","")).strip().lower()
                        name=str(rec.get("Name","")).strip() or email
                        role=str(rec.get("Role","")).strip().title()
                        if not email or "@" not in email or role not in ROLES: continue
                        if con.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE",(email,)).fetchone(): continue
                        con.execute("INSERT INTO users(email,name,role,active,password_hash,created_at) VALUES(?,?,?,?,?,?)",
                                    (email,name,role,0,generate_password_hash(secrets.token_urlsafe(20)),now_iso()))
                        users+=1
        msg=f"Import finished: {imported} participants added, {skipped_dup} duplicates skipped, {skipped_blank} empty rows skipped."
        if dup_names: msg+=" Duplicates: "+", ".join(dup_names[:8])+(" ..." if len(dup_names)>8 else "")
        if users: msg+=f" {users} inactive user accounts staged (set passwords in Team access)."
        flash(msg, "success")
    except Exception as exc:
        app.logger.exception("Import failed")
        flash("Import failed: "+str(exc), "error")
    return redirect(url_for("import_data"))

@app.route("/export.csv")
@roles_required("Admin", "Associate")
def export_csv():
    with db() as con:
        rows=con.execute("SELECT data_json FROM participants ORDER BY id").fetchall()
    output=io.StringIO()
    writer=csv.DictWriter(output,fieldnames=PARTICIPANT_HEADERS,extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        data=json.loads(row["data_json"])
        writer.writerow({h:data.get(h,"") for h in PARTICIPANT_HEADERS})
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")),mimetype="text/csv",as_attachment=True,download_name="NIRMAN_Participants_Export.csv")

@app.route("/health")
def health():
    return {"status":"ok"}

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="You do not have permission to perform this action."),403
@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="The record was not found or is not assigned to your account."),404
@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message=getattr(e,"description","Bad request.")),400

init_db()

if __name__ == "__main__":
    # For team use, run on a private server and put behind HTTPS. Do not expose Flask's dev server directly to the public internet.
    app.run(host=os.environ.get("NIRMAN_HOST","127.0.0.1"), port=int(os.environ.get("PORT","5000")), debug=False)
