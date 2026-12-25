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
    "Next Action Due Date", "Notes", "Schedule History",
    "Stage", "Selected Date", "Selection Call Due", "Selection Call Done On", "Fees Call Due", "Fees Call Done On",
    "Fee Deadline", "Fee Received On", "Fee Amount", "Final Confirmation Due", "Confirmation Mail Sent On", "Confirmed On", "Closed Reason",
    "Created At", "Updated At", "Updated By"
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
ASSOCIATE_EDIT = {"Name","Mobile","Email","College","Location","Application Date","Interview Date & Time","Interview Panel",
    "Assigned Interviewer","Assigned Interviewer Email","Notes"}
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
        CREATE TABLE IF NOT EXISTS comments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            participant_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            user_name TEXT NOT NULL,
            user_role TEXT NOT NULL DEFAULT '',
            text TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_comment_participant ON comments(participant_id);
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
    """Admin sees everything. Associate sees only the participants they own.
    Interviewer sees only the participants assigned to them for interview."""
    email = user["email"].lower()
    if user["role"] == "Admin":
        return True
    if user["role"] == "Associate":
        return (row["assigned_person_email"] or "").lower() == email
    if user["role"] == "Interviewer":
        return (row["assigned_interviewer_email"] or "").lower() == email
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
    u = current_user()
    return {"current_user": u, "csrf_token": ensure_csrf(), "app_name": "NIRMAN Selection Management", "PANELS": PANELS, "RESULTS": RESULTS,
            "STAGE_INFO": STAGE_INFO, "nav_counts": (stage_counts(u) if u and u["role"] in ("Admin", "Associate") else {})}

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
    if user["role"] == "Interviewer":
        return redirect(url_for("my_interviews"))
    if user["role"] == "Associate":
        return redirect(url_for("assoc_interviews"))
    rows = participant_rows(user)
    all_data = [data for _, data in rows]
    t0 = today_ist(); work_today = []; interview_alerts = 0
    for dd_ in all_data:
        st_ = stage_of(dd_); inf_ = STAGE_INFO.get(st_)
        if inf_ and inf_["due"]:
            due_ = parse_d(dd_.get(inf_["due"]))
            if due_ is None or due_ <= t0:
                work_today.append({"pid": dd_.get("Participant ID",""), "name": dd_.get("Name",""), "mobile": dd_.get("Mobile",""), "stage": st_, "slug": inf_["slug"],
                                   "due": dd_.get(inf_["due"],""), "badge": due_badge(dd_.get(inf_["due"],""))})
        elif st_ == "Interview":
            if str(dd_.get("Interview Result","")).strip() in ("On Hold","Did Not Turn Up") or not str(dd_.get("Interview Date & Time","")).strip() or not str(dd_.get("Assigned Interviewer Email","")).strip():
                interview_alerts += 1
    work_today.sort(key=lambda x: x["due"] or "0000")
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
                           recent=all_data[:8], team_summary=team_summary, stage_counts=stage_counts(user), work_today=work_today, interview_alerts=interview_alerts,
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
    user=current_user()
    if user["role"] == "Associate":
        return render_template("add_participant.html", interviewers=[u for u in team_users if u["role"] == "Interviewer"])
    return render_template("participant_form.html", data={}, pid="", headers=PARTICIPANT_HEADERS, user=user, team_users=team_users)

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
    if user["role"] == "Interviewer": abort(403)   # interviewers submit results from My interviews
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
        if is_new and user["role"] == "Associate" and (key in BASE_FIELDS or key in {"Notes","Interview Date & Time","Interview Panel","Assigned Interviewer Email"}):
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
    elif user["role"] == "Associate":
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
        data["Interview Result"] = ""
        data["Stage"] = "Interview"
        if user["role"] == "Associate" and (not str(data.get("Mobile","")).strip() or not str(data.get("Interview Date & Time","")).strip() or not str(data.get("Assigned Interviewer Email","")).strip()):
            flash("Please fill Name, Mobile, Interview date & time and the Interviewer.", "error"); return redirect(url_for("new_participant"))
        if str(data.get("Interview Date & Time","")).strip() and str(data.get("Assigned Interviewer Email","")).strip():
            data["Interview Attendance"] = "Scheduled"; data["Next Action"] = "Conduct interview"; data["Panel Notification Status"] = "Pending"
        else:
            data["Interview Attendance"] = "Not scheduled"; data["Next Action"] = "Schedule interview"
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
    if is_new and user["role"] in {"Admin","Associate"}:
        return redirect(url_for("assoc_interviews"))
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
                        exists=con.execute("SELECT id,assigned_person_email FROM participants WHERE participant_id=?",(pid,)).fetchone() if pid else None
                        if exists and user["role"]=="Associate" and (exists["assigned_person_email"] or "").lower()!=user["email"].lower():
                            skipped_dup+=1; dup_names.append(data.get("Name","") or pid); continue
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
                            if not data.get("Stage"): data["Stage"]="Interview"
                            data["Interview Result"]=data.get("Interview Result","") if data.get("Interview Result") in RESULTS else ""
                            if user["role"]=="Associate":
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
    user=current_user()
    with db() as con:
        rows=[r for r in con.execute("SELECT * FROM participants ORDER BY id").fetchall() if allowed_participant(user,r)]
    output=io.StringIO()
    writer=csv.DictWriter(output,fieldnames=PARTICIPANT_HEADERS,extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        data=json.loads(row["data_json"])
        writer.writerow({h:data.get(h,"") for h in PARTICIPANT_HEADERS})
    return send_file(io.BytesIO(output.getvalue().encode("utf-8-sig")),mimetype="text/csv",as_attachment=True,download_name="NIRMAN_Participants_Export.csv")

@app.route("/export.xlsx")
@roles_required("Admin", "Associate")
def export_xlsx():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    user=current_user()
    wb=Workbook(); ws=wb.active; ws.title="Participants"
    head_font=Font(name="Arial",bold=True,color="FFFFFF"); head_fill=PatternFill("solid",fgColor="174B3B")
    def sheet(ws, headers, rows):
        ws.append(headers)
        for c in ws[1]:
            c.font=head_font; c.fill=head_fill; c.alignment=Alignment(vertical="center",wrap_text=True)
        for r in rows: ws.append([("" if v is None else str(v)) for v in r])
        for i,h in enumerate(headers,1):
            longest=max([len(str(h))]+[len(str(ws.cell(row=r,column=i).value or "")) for r in range(2,min(ws.max_row,200)+1)])
            ws.column_dimensions[get_column_letter(i)].width=min(max(12,longest+2),45)
        ws.freeze_panes="A2"; ws.auto_filter.ref=ws.dimensions
        for row in ws.iter_rows(min_row=2):
            for c in row: c.font=Font(name="Arial",size=10)
    with db() as con:
        rows=[r for r in con.execute("SELECT * FROM participants ORDER BY id").fetchall() if allowed_participant(user,r)]
        data=[json.loads(r["data_json"]) for r in rows]
        sheet(ws, PARTICIPANT_HEADERS, [[d.get(h,"") for h in PARTICIPANT_HEADERS] for d in data])
        if user["role"]=="Admin":
            logs=con.execute("SELECT timestamp,participant_id,action,user_name,user_email,details FROM activity_log ORDER BY id").fetchall()
            sheet(wb.create_sheet("ActivityLog"), ["Timestamp","Participant ID","Action","User Name","User Email","Details"], [list(l) for l in logs])
    buf=io.BytesIO(); wb.save(buf); buf.seek(0)
    return send_file(buf,mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",as_attachment=True,download_name="NIRMAN_Participants_Export.xlsx")

# ===================== Simple stage pipeline =====================
from datetime import date, timezone
IST = timezone(timedelta(hours=5, minutes=30))
SELECTION_CALL_DAYS = 2   # selection call = 2 days after the interview result "Selected"
FEES_CALL_DAYS = 1        # fees call = next day after the selection call
BUFFER_DAYS = 7           # fee collection buffer after the fees call
CONFIRM_DAYS = 1          # final confirmation = 1 day after fees are received (editable)

STAGE_INFO = {
    "Selection Call": {"slug": "selection-call", "nav": "1 Selection call", "title": "Selection call", "due": "Selection Call Due", "done": "Call done",
                       "hint": "Selected participants. Call them with the good news. Due = 2 days after selection."},
    "Fees Call": {"slug": "fees-call", "nav": "2 Fees call", "title": "Fees call", "due": "Fees Call Due", "done": "Fees call done",
                  "hint": "Call to explain the fees. Due = the day after the selection call."},
    "Fee Collection": {"slug": "fee-collection", "nav": "3 Fee collection", "title": "Fee collection", "due": "Fee Deadline", "done": "Fees received",
                       "hint": "7-day buffer to pay. Overdue ones need a reminder call."},
    "Final Confirmation": {"slug": "final-confirmation", "nav": "4 Final confirmation", "title": "Final confirmation", "due": "Final Confirmation Due", "done": "Mark confirmed",
                           "hint": "Confirm by call, then send the confirmation letter / mail."},
    "Confirmed": {"slug": "confirmed", "nav": "Confirmed", "title": "Confirmed", "due": None, "done": "",
                  "hint": "Fully confirmed for the workshop."},
    "Closed": {"slug": "closed", "nav": "Closed", "title": "Closed", "due": None, "done": "",
               "hint": "Rejected or dropped. You can reopen a person if needed."},
}
SLUG_STAGE = {v["slug"]: k for k, v in STAGE_INFO.items()}
PREV_STAGE = {"Fees Call": "Selection Call", "Fee Collection": "Fees Call", "Final Confirmation": "Fee Collection", "Confirmed": "Final Confirmation"}
ALL_STAGES = ["Interview"] + list(STAGE_INFO)

def today_ist():
    return datetime.now(IST).date()

def parse_d(s):
    try:
        return date.fromisoformat(str(s or "").strip()[:10])
    except ValueError:
        return None

def stage_of(d):
    s = str(d.get("Stage", "")).strip()
    if s in ALL_STAGES:
        return s
    res = str(d.get("Interview Result", "")).strip().lower()
    if res == "selected": return "Selection Call"
    if res in ("rejected", "not selected"): return "Closed"
    return "Interview"

def due_badge(s):
    dd = parse_d(s); t = today_ist()
    if not dd: return ("No date", "soon")
    n = (dd - t).days
    if n < 0: return (f"Overdue {-n}d", "overdue")
    if n == 0: return ("Today", "today")
    if n == 1: return ("Tomorrow", "soon")
    return (f"In {n} days", "soon")

def wa_num(mobile):
    digits = "".join(ch for ch in str(mobile or "") if ch.isdigit())
    if len(digits) == 10: return "91" + digits
    if len(digits) == 12 and digits.startswith("91"): return digits
    return ""

app.jinja_env.globals.update(stage_of=stage_of, due_badge=due_badge, wa_num=wa_num, today_ist=today_ist)

def stage_counts(user=None):
    counts = {k: 0 for k in ALL_STAGES}
    with db() as con:
        for r in con.execute("SELECT * FROM participants"):
            if user is None or allowed_participant(user, r):
                counts[stage_of(json.loads(r["data_json"]))] += 1
    return counts

def back_url(default):
    b = request.form.get("back", "")
    return b if b.startswith("/") and not b.startswith("//") else default

def put(con, pid, d, user):
    now = now_iso(); d["Updated At"] = now; d["Updated By"] = user["email"]
    con.execute("UPDATE participants SET data_json=?, updated_at=?, updated_by=? WHERE participant_id=?",
                (json.dumps(d, ensure_ascii=False), now, user["email"], pid))

def add_comment(con, pid, user, text):
    con.execute("INSERT INTO comments(participant_id,timestamp,user_name,user_role,text) VALUES(?,?,?,?,?)",
                (pid, now_iso(), user["name"], user["role"], text[:1000]))

def last_comments(con):
    rows = con.execute("SELECT c.* FROM comments c JOIN (SELECT participant_id, MAX(id) mid FROM comments GROUP BY participant_id) m ON c.id=m.mid").fetchall()
    return {r["participant_id"]: dict(r) for r in rows}

def set_next(d):
    info = STAGE_INFO.get(d.get("Stage"))
    if info and info["due"]:
        d["Next Action"] = info["title"]; d["Next Action Due Date"] = d.get(info["due"], "")
    else:
        d["Next Action"] = "Done" if d.get("Stage") == "Confirmed" else ""; d["Next Action Due Date"] = ""

def advance(d, stage, form, t):
    if stage == "Selection Call":
        d["Selection Call Done On"] = t.isoformat(); d["Selection Call Status"] = "Completed"
        d["Stage"] = "Fees Call"; d["Fees Call Due"] = (t + timedelta(days=FEES_CALL_DAYS)).isoformat()
    elif stage == "Fees Call":
        d["Fees Call Done On"] = t.isoformat(); d["Stage"] = "Fee Collection"
        d["Fee Deadline"] = (t + timedelta(days=BUFFER_DAYS)).isoformat(); d["Fee Status"] = "Pending"
    elif stage == "Fee Collection":
        rec = parse_d(form.get("received_on")) or t
        d["Fee Received On"] = rec.isoformat(); d["Fee Status"] = "Paid"
        amt = form.get("amount", "").strip()
        if amt: d["Fee Amount"] = amt
        d["Stage"] = "Final Confirmation"; d["Final Confirmation Due"] = (rec + timedelta(days=CONFIRM_DAYS)).isoformat()
    elif stage == "Final Confirmation":
        batch = form.get("batch", "").strip()
        if batch: d["Selected Batch"] = batch
        d["Confirmed On"] = t.isoformat(); d["Batch Confirmation"] = "Confirmed"; d["Stage"] = "Confirmed"
    set_next(d)

def row_obj(r, cmts, info=None):
    d = json_data(r)
    due = d.get(info["due"], "") if info and info["due"] else ""
    return {"pid": r["participant_id"], "d": d, "due": due, "badge": due_badge(due) if due else None, "cmt": cmts.get(r["participant_id"])}

def active_interviewers(con):
    return con.execute("SELECT name,email FROM users WHERE role='Interviewer' AND active=1 ORDER BY name").fetchall()

@app.route("/pipeline/<slug>")
@roles_required("Admin", "Associate")
def stage_page(slug):
    user = current_user()
    stage = SLUG_STAGE.get(slug)
    if not stage: abort(404)
    info = STAGE_INFO[stage]
    with db() as con:
        cmts = last_comments(con)
        rows = [row_obj(r, cmts, info) for r in con.execute("SELECT * FROM participants").fetchall() if allowed_participant(user, r) and stage_of(json_data(r)) == stage]
    if info["due"]:
        rows.sort(key=lambda x: (x["due"] or "9999", x["d"].get("Name", "")))
    else:
        rows.sort(key=lambda x: x["d"].get("Updated At", ""), reverse=True)
    return render_template("stage.html", stage=stage, info=info, rows=rows, prev=PREV_STAGE.get(stage))

@app.route("/pipeline/interviews")
@roles_required("Admin", "Associate")
def assoc_interviews():
    user = current_user()
    unscheduled, scheduled, needs = [], [], []
    with db() as con:
        cmts = last_comments(con); interviewers = active_interviewers(con)
        for r in con.execute("SELECT * FROM participants").fetchall():
            d = json_data(r)
            if not allowed_participant(user, r) or stage_of(d) != "Interview": continue
            o = row_obj(r, cmts)
            res = str(d.get("Interview Result", "")).strip()
            if res in ("On Hold", "Did Not Turn Up"): needs.append(o)
            elif not str(d.get("Interview Date & Time", "")).strip() or not str(d.get("Assigned Interviewer Email", "")).strip(): unscheduled.append(o)
            else: scheduled.append(o)
    scheduled.sort(key=lambda x: x["d"].get("Interview Date & Time", ""))
    return render_template("assoc_interviews.html", unscheduled=unscheduled, scheduled=scheduled, needs=needs, interviewers=interviewers)

@app.post("/p/<path:pid>/action")
@roles_required("Admin", "Associate")
def p_action(pid):
    user = current_user(); act = request.form.get("action", ""); back = back_url(url_for("dashboard")); t = today_ist()
    with db() as con:
        row = con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
        if not row or not allowed_participant(user, row): abort(404)
        d = json_data(row); stage = stage_of(d); msg = ""
        if act == "done" and stage in ("Selection Call", "Fees Call", "Fee Collection", "Final Confirmation"):
            advance(d, stage, request.form, t); msg = f"{stage} done. Now in: {d['Stage']}"
        elif act == "set_due":
            info = STAGE_INFO.get(stage); nd = parse_d(request.form.get("due"))
            if not (info and info["due"] and nd):
                flash("Pick a valid date.", "error"); return redirect(back)
            old = d.get(info["due"], ""); d[info["due"]] = nd.isoformat(); set_next(d)
            msg = f"{info['due']}: {old or '-'} -> {nd.isoformat()}"
        elif act == "back":
            if stage == "Selection Call":
                d.update({"Stage": "Interview", "Interview Result": "", "Interview Attendance": "Scheduled", "Selected Date": "", "Selection Call Due": ""})
                d["Next Action"] = "Conduct interview"; d["Next Action Due Date"] = ""; d["Interviewer Seen"] = ""
            elif stage in PREV_STAGE:
                d["Stage"] = PREV_STAGE[stage]; set_next(d)
            else:
                abort(400)
            msg = f"Moved back from {stage} to {d['Stage']}"
        elif act == "drop":
            reason = request.form.get("reason", "").strip()
            d["Stage"] = "Closed"; d["Closed Reason"] = reason or f"Dropped at {stage}"; set_next(d)
            if stage == "Fee Collection": d["Fee Status"] = "Not committed"
            add_comment(con, pid, user, f"Closed at '{stage}': {d['Closed Reason']}"); msg = f"Closed at {stage}"
        elif act == "reopen" and stage == "Closed":
            d.update({"Stage": "Interview", "Interview Result": "", "Closed Reason": "", "Interviewer Seen": ""})
            d["Interview Attendance"] = "Scheduled" if d.get("Interview Date & Time") else "Not scheduled"; set_next(d); msg = "Reopened"
        elif act == "mail_sent":
            d["Confirmation Mail Sent On"] = t.isoformat(); msg = "Confirmation mail marked as sent"
        elif act == "reschedule" and stage == "Interview":
            dt = request.form.get("dt", "").strip(); panel = request.form.get("panel", "").strip(); iv = request.form.get("interviewer", "").strip().lower()
            if not dt or not iv:
                flash("Choose interview date/time and an Interviewer.", "error"); return redirect(back)
            u = con.execute("SELECT name,role,active FROM users WHERE email=? COLLATE NOCASE", (iv,)).fetchone()
            if not u or not u["active"] or u["role"] != "Interviewer":
                flash("Interviewer must be an active Interviewer account.", "error"); return redirect(back)
            old = str(d.get("Interview Date & Time", "")).strip(); prev = str(d.get("Interview Result", "")).strip()
            if old and (old != dt or prev):
                line = f"{now_iso()[:16].replace('T',' ')} - {old.replace('T',' ')} -> {dt.replace('T',' ')}" + (f" (previous result: {prev})" if prev else "") + f" by {user['name']}"
                d["Schedule History"] = (str(d.get("Schedule History", "")) + "\n" + line).strip()
            d.update({"Interview Date & Time": dt, "Assigned Interviewer": u["name"], "Assigned Interviewer Email": iv,
                      "Interview Result": "", "Interview Attendance": "Rescheduled" if old else "Scheduled", "Interviewer Seen": "", "Next Action": "Conduct interview"})
            if panel: d["Interview Panel"] = panel
            con.execute("UPDATE participants SET assigned_interviewer_email=? WHERE participant_id=?", (iv, pid))
            msg = f"Interview set for {dt.replace('T',' ')} with {u['name']}"
        else:
            abort(400)
        put(con, pid, d, user); log_activity(con, pid, "Pipeline: " + act, user, msg)
    flash(msg or "Saved.", "success")
    return redirect(back)

@app.post("/p/<path:pid>/comment")
@login_required
def p_comment(pid):
    user = current_user(); text = request.form.get("text", "").strip(); back = back_url(url_for("participant_card", pid=pid))
    with db() as con:
        row = con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
        if not row or not allowed_participant(user, row): abort(404)
        if text:
            add_comment(con, pid, user, text); log_activity(con, pid, "Comment added", user, text[:120])
    return redirect(back)

@app.post("/p/<path:pid>/result")
@roles_required("Interviewer", "Admin")
def p_result(pid):
    user = current_user(); res = request.form.get("result", "").strip(); remarks = request.form.get("remarks", "").strip(); t = today_ist()
    back = back_url(url_for("my_interviews"))
    if res not in RESULTS:
        flash("Choose one of the four outcomes.", "error"); return redirect(back)
    with db() as con:
        row = con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
        if not row: abort(404)
        if user["role"] == "Interviewer" and (row["assigned_interviewer_email"] or "").lower() != user["email"].lower(): abort(403)
        d = json_data(row)
        d["Interview Result"] = res; d["Interview Attendance"] = "Did Not Turn Up" if res == "Did Not Turn Up" else "Completed"
        d["Interviewed By"] = user["name"]; d["Interview Result On"] = t.isoformat()
        if res == "Selected":
            d["Stage"] = "Selection Call"; d["Selected Date"] = t.isoformat()
            d["Selection Call Due"] = (t + timedelta(days=SELECTION_CALL_DAYS)).isoformat()
        elif res == "Rejected":
            d["Stage"] = "Closed"; d["Closed Reason"] = "Rejected at interview"
        else:
            d["Stage"] = "Interview"
        set_next(d)
        if res == "On Hold": d["Next Action"] = "Decide on hold"
        if res == "Did Not Turn Up": d["Next Action"] = "Reschedule interview"
        add_comment(con, pid, user, f"Interview result: {res}." + (f" {remarks}" if remarks else ""))
        put(con, pid, d, user); log_activity(con, pid, "Interview result", user, res)
    flash(f"Result saved: {res}.", "success")
    return redirect(back)

@app.route("/my-interviews")
@roles_required("Interviewer", "Admin")
def my_interviews():
    user = current_user(); t = today_ist(); pending, done = [], []
    with db() as con:
        if user["role"] == "Interviewer":
            rows = con.execute("SELECT * FROM participants WHERE assigned_interviewer_email=? COLLATE NOCASE", (user["email"],)).fetchall()
        else:
            rows = con.execute("SELECT * FROM participants").fetchall()
        cmts = last_comments(con)
        for r in rows:
            d = json_data(r); o = row_obj(r, cmts)
            if stage_of(d) == "Interview" and result_blank(d) and str(d.get("Interview Date & Time", "")).strip():
                dd = parse_d(d.get("Interview Date & Time"))
                o["new"] = not d.get("Interviewer Seen"); o["when"] = due_badge(dd.isoformat()) if dd else None
                pending.append(o)
            elif str(d.get("Interview Result", "")).strip() in RESULTS:
                done.append(o)
        if user["role"] == "Interviewer":
            for o in pending:
                if o["new"]:
                    o["d"]["Interviewer Seen"] = now_iso()
                    con.execute("UPDATE participants SET data_json=? WHERE participant_id=?", (json.dumps(o["d"], ensure_ascii=False), o["pid"]))
    pending.sort(key=lambda x: x["d"].get("Interview Date & Time", ""))
    done.sort(key=lambda x: x["d"].get("Updated At", ""), reverse=True)
    today_n = sum(1 for o in pending if o["when"] and o["when"][0] == "Today")
    tomorrow_n = sum(1 for o in pending if o["when"] and o["when"][0] == "Tomorrow")
    return render_template("my_interviews.html", pending=pending, done=done[:15], today_n=today_n, tomorrow_n=tomorrow_n,
                           new_n=sum(1 for o in pending if o["new"]))

@app.route("/card/<path:pid>")
@login_required
def participant_card(pid):
    user = current_user()
    with db() as con:
        row = con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
        if not row or not allowed_participant(user, row): abort(404)
        comments = con.execute("SELECT * FROM comments WHERE participant_id=? ORDER BY id DESC", (pid,)).fetchall()
        logs = con.execute("SELECT * FROM activity_log WHERE participant_id=? ORDER BY id DESC LIMIT 60", (pid,)).fetchall()
    d = json_data(row)
    return render_template("card.html", pid=pid, d=d, stage=stage_of(d), comments=comments, logs=logs)

@app.route("/p/<path:pid>/letter")
@roles_required("Admin", "Associate")
def confirmation_letter(pid):
    user = current_user()
    with db() as con:
        row = con.execute("SELECT * FROM participants WHERE participant_id=?", (pid,)).fetchone()
    if not row or not allowed_participant(user, row): abort(404)
    return render_template("letter.html", pid=pid, d=json_data(row))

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
