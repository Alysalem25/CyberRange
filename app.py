import hmac
import os
import secrets
import sqlite3
import time
import uuid
from collections import defaultdict, deque
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, request,
                   render_template_string, send_from_directory, session)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# CR-010: no hardcoded fallback. Use the environment; otherwise an ephemeral random key
# (sessions are invalidated on restart, which is safe and avoids a guessable key).
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024          # CR-006: 5 MB upload cap
app.config["ALLOWED_UPLOAD_EXTENSIONS"] = {"txt", "md", "zip", "pdf", "png", "jpg", "jpeg", "pcap", "gz"}
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
app.config["CSRF_ENABLED"] = True
app.config["SHOW_DEMO_CREDENTIALS"] = os.environ.get("SHOW_DEMO_CREDENTIALS", "0") == "1"
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Jinja autoescape is ON for render_template_string; user data is only ever passed as
# template *variables*, never concatenated into template source (fixes SSTI + XSS).
LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
nav form{display:inline}nav button{background:none;color:#65d6c5;padding:0}
</style></head><body>
<nav><a href="/dashboard">CyberRange</a><a href="/profile">Profile</a>
<form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button>Logout</button></form></nav>
{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}
{{ body|safe }}
</body></html>
"""


def page(template, **ctx):
    """Render `template` (trusted, static source) with autoescaped variables."""
    body = render_template_string(template, csrf_token=csrf_token, **ctx)
    return render_template_string(LAYOUT, body=body, csrf_token=csrf_token)


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
"""

_initialized_dbs = set()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def setup():
    conn = db()
    conn.executescript(SCHEMA)
    # CR-007: drop historical duplicate solves, then enforce one solve per team/challenge.
    conn.execute("""DELETE FROM solves WHERE id NOT IN
                    (SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id)""")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_solves_team_challenge ON solves(team_id, challenge_id)")
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin", "admin@cyberrange.local", "AdminPass!2026", "admin"),
            ("maya", "maya@cyberrange.local", "MayaPass!2026", "player"),
            ("omar", "omar@cyberrange.local", "OmarPass!2026", "player"),
            ("sara", "sara@cyberrange.local", "SaraPass!2026", "author"),
        ]
        for u, e, p, r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u, e, generate_password_hash(p), r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title, cat, desc, pts, flag, hint, pub in [
            ("Cookie Crumbs", "Web", "Inspect how identity and session state are handled.", 100, "flag{cookie_crumbs}", "What does the browser send on every request?", 1),
            ("Hidden in Plain Sight", "Forensics", "Download the evidence bundle and inspect its metadata.", 150, "flag{metadata_matters}", "Look beyond the visible file contents.", 1),
            ("Team Spirit", "Web", "A challenge about team membership and access boundaries.", 200, "flag{teams_need_boundaries}", "Compare the UI with what the server enforces.", 0),
            ("The Scorekeeper", "Business Logic", "One successful solve should count once.", 250, "flag{one_solve_one_score}", "Think about simultaneous requests.", 0),
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title, cat, desc, pts, generate_password_hash(flag), hint, pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
    conn.commit()


@app.before_request
def initialize():
    key = app.config["DATABASE"]
    if key not in _initialized_dbs:
        setup()
        _initialized_dbs.add(key)


# ---------------------------------------------------------------- security helpers
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if not app.config.get("CSRF_ENABLED", True) or request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    if not hmac.compare_digest(sent, session.get("csrf", "")) or not session.get("csrf"):
        abort(400, "Invalid CSRF token")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return resp


_failed = defaultdict(deque)   # basic brute-force throttle (per client+identity)
MAX_FAILS, WINDOW = 10, 300


def throttled(key):
    q = _failed[key]
    while q and q[0] < time.time() - WINDOW:
        q.popleft()
    return len(q) >= MAX_FAILS


def current_role():
    uid = session.get("user_id")
    if not uid:
        return None
    row = db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
    return row["role"] if row else None


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"):
                return redirect("/login")
            if current_role() not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco


def can_access_team(team_id, user_id):
    row = db().execute("SELECT 1 FROM members WHERE team_id=? AND user_id=?", (team_id, user_id)).fetchone()
    return row is not None or current_role() == "admin"


def get_visible_challenge(challenge_id):
    """Unpublished challenges are visible only to admins/authors."""
    c = db().execute("SELECT * FROM challenges WHERE id=?", (challenge_id,)).fetchone()
    if not c or (not c["is_published"] and current_role() not in ("admin", "author")):
        abort(404)
    return c


PUBLIC_CHALLENGE_FIELDS = ("id", "competition_id", "title", "category", "description", "points", "hint", "file_name")


# ---------------------------------------------------------------- routes
@app.route("/")
def index():
    return redirect("/dashboard" if session.get("user_id") else "/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(password) < 8 or "@" not in email:
            flash("Username, email or password does not meet requirements.")
            return redirect("/register")
        try:
            cur = db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                               (username, email, generate_password_hash(password)))
            db().commit()
        except sqlite3.IntegrityError:
            flash("Registration failed.")
            return redirect("/register")
        session.clear()                      # prevent session fixation
        session["user_id"] = cur.lastrowid
        return redirect("/dashboard")
    return page("""<h1>Create player account</h1><form method=post>
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <label>Username</label><input name=username><label>Email</label><input name=email>
      <label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        key = f"{request.remote_addr}|{identity.lower()}"
        if throttled(key):
            abort(429)
        # CR-011/CR-002: parameterized query; malformed input can never alter SQL or crash.
        user = db().execute("SELECT * FROM users WHERE username = ? OR email = ?",
                            (identity, identity)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect("/dashboard")
        _failed[key].append(time.time())
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method=post>
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      {% if demo %}<p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>{% endif %}
      <a href=/register>Register</a>""", demo=app.config["SHOW_DEMO_CREDENTIALS"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


@app.route("/dashboard")
@login_required
def dashboard():
    comps = db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns = db().execute("SELECT announcements.*,users.username author FROM announcements "
                        "JOIN users ON users.id=announcements.author_id ORDER BY announcements.id DESC").fetchall()
    me = db().execute("SELECT username FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return page("""<h1>CyberRange Operations Hub</h1><p>Welcome, {{ me.username if me else '' }}</p>
      {% for c in comps %}<div class=card><h2>{{ c['name'] }}</h2><p>{{ c['description'] }}</p>
        <a href="/competition/{{ c['id'] }}">Open competition</a> <a href="/leaderboard/{{ c['id'] }}">Leaderboard</a></div>{% endfor %}
      {% for a in anns %}<div class=card><h3>{{ a['title'] }}</h3><div>{{ a['body'] }}</div><small>By {{ a['author'] }}</small></div>{% endfor %}""",
                comps=comps, anns=anns, me=me)


@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp = db().execute("SELECT * FROM competitions WHERE id=?", (cid,)).fetchone()
    if not comp:
        abort(404)
    sql = "SELECT * FROM challenges WHERE competition_id=?"
    if current_role() not in ("admin", "author"):
        sql += " AND is_published=1"
    rows = db().execute(sql, (cid,)).fetchall()
    return page("""<h1>{{ comp['name'] }}</h1><p>{{ comp['description'] }}</p>
      {% for c in rows %}<div class=card><h3>{{ c['title'] }}</h3><p>{{ c['category'] }} · {{ c['points'] }} points</p>
      <p>{{ c['description'] }}</p><a href="/challenge/{{ c['id'] }}">Open challenge</a></div>{% endfor %}""",
                comp=comp, rows=rows)


@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c = get_visible_challenge(challenge_id)
    return page("""<h1>{{ c.title }}</h1><p>{{ c.category }} · {{ c.points }} points</p>
      <div class=card>{{ c.description }}</div>
      <details><summary>Hint</summary><p>{{ c.hint }}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{ c.file_name }}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{ c.id }}"><input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)


@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn = db()
    c = get_visible_challenge(challenge_id)
    team = conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",
                        (session["user_id"],)).fetchone()
    if not team:
        flash("Join a team first.")
        return redirect(f"/challenge/{challenge_id}")
    key = f"submit|{session['user_id']}"
    if throttled(key):
        abort(429)
    flag = request.form.get("flag", "").strip()
    correct = check_password_hash(c["flag_hash"], flag)
    # Never persist the real flag; keep only a redacted marker for correct submissions.
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"], team["id"], challenge_id, "[correct]" if correct else flag[:250], int(correct)))
    if correct:
        # CR-007: atomic, idempotent award (UNIQUE index + INSERT OR IGNORE).
        cur = conn.execute("INSERT OR IGNORE INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                           (team["id"], challenge_id, c["points"]))
        flash("Correct flag! Points added." if cur.rowcount else "Correct, but your team already solved this challenge.")
    else:
        _failed[key].append(time.time())
        flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")


@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows = db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id AND s.challenge_id IN
        (SELECT id FROM challenges WHERE competition_id=?)
      GROUP BY t.id ORDER BY score DESC""", (cid,)).fetchall()
    return page("""<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>
      {% for r in rows %}<tr><td>{{ r['name'] }}</td><td>{{ r['score'] }}</td></tr>{% endfor %}</table>""", rows=rows)


@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
    if not t:
        abort(404)
    if not can_access_team(team_id, session["user_id"]):     # CR-004
        abort(403)
    members = db().execute("SELECT users.username,members.member_role FROM members JOIN users "
                           "ON users.id=members.user_id WHERE members.team_id=?", (team_id,)).fetchall()
    return page("""<h1>Team: {{ t['name'] }}</h1><ul>{% for m in members %}<li>{{ m['username'] }} — {{ m['member_role'] }}</li>{% endfor %}</ul>
      <a href="/api/team/{{ t['id'] }}/activity">Activity API</a>""", t=t, members=members)


@app.route("/team/join", methods=["POST"])
@login_required
def join_team():
    team_id = request.form.get("team_id", type=int)
    code = request.form.get("invite_code", "")
    t = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
    if not t or not hmac.compare_digest(str(t["invite_code"] or ""), code):
        flash("Invalid invite.")
        return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)", (team_id, session["user_id"]))
    db().commit()
    return redirect(f"/team/{team_id}")


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        # CR-001: only the email is user-editable; `role` from the form is ignored entirely.
        email = request.form.get("email", "").strip()
        if "@" not in email:
            flash("Invalid email.")
            return redirect("/profile")
        try:
            db().execute("UPDATE users SET email=? WHERE id=?", (email, session["user_id"]))
            db().commit()
        except sqlite3.IntegrityError:
            flash("Email already in use.")
            return redirect("/profile")
        flash("Profile updated.")
        return redirect("/profile")
    u = db().execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post><input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <label>Email</label><input name=email value="{{ u.email }}">
      <p class=muted>Role: {{ u.role }}</p><button>Save</button></form>""", u=u)


@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    # CR-005: only files registered on a visible challenge are served, via send_from_directory
    # (which rejects any path that resolves outside UPLOAD_FOLDER).
    row = db().execute("SELECT is_published FROM challenges WHERE file_name=?", (filename,)).fetchone()
    if not row or (not row["is_published"] and current_role() not in ("admin", "author")):
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    term = f"%{q}%"                                   # CR-002: parameterized
    sql = "SELECT id,title,category,points FROM challenges WHERE (title LIKE ? OR category LIKE ?)"
    if current_role() not in ("admin", "author"):
        sql += " AND is_published=1"
    rows = db().execute(sql, (term, term)).fetchall()
    return page("""<h1>Search</h1><form><input name=q value="{{ q }}"><button>Search</button></form>
      <ul>{% for r in rows %}<li><a href="/challenge/{{ r['id'] }}">{{ r['title'] }}</a></li>{% endfor %}</ul>""",
                q=q, rows=rows)                       # CR-003: autoescaped variable, not concatenation


@app.route("/manage")
@role_required("admin", "author")
def manage():
    rows = db().execute("SELECT * FROM challenges").fetchall()
    return page("""<h1>Challenge Management</h1><a href=/manage/new>New challenge</a>
      <ul>{% for r in rows %}<li>{{ r['title'] }} · {{ r['points'] }} points</li>{% endfor %}</ul>""", rows=rows)


def save_upload(f):
    """CR-006: sanitize name, allow-list extension, randomize stored name, stay inside UPLOAD_FOLDER."""
    safe = secure_filename(f.filename or "")
    ext = safe.rsplit(".", 1)[-1].lower() if "." in safe else ""
    if not safe or ext not in app.config["ALLOWED_UPLOAD_EXTENSIONS"]:
        abort(400, "File type not allowed")
    stored = f"{uuid.uuid4().hex}_{safe}"
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    f.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
    return stored


@app.route("/manage/new", methods=["GET", "POST"])
@role_required("admin", "author")                      # restored authorization check
def new_challenge():
    if request.method == "POST":
        f = request.files.get("file")
        filename = save_upload(f) if f and f.filename else None
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
                     (request.form.get("title"), request.form.get("category"), request.form.get("description"),
                      request.form.get("points", 100, type=int), generate_password_hash(request.form.get("flag", "")),
                      request.form.get("hint"), filename))
        db().commit()
        return redirect("/manage")
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>
      <input type=hidden name=csrf_token value="{{ csrf_token() }}">
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")


@app.route("/manage/announcement", methods=["POST"])
@role_required("admin", "author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"], request.form.get("title", ""), request.form.get("body", "")))
    db().commit()
    return redirect("/dashboard")


@app.route("/api/me")
@login_required
def api_me():
    u = db().execute("SELECT id,username,email,role FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return jsonify(dict(u))


@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    c = get_visible_challenge(cid)
    return jsonify({k: c[k] for k in PUBLIC_CHALLENGE_FIELDS})   # CR-008: allow-list, no flag_hash


@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    if not can_access_team(tid, session["user_id"]):
        abort(403)
    rows = db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""", (tid,)).fetchall()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    with app.app_context():
        setup()
    app.run(host="127.0.0.1", port=5000, debug=False)