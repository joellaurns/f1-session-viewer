import os
import re
import secrets
import tempfile
import time
from functools import wraps

import requests
from flask import Flask, abort, jsonify, make_response, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

import auth

app = Flask(__name__)


def _load_secret_key():
    """Return a stable signing key, even when SECRET_KEY is not configured.

    On a host with more than one worker, a random per-process key would make
    every session cookie invalid as soon as a request landed on another worker
    (sign-up, 2FA, login and predictions would all appear broken). Persisting a
    generated key next to the app keeps the cookie valid across workers and
    restarts. SECRET_KEY still wins when it is set.
    """
    configured = os.environ.get("SECRET_KEY")
    if configured:
        return configured

    path = os.environ.get("SECRET_KEY_FILE")
    if not path:
        path = os.path.join(app.instance_path, "secret_key")
        try:
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
            if not os.access(directory, os.W_OK):
                raise OSError
        except OSError:
            # Read-only application directory: use a shared temp file so
            # workers still agree on the key.
            path = os.path.join(tempfile.gettempdir(), "f1-session-viewer-secret-key")
    try:
        directory = os.path.dirname(os.path.abspath(path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        try:
            with open(path, encoding="utf-8") as fh:
                stored = fh.read().strip()
            if stored:
                return stored
        except FileNotFoundError:
            pass

        key = secrets.token_hex(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            # Another worker won the race; use the key it wrote. The file may
            # exist for a moment before its contents are flushed, so retry.
            for _ in range(10):
                with open(path, encoding="utf-8") as fh:
                    stored = fh.read().strip()
                if stored:
                    return stored
                time.sleep(0.05)
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(key)
            return key
    except OSError:
        pass

    # Read-only filesystem and no SECRET_KEY: sessions last for this process.
    return secrets.token_hex(32)


app.secret_key = _load_secret_key()


class _PrefixMiddleware:
    """Serve the app under URL_PREFIX even if the proxy does not strip it.

    Most proxies send X-Forwarded-Prefix (handled by ProxyFix below), but a
    few only expose a sub-path and forward the prefix as part of PATH_INFO.
    Setting URL_PREFIX=/f1 makes url_for() generate /f1/... URLs and also
    accepts unprefixed requests, so the app works either way.
    """

    def __init__(self, wsgi_app, prefix):
        self.wsgi_app = wsgi_app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        prefix = self.prefix
        script_name = environ.get("SCRIPT_NAME", "")
        path = environ.get("PATH_INFO", "")

        if prefix:
            if path == prefix or path.startswith(prefix + "/"):
                environ["PATH_INFO"] = path[len(prefix):] or "/"
            if not (script_name == prefix or script_name.startswith(prefix + "/")):
                environ["SCRIPT_NAME"] = script_name.rstrip("/") + prefix

        return self.wsgi_app(environ, start_response)


# EduCloud (like most hosts) terminates TLS and may mount the app under a
# path prefix. Without this, url_for(), redirects and the session cookie all
# point at the proxy's root and every form round-trip fails.
app.wsgi_app = ProxyFix(
    app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1
)

_url_prefix = (os.environ.get("URL_PREFIX") or "").strip()
if _url_prefix:
    if not _url_prefix.startswith("/"):
        _url_prefix = "/" + _url_prefix
    _url_prefix = _url_prefix.rstrip("/")
    if _url_prefix:
        # ProxyFix runs first so a real X-Forwarded-Prefix still wins; the
        # wrapper only adds a prefix when the proxy did not supply one.
        app.wsgi_app = ProxyFix(
            _PrefixMiddleware(app.wsgi_app, _url_prefix),
            x_for=1,
            x_proto=1,
            x_host=1,
            x_port=1,
            x_prefix=1,
        )

app.config.update(
    # A unique name avoids clashes with other Flask apps hosted on the same
    # EduCloud domain; their "session" cookies would otherwise overwrite ours.
    SESSION_COOKIE_NAME="f1_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
)

# "1"/"true" or "0"/"false" force the Secure flag; otherwise it follows the
# actual request scheme (after ProxyFix), so the same build works over HTTP in
# a preview URL and over HTTPS in production.
_secure_override = os.environ.get("SESSION_COOKIE_SECURE")
if _secure_override is not None:
    _secure_override = _secure_override.strip()
    if not _secure_override:
        _secure_override = None
    else:
        _secure_override = _secure_override.lower() in {"1", "true", "yes", "on"}


def _request_is_https():
    if request.is_secure:
        return True
    # Some proxies only send the RFC 7239 Forwarded header.
    forwarded = request.headers.get("Forwarded", "")
    return "proto=https" in forwarded.lower()


@app.before_request
def _configure_session_cookie():
    secure = _secure_override if _secure_override is not None else _request_is_https()
    app.config["SESSION_COOKIE_SECURE"] = secure

    # EduCloud previews are often rendered in an iframe on another site.
    # Browsers do not send SameSite=Lax cookies in that third-party context,
    # which silently loses pending sign-ups and 2FA logins between the form
    # POST and the redirect. SameSite=None keeps those flows working; it is
    # only valid together with Secure (i.e. over HTTPS).
    app.config["SESSION_COOKIE_SAMESITE"] = "None" if secure else "Lax"


OPENF1 = "https://api.openf1.org/v1"
YEARS = ["2025", "2024", "2023", "2022"]


# ── OpenF1 client ────────────────────────────────────────────────────────────

class OpenF1Error(Exception):
    pass


_cache = {}  # historical data never changes, so cache every response


def openf1(path, retries=3, delay=0.8, **params):
    key = (path, tuple(sorted(params.items())))
    if key in _cache:
        return _cache[key]

    for attempt in range(retries + 1):
        try:
            res = requests.get(f"{OPENF1}{path}", params=params, timeout=20)
        except requests.RequestException:
            raise OpenF1Error("Could not reach OpenF1. Check your connection and try again.")
        if res.status_code == 429:
            if attempt == retries:
                raise OpenF1Error("Rate limit reached — please wait a moment and try again.")
            time.sleep(delay * 2 ** attempt)
            continue
        if res.status_code == 404:  # OpenF1 answers 404 when a query matches nothing
            _cache[key] = []
            return []
        if not res.ok:
            raise OpenF1Error(f"OpenF1 {res.status_code}: {res.reason}")
        _cache[key] = res.json()
        return _cache[key]
    raise OpenF1Error("Request failed after retries.")


def get_meetings(year):
    return sorted(openf1("/meetings", year=year), key=lambda m: m["meeting_key"])


def get_race_session(meeting_key):
    sessions = openf1("/sessions", meeting_key=meeting_key, session_name="Race")
    return sessions[0] if sessions else None


_results_cache = {}


def get_results(session_key):
    """Final classification, plus best laps and lap-time series for the top 5."""
    if session_key in _results_cache:
        return _results_cache[session_key]

    drivers = openf1("/drivers", session_key=session_key)
    positions = {e["driver_number"]: e["position"] for e in openf1("/position", session_key=session_key)}

    rows = sorted(
        ({**d, "position": positions[d["driver_number"]], "best_lap": None}
         for d in drivers if d["driver_number"] in positions),
        key=lambda r: r["position"],
    )

    # Laps only for the top 5, one request at a time to stay under the rate limit
    top5 = rows[:5]
    laps_by_driver = {}
    for i, row in enumerate(top5):
        if i:
            time.sleep(0.4)
        laps = openf1("/laps", session_key=session_key, driver_number=row["driver_number"])
        laps_by_driver[row["driver_number"]] = {
            lap["lap_number"]: lap["lap_duration"]
            for lap in laps
            if lap["lap_number"] and lap["lap_duration"] and lap["lap_duration"] > 0
        }
        row["best_lap"] = min(laps_by_driver[row["driver_number"]].values(), default=None)

    lap_numbers = sorted({n for laps in laps_by_driver.values() for n in laps})
    data = {
        "rows": [
            {
                "position": r["position"],
                "driver_number": r["driver_number"],
                "full_name": r["full_name"],
                "team_name": r["team_name"],
                "team_colour": r["team_colour"] or "",
                "best_lap": r["best_lap"],
            }
            for r in rows
        ],
        "chart": {
            "laps": lap_numbers,
            "drivers": [
                {
                    "acronym": r["name_acronym"],
                    "colour": r["team_colour"] or "",
                    "times": [laps_by_driver[r["driver_number"]].get(n) for n in lap_numbers],
                }
                for r in top5
            ],
        },
    }
    _results_cache[session_key] = data
    return data


# ── Pages ─────────────────────────────────────────────────────────────────────

@app.context_processor
def inject_user():
    return {"user": session.get("user")}


@app.route("/")
def home():
    return render_template("home.html", year_options=[{"value": y, "label": y} for y in YEARS])


@app.get("/healthz")
def healthz():
    """Small deployment check: /healthz?openf1=1 also tests outbound access."""
    checks = {}
    try:
        checks["auth_db"] = auth.check_database()
    except Exception as exc:
        checks["auth_db"] = f"error: {type(exc).__name__}"

    try:
        import segno  # noqa: F401
        checks["qr"] = "ok"
    except Exception as exc:
        checks["qr"] = f"error: {type(exc).__name__}"

    if request.args.get("openf1") == "1":
        try:
            res = requests.get(
                f"{OPENF1}/meetings", params={"year": YEARS[0]}, timeout=5
            )
            checks["openf1"] = "ok" if res.ok else f"error: HTTP {res.status_code}"
        except Exception as exc:
            checks["openf1"] = f"error: {type(exc).__name__}"

    return jsonify(ok=all(value == "ok" for value in checks.values()), checks=checks)


@app.route("/results/<int:meeting_key>")
def results(meeting_key):
    try:
        meetings = openf1("/meetings", meeting_key=meeting_key)
        race = get_race_session(meeting_key)
    except OpenF1Error:
        return redirect(url_for("home"))
    if not meetings or not race:
        return redirect(url_for("home"))
    return render_template("results.html", meeting=meetings[0], race=race)


# ── JSON API used by the page scripts ─────────────────────────────────────────

def api(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return jsonify(fn(*args, **kwargs))
        except OpenF1Error as e:
            return jsonify(error=str(e)), 502
    return wrapper


@app.route("/api/meetings")
@api
def api_meetings():
    year = request.args.get("year", "")
    if year not in YEARS:
        abort(make_response(jsonify(error="Unknown year."), 400))
    return [{"meeting_key": m["meeting_key"], "meeting_name": m["meeting_name"]} for m in get_meetings(year)]


@app.route("/api/race-session/<int:meeting_key>")
def api_race_session(meeting_key):
    try:
        race = get_race_session(meeting_key)
    except OpenF1Error as e:
        return jsonify(error=str(e)), 502
    if not race:
        return jsonify(error="No Race session found for this Grand Prix."), 404
    return jsonify(session_key=race["session_key"])


@app.route("/api/results/<int:session_key>")
@api
def api_results(session_key):
    return get_results(session_key)


# ── Auth ──────────────────────────────────────────────────────────────────────
# Accounts are in memory for now (auth.py): accounts and password checks are
# scaffolding, but the password policy and the TOTP second factor are real and
# work with Microsoft Authenticator.

def display_name(email):
    return re.sub(r"\b\w", lambda m: m.group().upper(), email.split("@")[0].replace(".", " ").replace("_", " "))


def log_in(user):
    session.clear()
    session["user"] = {"id": user["id"], "name": display_name(user["email"]), "email": user["email"]}
    return redirect(url_for("home"))


def lockout_message(user):
    remaining = auth.lockout_remaining(user)
    if not remaining:
        return ""
    minutes = max(1, (remaining + 59) // 60)
    return f"Too many failed attempts. Try again in about {minutes} minute{'s' if minutes != 1 else ''}."


@app.route("/login", methods=["GET", "POST"])
def login():
    errors, email = {}, request.form.get("email", "").strip()
    if request.method == "POST":
        email = auth.normalize_email(email)
        password = request.form.get("password", "")
        user = auth.get_user_by_email(email)

        if not auth.valid_email(email):
            errors["email"] = "Enter a valid email address."
        if not password:
            errors["password"] = "Enter your password."
        if not errors:
            if user and auth.lockout_remaining(user):
                errors["password"] = lockout_message(user)
            elif user and auth.verify_password(user, password):
                if user["mfa_enabled"]:
                    session.pop("pending_signup", None)
                    session["pending_user_id"] = user["id"]
                    return redirect(url_for("login_verify"))
                auth.clear_failures(user["id"])
                return log_in(user)
            else:
                if not user:
                    auth.burn_password_check(password)
                else:
                    auth.record_failure(user)
                errors["password"] = "Invalid email or password."
    session.pop("pending_user_id", None)
    return render_template("auth.html", mode="login", step="credentials", email=email, errors=errors)


@app.route("/login/verify", methods=["GET", "POST"])
def login_verify():
    user = auth.get_user(session.get("pending_user_id"))
    if not user or not user["mfa_enabled"]:
        session.pop("pending_user_id", None)
        return redirect(url_for("login"))

    errors = {}
    if request.method == "POST":
        if auth.lockout_remaining(user):
            errors["otp"] = lockout_message(user)
        else:
            counter = auth.verify_totp(user["totp_secret"], request.form.get("otp", ""))
            if counter is None:
                auth.record_failure(user)
                errors["otp"] = "That code didn't work. Check Microsoft Authenticator and try again."
            elif counter <= user["last_totp_counter"]:
                auth.record_failure(user)
                errors["otp"] = "That code was already used. Wait for the next code."
            else:
                auth.clear_failures(user)
                auth.mark_totp_counter(user, counter)
                session.pop("pending_user_id", None)
                return log_in(user)
    return render_template("auth.html", mode="login", step="2fa", email=user["email"], errors=errors)


@app.route("/signup", methods=["GET", "POST"])
def signup():
    errors, email = {}, request.form.get("email", "").strip()
    if request.method == "POST":
        email = auth.normalize_email(email)
        password, confirm = request.form.get("password", ""), request.form.get("confirm", "")

        if not auth.valid_email(email):
            errors["email"] = "Enter a valid email address."
        elif auth.get_user_by_email(email):
            errors["email"] = "An account with this email already exists."
        # Enrolling an authenticator is part of this flow, so the 8-character
        # minimum (rather than the 15-character no-MFA minimum) applies.
        password_errors = auth.password_policy_errors(password, mfa_enabled=True, email=email)
        if password_errors:
            errors["password"] = password_errors
        elif confirm != password:
            errors["confirm"] = "Passwords do not match."

        if not errors:
            token, _ = auth.start_pending_signup(email, password)
            session["pending_signup"] = token
            return redirect(url_for("signup_verify"))
    session.pop("pending_signup", None)
    return render_template("auth.html", mode="signup", step="credentials", email=email, errors=errors)


@app.route("/signup/verify", methods=["GET", "POST"])
def signup_verify():
    token = session.get("pending_signup")
    pending = auth.get_pending_signup(token)
    if not pending:
        session.pop("pending_signup", None)
        return redirect(url_for("signup"))

    errors = {}
    if request.method == "POST":
        if request.form.get("restart"):
            auth.pop_pending_signup(token)
            session.pop("pending_signup", None)
            return redirect(url_for("signup"))

        counter = auth.verify_totp(pending["secret"], request.form.get("otp", ""))
        if counter is None:
            errors["otp"] = "That code didn't work. Check Microsoft Authenticator and try again."
        else:
            try:
                user = auth.create_user(pending["email"], pending["password"], pending["secret"])
            except auth.EmailTaken:
                auth.pop_pending_signup(token)
                session.pop("pending_signup", None)
                return redirect(url_for("signup"))
            auth.mark_totp_counter(user, counter)
            auth.pop_pending_signup(token)
            session.pop("pending_signup", None)
            return log_in(user)

    uri = auth.provisioning_uri(pending["email"], pending["secret"])
    return render_template(
        "auth.html",
        mode="signup",
        step="2fa",
        email=pending["email"],
        errors=errors,
        otpauth_uri=uri,
        secret=auth.format_secret(pending["secret"]),
        qr_svg=auth.qr_svg(uri),
    )


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ── Predictions ───────────────────────────────────────────────────────────────

DRIVERS = [
    {"name": "Max Verstappen",    "team": "Red Bull Racing", "colour": "#3671C6"},
    {"name": "Liam Lawson",       "team": "Red Bull Racing", "colour": "#3671C6"},
    {"name": "Lewis Hamilton",    "team": "Ferrari",         "colour": "#E8002D"},
    {"name": "Charles Leclerc",   "team": "Ferrari",         "colour": "#E8002D"},
    {"name": "George Russell",    "team": "Mercedes",        "colour": "#27F4D2"},
    {"name": "Kimi Antonelli",    "team": "Mercedes",        "colour": "#27F4D2"},
    {"name": "Lando Norris",      "team": "McLaren",         "colour": "#FF8000"},
    {"name": "Oscar Piastri",     "team": "McLaren",         "colour": "#FF8000"},
    {"name": "Fernando Alonso",   "team": "Aston Martin",    "colour": "#229971"},
    {"name": "Lance Stroll",      "team": "Aston Martin",    "colour": "#229971"},
    {"name": "Carlos Sainz",      "team": "Williams",        "colour": "#64C4FF"},
    {"name": "Alexander Albon",   "team": "Williams",        "colour": "#64C4FF"},
    {"name": "Pierre Gasly",      "team": "Alpine",          "colour": "#FF87BC"},
    {"name": "Jack Doohan",       "team": "Alpine",          "colour": "#FF87BC"},
    {"name": "Yuki Tsunoda",      "team": "Racing Bulls",    "colour": "#6692FF"},
    {"name": "Isack Hadjar",      "team": "Racing Bulls",    "colour": "#6692FF"},
    {"name": "Nico Hülkenberg",   "team": "Kick Sauber",     "colour": "#52E252"},
    {"name": "Gabriel Bortoleto", "team": "Kick Sauber",     "colour": "#52E252"},
    {"name": "Esteban Ocon",      "team": "Haas",            "colour": "#B6BABD"},
    {"name": "Oliver Bearman",    "team": "Haas",            "colour": "#B6BABD"},
]
DRIVERS_BY_NAME = {d["name"]: d for d in DRIVERS}

# Sample history shown to every signed-in user
PAST_PREDICTIONS = [
    {"grand_prix": "Italian Grand Prix", "year": 2026, "status": "partial", "points": 15,
     "picks": ["Lando Norris", "Charles Leclerc", "Oscar Piastri"],
     "actual": ["Charles Leclerc", "Lando Norris", "George Russell"]},
    {"grand_prix": "Belgian Grand Prix", "year": 2026, "status": "partial", "points": 10,
     "picks": ["Max Verstappen", "Lando Norris", "Lewis Hamilton"],
     "actual": ["Max Verstappen", "Oscar Piastri", "Lando Norris"]},
    {"grand_prix": "Hungarian Grand Prix", "year": 2026, "status": "correct", "points": 25,
     "picks": ["Lewis Hamilton", "Charles Leclerc", "Lando Norris"],
     "actual": ["Lewis Hamilton", "Charles Leclerc", "Lando Norris"]},
    {"grand_prix": "Austrian Grand Prix", "year": 2026, "status": "incorrect", "points": 0,
     "picks": ["Max Verstappen", "George Russell", "Fernando Alonso"],
     "actual": ["Lando Norris", "Oscar Piastri", "Lewis Hamilton"]},
    {"grand_prix": "Dutch Grand Prix", "year": 2026, "status": "locked", "points": None,
     "picks": ["Max Verstappen", "Lando Norris", "Charles Leclerc"], "actual": None},
]

# Status badge colours: dot, text, background, border
BADGES = {
    "open":      ("Open",      "#22c55e", "#4ade80", "rgba(34,197,94,0.08)",  "rgba(34,197,94,0.2)"),
    "locked":    ("Locked",    "#f59e0b", "#fbbf24", "rgba(245,158,11,0.08)", "rgba(245,158,11,0.2)"),
    "correct":   ("Correct",   "#22c55e", "#4ade80", "rgba(34,197,94,0.08)",  "rgba(34,197,94,0.2)"),
    "partial":   ("Partial",   "#f97316", "#fb923c", "rgba(249,115,22,0.08)", "rgba(249,115,22,0.2)"),
    "incorrect": ("Incorrect", "#E8002D", "#f87171", "rgba(232,0,45,0.08)",   "rgba(232,0,45,0.2)"),
}
app.jinja_env.globals.update(BADGES=BADGES, DRIVERS_BY_NAME=DRIVERS_BY_NAME)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


@app.route("/predictions", methods=["GET", "POST"])
@login_required
def predictions():
    picks = session.get("pick") or ["", "", ""]
    error = ""
    editing = request.method == "POST" or "edit" in request.args

    if request.method == "POST":
        picks = [request.form.get(f"p{i}", "") for i in (1, 2, 3)]
        if not all(picks):
            error = "Select a driver for each position."
        elif len(set(picks)) < 3:
            error = "Each position must be a different driver."
        elif not all(p in DRIVERS_BY_NAME for p in picks):
            error = "Unknown driver."
        else:
            session["pick"] = picks
            return redirect(url_for("predictions"))

    history = list(PAST_PREDICTIONS)
    if session.get("pick"):
        history.insert(0, {"grand_prix": "Singapore Grand Prix", "year": 2026, "status": "open",
                           "points": None, "picks": session["pick"], "actual": None})

    return render_template(
        "predictions.html",
        drivers=DRIVERS,
        driver_options=[{"value": d["name"], "label": d["name"]} for d in DRIVERS],
        picks=picks,
        submitted=bool(session.get("pick")) and not editing,
        error=error,
        history=history,
        total_points=sum(p["points"] or 0 for p in history),
    )


if __name__ == "__main__":
    # Some hosts start the app with `python app.py` instead of `flask run`.
    # Bind all interfaces and honour the port they provide.
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes", "on"},
    )
