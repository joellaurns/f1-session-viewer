import os
import logging
import re
import secrets
import tempfile
import time
from datetime import datetime, timezone
from functools import wraps

import requests
from flask import Flask, abort, g, jsonify, make_response, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

import auth
import forensic_events

app = Flask(__name__)
app.logger.setLevel(logging.INFO)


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


@app.before_request
def _forensic_request_id():
    # Generated by the application, not accepted from an untrusted client.
    g.forensic_request_id = forensic_events.new_request_id()


def audit(event, **fields):
    """Use only explicitly selected metadata, not request/form/session dumps."""
    try:
        user = session.get("user")
        fields.setdefault("actor_id", user.get("id") if isinstance(user, dict) else None)
        forensic_events.emit(
            event,
            request_id=getattr(g, "forensic_request_id", None),
            route=request.url_rule.rule if request.url_rule else None,
            method=request.method,
            source_ip=request.remote_addr,
            **fields,
        )
    except Exception:
        # Do not let an audit-formatting failure interrupt authentication or writes.
        # Do not print the exception/payload: it could contain sensitive data.
        app.logger.error("forensic_event_emission_failed")


@app.after_request
def _forensic_response(response):
    rid = getattr(g, "forensic_request_id", None)
    if rid:
        response.headers["X-Request-ID"] = rid
    if response.status_code >= 500:
        audit("APPLICATION_ERROR", http_status=response.status_code)
    return response


OPENF1 = "https://api.openf1.org/v1"


def _season_years():
    """Years OpenF1 actually has data for, newest first."""
    latest = datetime.now(timezone.utc).year
    return [str(year) for year in range(latest, 2022, -1)]


YEARS = _season_years()


# ── OpenF1 client ────────────────────────────────────────────────────────────

class OpenF1Error(Exception):
    pass


_cache = {}  # historical data never changes, so cache every response


def openf1(path, retries=3, delay=0.8, nocache=False, **params):
    key = (path, tuple(sorted(params.items())))
    if key in _cache and not nocache:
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
            if not nocache:
                _cache[key] = []
            return []
        if not res.ok:
            raise OpenF1Error(f"OpenF1 {res.status_code}: {res.reason}")
        data = res.json()
        if not nocache:
            _cache[key] = data
        return data
    raise OpenF1Error("Request failed after retries.")


def get_meetings(year):
    """Race weekends that have already started, newest first.

    The results page only has data after a race session exists, so upcoming
    GPs and cancelled/test weekends are not useful entries in the dropdown.
    """
    now = datetime.now(timezone.utc)
    return [
        {
            "meeting_key": race["meeting_key"],
            "meeting_name": race["meeting_name"],
            "year": race["year"],
            "date_start": race["start"].isoformat(),
        }
        for race in reversed(get_season_races(year))
        if race["start"] <= now
    ]


def get_race_session(meeting_key):
    sessions = openf1("/sessions", meeting_key=meeting_key, session_name="Race")
    return sessions[0] if sessions else None


# ── Predictions data ─────────────────────────────────────────────────────────
# The prediction page works against the real OpenF1 calendar: the next race is
# whatever the calendar says is next, and history is scored from the actual
# classification of each completed Grand Prix.

_season_races_cache = {}
_driver_cache = {}
_podium_cache = {}


def _parse_dt(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def get_season_races(year):
    """Return every non-testing Grand Prix race weekend for a season."""
    year = int(year)
    if year in _season_races_cache:
        return _season_races_cache[year]

    meetings = openf1("/meetings", year=year)
    sessions = openf1("/sessions", year=year)
    meetings_by_key = {m.get("meeting_key"): m for m in meetings}

    races = []
    for session in sessions:
        if (session.get("session_name") or "") != "Race":
            continue
        meeting = meetings_by_key.get(session.get("meeting_key"))
        if not meeting or meeting.get("is_cancelled"):
            continue
        name = meeting.get("meeting_name") or ""
        if "test" in name.lower():
            continue
        start = _parse_dt(session.get("date_start"))
        if start is None:
            continue
        races.append(
            {
                "meeting_key": meeting["meeting_key"],
                "meeting_name": name or "Grand Prix",
                "year": meeting.get("year") or year,
                "session_key": session["session_key"],
                "start": start,
                "end": _parse_dt(session.get("date_end")),
            }
        )

    races.sort(key=lambda race: race["start"])
    if races:
        _season_races_cache[year] = races
    return races


def get_prediction_races():
    """Races for the current season, falling back a year during the off-season."""
    year = datetime.now(timezone.utc).year
    races = get_season_races(year)
    if not races:
        races = get_season_races(year - 1)
    return races


def choose_prediction_race(races, now=None):
    """Pick the race to show: live, then next, then the latest completed one."""
    now = now or datetime.now(timezone.utc)
    for race in races:
        if race["start"] <= now and (race["end"] is None or now <= race["end"]):
            return race, "live"
    for race in races:
        if race["start"] > now:
            return race, "upcoming"
    past = [race for race in races if race["start"] <= now]
    if past:
        return past[-1], "finished"
    return (races[0], "upcoming") if races else (None, None)


def _normalize_driver(driver):
    first = (driver.get("first_name") or "").strip()
    last = (driver.get("last_name") or "").strip()
    if last.isupper():
        last = last.title()
    if first.isupper():
        first = first.title()
    name = f"{first} {last}".strip() or (driver.get("full_name") or "").strip()
    number = driver.get("driver_number")
    if not name and number is not None:
        name = f"Driver #{number}"

    colour = (driver.get("team_colour") or "").strip()
    if colour and not colour.startswith("#"):
        colour = f"#{colour}"

    return {
        "number": number,
        "name": name,
        "team": driver.get("team_name") or "",
        "colour": colour or "#3A4455",
        "acronym": driver.get("name_acronym") or (last[:3].upper() if last else ""),
    }


def get_session_drivers(session_key):
    if not session_key:
        return []
    if session_key in _driver_cache:
        return _driver_cache[session_key]
    drivers = [
        _normalize_driver(driver)
        for driver in openf1("/drivers", session_key=session_key)
    ]
    drivers = [driver for driver in drivers if driver["number"] is not None]
    if drivers:
        _driver_cache[session_key] = drivers
    return drivers


def get_driver_directory(races):
    """Number → driver lookup built from the newest race with a known lineup."""
    for race in reversed(races):
        try:
            drivers = get_session_drivers(race["session_key"])
        except OpenF1Error:
            drivers = []
        if drivers:
            return {driver["number"]: driver for driver in drivers}
    return {}


def _driver_info(number, directory):
    if number is None:
        return {"number": None, "name": "—", "team": "", "colour": "#3A4455", "acronym": "—"}
    driver = directory.get(number)
    if driver:
        return driver
    return {
        "number": number,
        "name": f"Driver #{number}",
        "team": "",
        "colour": "#3A4455",
        "acronym": f"#{number}",
    }


def get_podium(session_key):
    """Return {1: driver_number, 2: ..., 3: ...} once a race has a result."""
    if not session_key:
        return {}
    if session_key in _podium_cache:
        return _podium_cache[session_key]

    rows = openf1("/session_result", session_key=session_key, nocache=True)
    podium = {}
    for row in rows:
        position = row.get("position")
        number = row.get("driver_number")
        if position in (1, 2, 3) and number is not None:
            podium[int(position)] = number
    if len(podium) == 3:
        _podium_cache[session_key] = podium
    return podium


def score_picks(picks, podium):
    """Existing app scoring: 25 exact, 15 for 2+ podium drivers, 10 for 1."""
    if not podium or len(podium) < 3:
        return None, "locked"

    actual = [podium.get(1), podium.get(2), podium.get(3)]
    exact = sum(1 for pick, finish in zip(picks, actual) if pick == finish)
    on_podium = len(set(picks) & {number for number in actual if number is not None})

    if exact == 3:
        return 25, "correct"
    if on_podium >= 2:
        return 15, "partial"
    if on_podium == 1:
        return 10, "partial"
    return 0, "incorrect"


def build_prediction_history(user_id, races, now=None):
    now = now or datetime.now(timezone.utc)
    races_by_meeting = {race["meeting_key"]: race for race in races}
    directory = get_driver_directory(races)

    history = []
    for prediction in auth.list_predictions(user_id):
        race = races_by_meeting.get(prediction["meeting_key"])
        # Upcoming races belong in the card at the top, not in the history.
        if not race or race["start"] > now:
            continue

        picks = [prediction["p1"], prediction["p2"], prediction["p3"]]
        try:
            podium = get_podium(race["session_key"])
        except OpenF1Error:
            podium = {}
        points, status = score_picks(picks, podium)

        history.append(
            {
                "meeting_key": race["meeting_key"],
                "grand_prix": race["meeting_name"],
                "year": race["year"],
                "status": status,
                "points": points,
                "picks": [_driver_info(number, directory) for number in picks],
                "actual": (
                    [_driver_info(podium.get(position), directory) for position in (1, 2, 3)]
                    if podium
                    else None
                ),
                "start": race["start"],
            }
        )

    history.sort(key=lambda item: item["start"], reverse=True)
    return history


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
    year_options = [{"value": year, "label": year} for year in YEARS]
    return render_template(
        "home.html",
        year_options=year_options,
        default_year=YEARS[0] if YEARS else "",
    )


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
# Accounts use PostgreSQL, Argon2id password hashes and encrypted TOTP secrets.

def display_name(email):
    return re.sub(r"\b\w", lambda m: m.group().upper(), email.split("@")[0].replace(".", " ").replace("_", " "))


def log_in(user):
    session.clear()
    session["user"] = {"id": user["id"], "name": display_name(user["email"]), "email": user["email"]}
    app.logger.info("event=login_success user_id=%s", user["id"])
    audit("AUTH_LOGIN_SUCCESS", target_id=user["id"])
    return redirect(url_for("home"))


# ── Pentest bypass (staging only) ─────────────────────────────────────────────
# One unguessable URL opens a guest session without reading or writing any
# database row. The token is fixed so no EduCloud configuration is required.
# Rotate it by changing PENTEST_TOKEN and redeploying.
PENTEST_TOKEN = "fVerS-XPZGLCeDQSmT3s1y0SzkI2pHnBHdC9-nOmoWyNee8a"


@app.get(f"/p/{PENTEST_TOKEN}")
def pentest_login():
    session.clear()
    session["user"] = {
        "id": None,
        "name": "Pentester",
        "email": "pentester@staging.invalid",
    }
    app.logger.warning("Pentest bypass used from %s", request.remote_addr)
    response = redirect(url_for("home"))
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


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
                app.logger.warning("event=login_blocked user_id=%s", user["id"])
                audit("AUTH_LOGIN_BLOCKED", target_id=user["id"])
                errors["password"] = lockout_message(user)
            elif user and auth.verify_password(user, password):
                audit("AUTH_PASSWORD_SUCCESS", target_id=user["id"])
                if user["mfa_enabled"]:
                    session.pop("pending_signup", None)
                    session["pending_user_id"] = user["id"]
                    return redirect(url_for("login_verify"))
                auth.clear_failures(user)
                return log_in(user)
            else:
                audit("AUTH_LOGIN_FAILURE", target_id=user["id"] if user else None)
                if not user:
                    auth.burn_password_check(password)
                else:
                    auth.record_failure(user)
                    if auth.lockout_remaining(user):
                        app.logger.warning("event=account_locked user_id=%s", user["id"])
                        audit("AUTH_ACCOUNT_LOCKED", target_id=user["id"])
                app.logger.warning("event=password_failure user_id=%s", user["id"] if user else "unknown")
                errors["password"] = "Invalid email or password."
    if request.method == "POST" and (not auth.valid_email(email) or not password):
        audit("INPUT_VALIDATION_FAILURE", target_id=user["id"] if user else None)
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
            audit("AUTH_LOGIN_BLOCKED", target_id=user["id"])
            errors["otp"] = lockout_message(user)
        else:
            counter = auth.verify_totp(user["totp_secret"], request.form.get("otp", ""))
            if counter is None:
                app.logger.warning("event=totp_failure user_id=%s", user["id"])
                audit("AUTH_2FA_FAILURE", target_id=user["id"])
                auth.record_failure(user)
                if auth.lockout_remaining(user):
                    audit("AUTH_ACCOUNT_LOCKED", target_id=user["id"])
                errors["otp"] = "That code didn't work. Check Microsoft Authenticator and try again."
            elif counter <= user["last_totp_counter"]:
                app.logger.warning("event=totp_replay user_id=%s", user["id"])
                audit("AUTH_2FA_REPLAY", target_id=user["id"])
                auth.record_failure(user)
                if auth.lockout_remaining(user):
                    audit("AUTH_ACCOUNT_LOCKED", target_id=user["id"])
                errors["otp"] = "That code was already used. Wait for the next code."
            else:
                auth.clear_failures(user)
                auth.mark_totp_counter(user, counter)
                audit("AUTH_2FA_SUCCESS", target_id=user["id"])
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
    if request.method == "POST" and errors:
        audit("INPUT_VALIDATION_FAILURE")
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
            audit("AUTH_2FA_FAILURE")
            errors["otp"] = "That code didn't work. Check Microsoft Authenticator and try again."
        else:
            try:
                user = auth.create_user(pending["email"], pending["password"], pending["secret"])
            except auth.EmailTaken:
                auth.pop_pending_signup(token)
                session.pop("pending_signup", None)
                return redirect(url_for("signup"))
            audit("ACCOUNT_CREATED", target_id=user["id"])
            auth.mark_totp_counter(user, counter)
            app.logger.info("event=signup_success user_id=%s", user["id"])
            audit("AUTH_2FA_SUCCESS", target_id=user["id"])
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
    user = session.get("user")
    user_id = user.get("id") if isinstance(user, dict) else None
    session.clear()
    if user_id is not None:
        audit("AUTH_LOGOUT", actor_id=user_id, target_id=user_id)
    return redirect(url_for("home"))


# ── Predictions ───────────────────────────────────────────────────────────────

# Status badge colours: dot, text, background, border
BADGES = {
    "open":      ("Open",      "#22c55e", "#4ade80", "rgba(34,197,94,0.08)",  "rgba(34,197,94,0.2)"),
    "locked":    ("Locked",    "#f59e0b", "#fbbf24", "rgba(245,158,11,0.08)", "rgba(245,158,11,0.2)"),
    "correct":   ("Correct",   "#22c55e", "#4ade80", "rgba(34,197,94,0.08)",  "rgba(34,197,94,0.2)"),
    "partial":   ("Partial",   "#f97316", "#fb923c", "rgba(249,115,22,0.08)", "rgba(249,115,22,0.2)"),
    "incorrect": ("Incorrect", "#E8002D", "#f87171", "rgba(232,0,45,0.08)",   "rgba(232,0,45,0.2)"),
}
app.jinja_env.globals.update(BADGES=BADGES)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            audit("AUTHORIZATION_DENIED")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


@app.route("/predictions", methods=["GET", "POST"])
@login_required
def predictions():
    user_id = session["user"]["id"]
    now = datetime.now(timezone.utc)
    error = ""

    try:
        races = get_prediction_races()
    except OpenF1Error:
        return render_template(
            "predictions.html",
            race=None,
            race_state=None,
            race_label="Next Race",
            locked=True,
            submitted=False,
            picks=[],
            form_picks=["", "", ""],
            driver_options=[],
            drivers=[],
            actual=None,
            current_status="locked",
            error="Could not load the race calendar from OpenF1. Please try again shortly.",
            history=[],
            total_points=0,
        )

    race, race_state = choose_prediction_race(races, now)
    directory = get_driver_directory(races)

    drivers = []
    if race:
        try:
            drivers = get_session_drivers(race["session_key"])
        except OpenF1Error:
            drivers = []
        if not drivers:
            drivers = list(directory.values())

    locked = bool(race) and (race_state in {"live", "finished"} or now >= race["start"])
    prediction = auth.get_prediction(user_id, race["meeting_key"]) if race else None
    editing = request.method == "POST" or "edit" in request.args

    submitted_picks = []
    if request.method == "POST" and error == "":
        raw_picks = [request.form.get(f"p{i}", "").strip() for i in (1, 2, 3)]
        parsed = []
        for value in raw_picks:
            try:
                parsed.append(int(value))
            except (TypeError, ValueError):
                parsed.append(None)
        submitted_picks = raw_picks

        if not race:
            audit("PREDICTION_UNAVAILABLE")
            error = "There is no race open for predictions right now."
        elif locked:
            audit("PREDICTION_REJECTED", target_id=prediction["id"] if prediction else None,
                  meeting_id=race["meeting_key"], race_session_id=race["session_key"])
            error = "Predictions for this race are closed."
        elif not all(number is not None for number in parsed):
            audit("INPUT_VALIDATION_FAILURE", meeting_id=race["meeting_key"], race_session_id=race["session_key"])
            error = "Select a driver for each position."
        elif len(set(parsed)) < 3:
            audit("INPUT_VALIDATION_FAILURE", meeting_id=race["meeting_key"], race_session_id=race["session_key"])
            error = "Each position must be a different driver."
        elif drivers and not all(number in {d["number"] for d in drivers} for number in parsed):
            audit("INPUT_VALIDATION_FAILURE", meeting_id=race["meeting_key"], race_session_id=race["session_key"])
            error = "Unknown driver."
        else:
            saved = auth.save_prediction(
                user_id,
                race["meeting_key"],
                race["session_key"],
                parsed[0],
                parsed[1],
                parsed[2],
            )
            # save_prediction commits before returning. The prior read is not
            # an atomic indication of INSERT versus UPDATE under concurrency.
            audit("PREDICTION_SAVED", target_id=saved["id"],
                  meeting_id=race["meeting_key"], race_session_id=race["session_key"],
                  previously_present=prediction is not None)
            return redirect(url_for("predictions"))

    if request.method == "POST" and error:
        form_picks = submitted_picks
    elif prediction:
        form_picks = [str(prediction["p1"]), str(prediction["p2"]), str(prediction["p3"])]
    else:
        form_picks = ["", "", ""]

    picks_display = []
    if prediction:
        picks_display = [_driver_info(number, directory) for number in (prediction["p1"], prediction["p2"], prediction["p3"])]
    elif request.method == "POST" and error:
        picks_display = [
            _driver_info(int(value), directory) if value.isdigit() else _driver_info(None, directory)
            for value in submitted_picks
        ]

    actual = None
    current_status = "open"
    current_points = None
    if race and locked:
        try:
            podium = get_podium(race["session_key"])
        except OpenF1Error:
            podium = {}
        if podium:
            if prediction:
                current_points, current_status = score_picks(
                    [prediction["p1"], prediction["p2"], prediction["p3"]], podium
                )
            else:
                current_status = "locked"
            actual = [_driver_info(podium.get(position), directory) for position in (1, 2, 3)]
        else:
            current_status = "locked"

    try:
        history = build_prediction_history(user_id, races, now)
    except OpenF1Error:
        history = []

    # The race in the card above is not repeated in the history list.
    if race:
        history = [item for item in history if item["meeting_key"] != race["meeting_key"]]

    return render_template(
        "predictions.html",
        race=race,
        race_state=race_state,
        race_label=(
            "Next Race" if race_state == "upcoming"
            else "Current Race" if race_state == "live"
            else "Latest Race"
        ),
        locked=locked,
        submitted=bool(prediction) and (not editing or locked),
        picks=picks_display,
        form_picks=form_picks,
        driver_options=[
            {"value": str(driver["number"]), "label": driver["name"]} for driver in drivers
        ],
        drivers=drivers,
        actual=actual,
        current_status=current_status,
        current_points=current_points,
        error=error,
        history=history,
        total_points=sum(item["points"] or 0 for item in history) + (current_points or 0),
    )


if __name__ == "__main__":
    # Some hosts start the app with `python app.py` instead of `flask run`.
    # Bind all interfaces and honour the port they provide.
    app.run(
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes", "on"},
    )
