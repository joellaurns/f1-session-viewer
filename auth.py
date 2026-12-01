"""Authentication internals: password policy, SQLite-backed accounts, and TOTP.

Accounts and pending sign-ups are stored in SQLite so they are shared by every
worker process and survive restarts. Passwords are still compared as-is; that
is deliberate scaffolding, and swapping in security.py's Argon2id hashing is
the next step (the call sites in app.py are already shaped for it).

The second factor is a standard TOTP secret, which Microsoft Authenticator
(and any other authenticator app) enrols by scanning the otpauth:// URI we
render at sign-up.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import struct
import tempfile
import time
from contextlib import closing
from urllib.parse import quote, urlencode

# Password policy — NIST SP 800-63B: 8 characters is acceptable when MFA is
# enabled, 15 when it is not. The maximum must be at least 64; we allow 128.
PASSWORD_MIN_WITH_MFA = 8
PASSWORD_MIN_WITHOUT_MFA = 15
PASSWORD_MAX = 128

# TOTP parameters. Microsoft Authenticator expects SHA-1/6 digits/30 seconds.
TOTP_ISSUER = "F1 Session Viewer"
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # accept one step of clock drift either way

PENDING_TTL = 10 * 60  # seconds to finish enrolling an authenticator
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class EmailTaken(Exception):
    """Raised when an account for that address already exists."""


def normalize_email(value):
    return (value or "").strip().lower()


def valid_email(value):
    return len(value) <= 254 and bool(EMAIL_RE.match(value))


# ── Accounts (SQLite-backed so every worker sees the same data) ──────────────
# A cloud host may run the app in several processes and may restart it. Keeping
# users and unfinished sign-ups in a process-local dict made sign-up
# verification (and later logins) randomly fail whenever a request landed on a
# different worker. A tiny SQLite file shared by all workers fixes that without
# needing an external service.
#
# TODO: the stored password is still the plaintext scaffolding used by this
# project. Replace it with security.hash_password() once the Vault pepper is
# available in every environment.

_DB_PATH = None


def _usable_path(path):
    # SQLite's :memory: database disappears with its connection; use a fresh
    # per-process temp file instead so the usual open/close per request works.
    if path == ":memory:":
        return os.path.join(
            tempfile.gettempdir(),
            f"f1-session-viewer-auth-memory-{os.getpid()}-{time.time_ns()}.sqlite3",
        )
    return path


def _default_db_path():
    configured = os.environ.get("AUTH_DB")
    if configured:
        return _usable_path(configured)
    instance = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")
    try:
        os.makedirs(instance, exist_ok=True)
        if not os.access(instance, os.W_OK):
            raise OSError
        return os.path.join(instance, "auth.sqlite3")
    except OSError:
        # Read-only application directory (common on managed hosts).
        return os.path.join(tempfile.gettempdir(), "f1-session-viewer-auth.sqlite3")


def _connect(path=None):
    global _DB_PATH
    if path is None:
        if _DB_PATH is None:
            _DB_PATH = _default_db_path()
        path = _DB_PATH
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL,
    last_totp_counter INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pending_signups (
    token TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password TEXT NOT NULL,
    secret TEXT NOT NULL,
    expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS predictions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    meeting_key INTEGER NOT NULL,
    race_session_key INTEGER NOT NULL,
    p1 INTEGER NOT NULL,
    p2 INTEGER NOT NULL,
    p3 INTEGER NOT NULL,
    submitted_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE (user_id, meeting_key)
);
"""


def init_db(path=None):
    """Create the auth tables and optionally use a specific database file."""
    global _DB_PATH
    explicit = path or os.environ.get("AUTH_DB")
    if explicit:
        # An explicitly configured path is authoritative: create its parent
        # directory, but do not silently move the data elsewhere if it fails.
        _DB_PATH = _usable_path(explicit)
        directory = os.path.dirname(os.path.abspath(_DB_PATH))
        if directory:
            os.makedirs(directory, exist_ok=True)
        candidates = [_DB_PATH]
    else:
        _DB_PATH = _default_db_path()
        candidates = [_DB_PATH]
        # The default location can be read-only on managed hosts; fall back to
        # the temp directory rather than failing at import time.
        fallback = os.path.join(tempfile.gettempdir(), "f1-session-viewer-auth.sqlite3")
        if _DB_PATH != fallback:
            candidates.append(fallback)

    last_error = None
    for candidate in candidates:
        for attempt in range(6):
            try:
                with closing(_connect(candidate)) as conn:
                    conn.executescript(_SCHEMA)
                    # WAL is nicer for multiple workers but not supported by
                    # every container filesystem; SQLite still works without it.
                    try:
                        conn.execute("PRAGMA journal_mode=WAL")
                    except sqlite3.OperationalError:
                        pass
                    conn.commit()
                _DB_PATH = candidate
                return
            except sqlite3.OperationalError as exc:
                last_error = exc
                message = str(exc).lower()
                if "locked" in message or "busy" in message:
                    if attempt == 5:
                        raise
                    time.sleep(0.2 * (attempt + 1))
                    continue
                # Only fall back when the location itself is unusable; a
                # transient lock must not split workers onto different DBs.
                if not any(
                    marker in message
                    for marker in ("unable to open database", "readonly", "read-only")
                ):
                    raise
                break
    raise last_error


def check_database():
    """Raise if the auth database is not readable *and* writable."""
    with closing(_connect()) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS _health (id INTEGER)")
        conn.execute("INSERT INTO _health (id) VALUES (1)")
        conn.execute("DELETE FROM _health")
        conn.commit()
    return "ok"


def _row_to_user(row):
    return {
        "id": row["id"],
        "email": row["email"],
        "password": row["password"],
        "totp_secret": row["totp_secret"],
        "mfa_enabled": bool(row["mfa_enabled"]),
        "failed_attempts": row["failed_attempts"],
        "locked_until": row["locked_until"],
        "last_totp_counter": row["last_totp_counter"],
    }


def get_user(user_id):
    if not user_id:
        return None
    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        return None
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_email(email):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return _row_to_user(row) if row else None


def create_user(email, password, totp_secret):
    try:
        with closing(_connect()) as conn:
            cursor = conn.execute(
                "INSERT INTO users (email, password, totp_secret, mfa_enabled) "
                "VALUES (?, ?, ?, 1)",
                (email, password, totp_secret),
            )
            conn.commit()
            user_id = cursor.lastrowid
    except sqlite3.IntegrityError as exc:
        raise EmailTaken(email) from exc
    return {
        "id": user_id,
        "email": email,
        "password": password,
        "totp_secret": totp_secret,
        "mfa_enabled": True,
        "failed_attempts": 0,
        "locked_until": None,
        "last_totp_counter": 0,
    }


def _save_user(user):
    with closing(_connect()) as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ?, "
            "last_totp_counter = ? WHERE id = ?",
            (
                user["failed_attempts"],
                user["locked_until"],
                user["last_totp_counter"],
                user["id"],
            ),
        )
        conn.commit()


# ── Podium predictions ───────────────────────────────────────────────────────
# One prediction per user per race weekend. Drivers are stored as numbers so a
# later name/team change on OpenF1 cannot break an existing entry.

def _row_to_prediction(row):
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "meeting_key": row["meeting_key"],
        "race_session_key": row["race_session_key"],
        "p1": row["p1"],
        "p2": row["p2"],
        "p3": row["p3"],
        "submitted_at": row["submitted_at"],
        "updated_at": row["updated_at"],
    }


def get_prediction(user_id, meeting_key):
    try:
        user_id = int(user_id)
        meeting_key = int(meeting_key)
    except (TypeError, ValueError):
        return None
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM predictions WHERE user_id = ? AND meeting_key = ?",
            (user_id, meeting_key),
        ).fetchone()
    return _row_to_prediction(row) if row else None


def save_prediction(user_id, meeting_key, race_session_key, p1, p2, p3):
    now = time.time()
    with closing(_connect()) as conn:
        conn.execute(
            "INSERT INTO predictions "
            "(user_id, meeting_key, race_session_key, p1, p2, p3, submitted_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (user_id, meeting_key) DO UPDATE SET "
            "race_session_key = excluded.race_session_key, "
            "p1 = excluded.p1, p2 = excluded.p2, p3 = excluded.p3, "
            "updated_at = excluded.updated_at",
            (user_id, meeting_key, race_session_key, p1, p2, p3, now, now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM predictions WHERE user_id = ? AND meeting_key = ?",
            (user_id, meeting_key),
        ).fetchone()
    return _row_to_prediction(row)


def list_predictions(user_id):
    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        return []
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM predictions WHERE user_id = ? "
            "ORDER BY submitted_at DESC, id DESC",
            (user_id,),
        ).fetchall()
    return [_row_to_prediction(row) for row in rows]


# ── Password policy ───────────────────────────────────────────────────────────

# Common passwords we refuse outright. Matching is exact and case-insensitive.
# (A production deployment would swap this for a breached-password service.)
COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "password1234",
    "password!", "password1!", "p@ssw0rd", "p@ssword1", "passw0rd",
    "12345678", "123456789", "1234567890", "qwerty123", "qwerty123!",
    "qwertyuiop", "abc12345", "letmein1", "welcome1", "welcome123",
    "admin123", "administrator", "iloveyou1", "monkey123", "dragon123",
    "football1", "baseball1", "sunshine1", "princess1", "superman1",
    "trustno1", "master123", "shadow123", "michael1", "jennifer1",
    "computer1", "whatever1",
}


def password_policy_errors(password, mfa_enabled, email=""):
    """Return every policy violation (empty list when the password is fine).

    Length follows NIST SP 800-63B (8 with MFA, 15 without, max at least 64),
    plus the usual uppercase/lowercase/number rules. There is no symbol
    requirement and no list of disallowed characters.
    """
    errors = []
    minimum = PASSWORD_MIN_WITH_MFA if mfa_enabled else PASSWORD_MIN_WITHOUT_MFA

    if len(password) < minimum:
        if mfa_enabled:
            errors.append(f"Password must be at least {minimum} characters.")
        else:
            errors.append(
                f"Password must be at least {minimum} characters when two-factor authentication is not enabled."
            )
    if len(password) > PASSWORD_MAX:
        errors.append(f"Password must be {PASSWORD_MAX} characters or fewer.")
    if not password.strip():
        errors.append("Password can't be only spaces.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include an uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include a lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include a number.")

    local = email.split("@")[0].strip().lower() if email else ""
    if len(local) >= 3 and local in password.lower():
        errors.append("Password can't contain your email address.")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("That password is too common. Choose something less predictable.")
    return errors



def verify_password(user, password):
    if not password or len(password) > PASSWORD_MAX:
        return False
    return hmac.compare_digest(user["password"], password)


def burn_password_check(password):
    """Spend a little time for unknown accounts (timing defence)."""
    hmac.compare_digest((password or "")[:PASSWORD_MAX], secrets.token_urlsafe(16))


# ── TOTP ──────────────────────────────────────────────────────────────────────

def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def format_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def provisioning_uri(email, secret):
    label = quote(f"{TOTP_ISSUER}:{email}", safe="")
    params = urlencode(
        {
            "secret": secret,
            "issuer": TOTP_ISSUER,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_STEP,
        }
    )
    return f"otpauth://totp/{label}?{params}"


def qr_data_uri(uri):
    """Inline SVG QR code; no extra network requests needed to enrol."""
    import segno

    return segno.make(uri, error="m").svg_data_uri(
        scale=4, dark="#0B0E14", light="#FFFFFF"
    )


def qr_svg(uri):
    """Return the QR code as SVG markup, not a data: URI.

    Some hosting proxies and iframes apply a Content-Security-Policy that
    blocks ``data:`` images, which leaves the enrolment page without a
    scannable code. Embedding the SVG directly avoids that entirely.

    QR rendering is optional: if the host did not install ``segno`` (or has an
    older version), the enrolment page still works and shows the manual key
    instead of raising a 500.
    """
    try:
        import segno
    except Exception:
        return ""

    try:
        code = segno.make(uri, error="m")
    except Exception:
        return ""

    try:
        return code.svg_inline(
            scale=4, dark="#0B0E14", light="#FFFFFF", omitsize=True
        )
    except TypeError:
        # segno before omitsize was added.
        pass
    except Exception:
        return ""

    try:
        return code.svg_inline(scale=4, dark="#0B0E14", light="#FFFFFF")
    except Exception:
        return ""

    try:
        # Last resort: the old data: URI form. It may be blocked by a strict
        # CSP, but the manual key underneath is still usable.
        data = code.svg_data_uri(scale=4, dark="#0B0E14", light="#FFFFFF")
        return (
            f'<img src="{data}" alt="QR code to add this account to your '
            'authenticator" class="block w-full h-full" />'
        )
    except Exception:
        return ""


def _totp_code(secret, counter):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** TOTP_DIGITS:0{TOTP_DIGITS}d}"


def verify_totp(secret, code, at_time=None):
    """Return the matched time-step counter, or None if the code is invalid.

    A counter is returned so callers can reject replay of a used code.
    """
    code = (code or "").strip()
    if len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    current = int((at_time if at_time is not None else time.time()) // TOTP_STEP)
    for delta in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        counter = current + delta
        if hmac.compare_digest(_totp_code(secret, counter), code):
            return counter
    return None


def mark_totp_counter(user, counter):
    user["last_totp_counter"] = max(user["last_totp_counter"], counter)
    _save_user(user)


# ── Failed-attempt throttling ────────────────────────────────────────────────

def lockout_remaining(user):
    locked_until = user["locked_until"] or 0
    remaining = locked_until - time.time()
    return max(0, int(remaining + 0.999)) if remaining > 0 else 0


def record_failure(user):
    user["failed_attempts"] += 1
    if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
        user["failed_attempts"] = 0
        user["locked_until"] = time.time() + LOCKOUT_SECONDS
    _save_user(user)


def clear_failures(user):
    user["failed_attempts"] = 0
    user["locked_until"] = None
    _save_user(user)


# ── Sign-up in progress ──────────────────────────────────────────────────────
# Kept server-side, keyed by a random token in the signed session cookie, so
# the password never travels back to the browser. Sign-ups that never finish
# expire after PENDING_TTL. Stored in SQLite so a verification request can be
# handled by a different worker than the one that started the sign-up.

def _prune_pending():
    with closing(_connect()) as conn:
        conn.execute("DELETE FROM pending_signups WHERE expires <= ?", (time.time(),))
        conn.commit()


def _pending_row(row):
    return {
        "email": row["email"],
        "password": row["password"],
        "secret": row["secret"],
        "expires": row["expires"],
    }


def start_pending_signup(email, password):
    _prune_pending()
    token = secrets.token_urlsafe(32)
    with closing(_connect()) as conn:
        conn.execute(
            "INSERT INTO pending_signups (token, email, password, secret, expires) "
            "VALUES (?, ?, ?, ?, ?)",
            (token, email, password, generate_totp_secret(), time.time() + PENDING_TTL),
        )
        conn.commit()
    return token, get_pending_signup(token)


def get_pending_signup(token):
    if not token:
        return None
    _prune_pending()
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE token = ?", (token,)
        ).fetchone()
    return _pending_row(row) if row else None


def pop_pending_signup(token):
    if not token:
        return None
    _prune_pending()
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE token = ?", (token,)
        ).fetchone()
        if row:
            conn.execute("DELETE FROM pending_signups WHERE token = ?", (token,))
            conn.commit()
    return _pending_row(row) if row else None


init_db()
