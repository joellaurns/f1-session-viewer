"""Authentication internals: password policy, PostgreSQL-backed accounts, and TOTP.

Accounts and pending sign-ups are stored in PostgreSQL so they are shared by every
worker process and survive restarts. Passwords are hashed and TOTP secrets encrypted using security.py.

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
import struct
import time
from contextlib import closing
from urllib.parse import quote, urlencode

import psycopg
from psycopg.rows import dict_row

import security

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


# ── Accounts (PostgreSQL-backed) ──────────────────────────────────────────────
# Tables are created separately by f1_migrator. The runtime account f1_app
# only performs the operations granted in Stage 1. No automatic DDL or fallback.
# Password hashes and encrypted TOTP secrets use the existing TEXT columns.


def _connect():
    """Open a connection to the separately provisioned PostgreSQL database."""
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(
        dsn,
        row_factory=dict_row,
        connect_timeout=10,
        sslmode="verify-full",
        gssencmode="disable",
    )


def check_database():
    """Check that the pre-created health table is readable and writable."""
    with closing(_connect()) as conn:
        conn.execute("SELECT id FROM _health LIMIT 1").fetchone()
        conn.execute("INSERT INTO _health (id) VALUES (1)")
        conn.rollback()
    return "ok"


def _row_to_user(row):
    return {
        "id": row["id"],
        "email": row["email"],
        "password": row["password"],
        "totp_secret": security.decrypt_secret(row["totp_secret"]),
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
        row = conn.execute("SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()
    return _row_to_user(row) if row else None


def get_user_by_email(email):
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = %s", (email,)).fetchone()
    return _row_to_user(row) if row else None


def create_user(email, password, totp_secret):
    # password is already hashed by start_pending_signup. Never hash it twice.
    if not password.startswith("$argon2id$"):
        raise ValueError("Expected an Argon2id password hash")
    try:
        with closing(_connect()) as conn:
            cursor = conn.execute(
                "INSERT INTO users (email, password, totp_secret, mfa_enabled) "
                "VALUES (%s, %s, %s, 1) RETURNING id",
                (email, password, security.encrypt_secret(totp_secret)),
            )
            user_id = cursor.fetchone()["id"]
            conn.commit()
    except psycopg.errors.UniqueViolation as exc:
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
            "UPDATE users SET failed_attempts = %s, locked_until = %s, "
            "last_totp_counter = %s WHERE id = %s",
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
            "SELECT * FROM predictions WHERE user_id = %s AND meeting_key = %s",
            (user_id, meeting_key),
        ).fetchone()
    return _row_to_prediction(row) if row else None


def save_prediction(user_id, meeting_key, race_session_key, p1, p2, p3):
    now = time.time()
    with closing(_connect()) as conn:
        conn.execute(
            "INSERT INTO predictions "
            "(user_id, meeting_key, race_session_key, p1, p2, p3, submitted_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (user_id, meeting_key) DO UPDATE SET "
            "race_session_key = excluded.race_session_key, "
            "p1 = excluded.p1, p2 = excluded.p2, p3 = excluded.p3, "
            "updated_at = excluded.updated_at",
            (user_id, meeting_key, race_session_key, p1, p2, p3, now, now),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM predictions WHERE user_id = %s AND meeting_key = %s",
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
            "SELECT * FROM predictions WHERE user_id = %s "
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
    return security.verify_password(user["password"], password)


def burn_password_check(password):
    """Spend a little time for unknown accounts (timing defence)."""
    security.burn_password_check((password or "")[:PASSWORD_MAX])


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
# expire after PENDING_TTL. Stored in PostgreSQL so a verification request can be
# handled by a different worker than the one that started the sign-up.

def _prune_pending():
    with closing(_connect()) as conn:
        conn.execute("DELETE FROM pending_signups WHERE expires <= %s", (time.time(),))
        conn.commit()


def _pending_row(row):
    return {
        "email": row["email"],
        "password": row["password"],
        "secret": security.decrypt_secret(row["secret"]),
        "expires": row["expires"],
    }


def start_pending_signup(email, password):
    _prune_pending()
    token = secrets.token_urlsafe(32)
    with closing(_connect()) as conn:
        conn.execute(
            "INSERT INTO pending_signups (token, email, password, secret, expires) "
            "VALUES (%s, %s, %s, %s, %s)",
            (token, email, security.hash_password(password),
             security.encrypt_secret(generate_totp_secret()), time.time() + PENDING_TTL),
        )
        conn.commit()
    return token, get_pending_signup(token)


def get_pending_signup(token):
    if not token:
        return None
    _prune_pending()
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE token = %s", (token,)
        ).fetchone()
    return _pending_row(row) if row else None


def pop_pending_signup(token):
    if not token:
        return None
    _prune_pending()
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT * FROM pending_signups WHERE token = %s", (token,)
        ).fetchone()
        if row:
            conn.execute("DELETE FROM pending_signups WHERE token = %s", (token,))
            conn.commit()
    return _pending_row(row) if row else None
