# F1 Session Viewer

Browse historical Formula 1 race results and lap times, powered by the free [OpenF1 API](https://openf1.org).
A small Flask app: Jinja templates, a sprinkle of vanilla JavaScript, no build step.

## Run it

The PostgreSQL version requires the existing Stage 1 database and tables (`users`,
`pending_signups`, `predictions`, `_health`) provisioned by the database administrator.
The application does not create tables. Set `DATABASE_URL` before making database requests.
For example, on the application VM (adjust host, address and certificate path to match your setup):

```bash
export DATABASE_URL="host=f1-db.internal hostaddr=10.0.2.10 port=5432 dbname=f1_session_viewer user=f1_app sslrootcert=$HOME/.postgresql/root.crt"
```

Configure the trusted CA and a restricted PostgreSQL password file (`~/.pgpass`, mode 0600)
separately. Do not commit credentials. The driver requires verified TLS for TCP connections.
Use `GET /healthz` to check the database; it reports `ok: false` on failure.
Until Stage 5 security work is completed, use isolated testing with disposable dummy accounts only:
passwords and TOTP secrets are still stored in plaintext.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
flask --app app run --host 127.0.0.1
```

Then open http://127.0.0.1:5000.

On Debian/Ubuntu you may first need `sudo apt install python3-venv`.

## What's in here

```
app.py             routes, OpenF1 client (with retries + caching), auth flow, predictions
auth.py            password policy, PostgreSQL-backed accounts, TOTP enrolment/verification
templates/         Jinja pages (_ui.html holds the shared buttons, inputs, badges)
static/            style.css and one small script per page
requirements.txt   Python dependencies, including Psycopg 3
```

## Authentication

Accounts and unfinished sign-ups are stored in the dedicated PostgreSQL database (`DATABASE_URL`). That means they survive restarts and are shared by every worker process, so
the sign-up verification step works even when the host runs more than one process. Passwords are
still compared as-is; swapping in `security.py`'s Argon2id hashing is the next step. Every account
must enrol a TOTP authenticator before it is created — **Microsoft Authenticator** works out of the
box: scan the QR code shown at sign-up, or type the displayed key into the app manually. Signing in
then requires the current 6-digit code.

Password policy:

- Length (NIST SP 800-63B): at least **8 characters** with two-factor authentication enabled (the
  normal sign-up path), **15** without it, and up to **128**.
- Composition: at least one uppercase letter, one lowercase letter and one number. **No symbol is
  required**, and no characters are disallowed — `#`, spaces, etc. are all fine.
- The password can't contain your email address, can't be only spaces, and a short list of common
  passwords is refused. The sign-up form shows a live checklist for the composition rules.

Failed codes and passwords are throttled: five failures lock the account for five minutes, and a
TOTP code can't be replayed. Codes are accepted with one 30-second step of clock drift. An unfinished
sign-up is kept in the database for ten minutes, so it also survives a restart or a different worker
process.

## Podium predictions

Signed-in users see the real next race from the OpenF1 calendar (or the live/finished race during a
weekend) and pick a podium of three different drivers. Each pick is stored in PostgreSQL as a driver
number, one prediction per user per race weekend, and can be edited until the Race session starts.
Once the race starts the prediction is locked, so submitting an edit afterwards is rejected even if
the form is still open in a browser.

When a race has a classification, OpenF1's `session_result` is used to award points:

- **25** — all three picks are in the exact podium positions (`correct`)
- **15** — at least two picks finish on the podium (`partial`)
- **10** — one pick finishes on the podium (`partial`)
- **0** — no picks on the podium (`incorrect`)

The page shows the user's scored history and total points. The next race and driver lineup come from
the same OpenF1 API, so there is no hard-coded calendar or driver list to update each season.

## Deploying (EduCloud and similar hosts)

Managed hosts commonly put a reverse proxy in front of Flask, run several worker processes, expose
the app under a path, or render the preview inside an iframe. The app now handles those cases:

- `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Prefix` are honoured, so `url_for()`,
  redirects and links keep the host's scheme/host/path. If a host forwards a prefix only in the URL
  without an `X-Forwarded-Prefix` header, set **`URL_PREFIX=/your/prefix`**.
- The session cookie's `Secure` flag follows the request scheme. Force it with
  `SESSION_COOKIE_SECURE=1` (or `0`) if the proxy does not report HTTPS. On HTTPS the cookie is
  `SameSite=None; Secure` so the sign-up and 2FA redirects also work inside an HTTPS preview iframe.
- Accounts and pending sign-ups live in PostgreSQL, so they are shared across workers and survive
  restarts. Set `DATABASE_URL` and configure the trusted database CA and password file.
- `SECRET_KEY` is used when set. Otherwise a key is generated once in
  `instance/secret_key` (or `SECRET_KEY_FILE`) so every worker and restart signs cookies the same way.
- `python app.py` binds `0.0.0.0:$PORT` (`HOST`/`PORT` override the defaults) for hosts that start the
  process directly.
- **`GET /healthz`** checks the auth database and QR support; `GET /healthz?openf1=1` also tests
  outbound access to OpenF1. If QR support is missing, sign-up still works and shows the manual
  authenticator key instead of failing.

## Notes

- **Set `SECRET_KEY`** in the environment for anything beyond local use; it signs the session cookie.
- **Needs internet.** Tailwind CSS, Chart.js and the fonts load from CDNs, and race data comes from OpenF1.
- OpenF1 is rate limited. The server retries on `429` and caches responses, so revisiting a race is instant.
- The year selector is generated from the current year back through 2023 (OpenF1's earliest data).
  Grands Prix are listed newest first and only include weekends whose race session has started, so
  the latest completed race is always at the top.
