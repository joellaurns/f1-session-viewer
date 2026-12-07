"""Bounded, structured forensic events; no request payloads or credentials."""
import ipaddress
import json
import logging
import socket
import sys
import uuid
from datetime import datetime, timezone

# Outcomes, reasons and severity are fixed by the event catalogue.
EVENTS = {
    'AUTH_LOGIN_FAILURE': ('failure', 'INVALID_CREDENTIALS', logging.WARNING),
    'AUTH_PASSWORD_SUCCESS': ('success', 'PASSWORD_VERIFIED', logging.INFO),
    'AUTH_ACCOUNT_LOCKED': ('success', 'LOCKOUT_THRESHOLD_REACHED', logging.WARNING),
    'AUTH_LOGIN_BLOCKED': ('denied', 'ACCOUNT_LOCKED', logging.WARNING),
    'AUTH_2FA_FAILURE': ('failure', 'INVALID_TOTP', logging.WARNING),
    'AUTH_2FA_REPLAY': ('denied', 'TOTP_REPLAY', logging.WARNING),
    'AUTH_2FA_SUCCESS': ('success', 'TOTP_VERIFIED', logging.INFO),
    'AUTH_LOGIN_SUCCESS': ('success', 'SESSION_ESTABLISHED', logging.INFO),
    'ACCOUNT_CREATED': ('success', 'ACCOUNT_CREATED', logging.INFO),
    'AUTH_LOGOUT': ('success', 'SESSION_CLEARED', logging.INFO),
    'AUTHORIZATION_DENIED': ('denied', 'AUTHENTICATION_REQUIRED', logging.WARNING),
    'PREDICTION_SAVED': ('success', 'UPSERT_COMPLETED', logging.INFO),
    'PREDICTION_REJECTED': ('denied', 'RACE_LOCKED', logging.WARNING),
    'PREDICTION_UNAVAILABLE': ('denied', 'NO_OPEN_RACE', logging.INFO),
    'INPUT_VALIDATION_FAILURE': ('denied', 'INVALID_INPUT', logging.WARNING),
    'APPLICATION_ERROR': ('failure', 'HTTP_SERVER_ERROR', logging.ERROR),
}

# Only route templates defined in this snapshot are allowed; never log raw URLs.
ROUTES = frozenset({'/', '/healthz', '/results/<int:meeting_key>', '/api/meetings',
    '/api/race-session/<int:meeting_key>', '/api/results/<int:session_key>',
    '/login', '/login/verify', '/signup', '/signup/verify', '/logout', '/predictions'})
METHODS = frozenset({'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE'})
HOST = socket.gethostname()


def new_request_id():
    return uuid.uuid4().hex


def _id(value):
    # Database IDs only, never email, a token, or any arbitrary string.
    if type(value) is int and 0 < value <= 2**63 - 1:
        return str(value)
    return None


def _ip(value):
    try:
        if isinstance(value, str) and '%' not in value:
            return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    return None


def event_record(event, *, request_id=None, route=None, method=None, source_ip=None,
                 actor_id=None, target_id=None, meeting_id=None, race_session_id=None,
                 previously_present=None, http_status=None):
    outcome, reason, level = EVENTS[event]
    rid = request_id if isinstance(request_id, str) and len(request_id) == 32 and all(c in '0123456789abcdef' for c in request_id) else None
    row = {
        'schema_version': 1, 'timestamp': datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
        'event_id': uuid.uuid4().hex, 'event': event, 'severity': logging.getLevelName(level),
        'service': 'f1-session-viewer', 'source': 'flask', 'host': HOST,
        'request_id': rid, 'route': route if route in ROUTES else None,
        'method': method if method in METHODS else None, 'source_ip': _ip(source_ip),
        'actor_id': _id(actor_id), 'target_id': _id(target_id), 'outcome': outcome, 'reason': reason,
    }
    if meeting_id is not None:
        row['meeting_id'] = _id(meeting_id)
    if race_session_id is not None:
        row['race_session_id'] = _id(race_session_id)
    if type(previously_present) is bool:
        row['previously_present'] = previously_present
    if type(http_status) is int and 100 <= http_status <= 599:
        row['http_status'] = http_status
    return row


logger = logging.getLogger('f1.forensic')
logger.setLevel(logging.INFO)
logger.propagate = False
if not logger.handlers:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter('%(message)s'))
    logger.addHandler(handler)


def emit(event, **fields):
    row = event_record(event, **fields)
    logger.log(EVENTS[event][2], json.dumps(row, ensure_ascii=True, separators=(',', ':')))
