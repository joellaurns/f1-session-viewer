"""Flask route tests with fake auth and race data; never touch a real DB/Vault."""
import importlib.util
import json
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import forensic_events as f

# Import under a separate module name with an explicit test-only secret. The
# stub replaces auth only while loading the module; no real Vault/DB import.
fake = types.ModuleType('auth')
with patch.dict(sys.modules, {'auth': fake}), patch.dict(os.environ, {'SECRET_KEY': 'unit-test-not-for-deployment', 'URL_PREFIX': '', 'SESSION_COOKIE_SECURE': '0'}):
    spec = importlib.util.spec_from_file_location('f1_forensic_test_app', Path(__file__).resolve().parents[1] / 'app.py')
    web = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = web
    spec.loader.exec_module(web)


class RouteTests(unittest.TestCase):
    def setUp(self):
        web.app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
        self.client = web.app.test_client()
        self.user = {'id': 42, 'email': 'fixture@example.test', 'mfa_enabled': True,
                     'totp_secret': 'fixture-secret', 'last_totp_counter': 1}
        self.auth = MagicMock()
        self.auth.get_user_by_email.return_value = self.user
        self.auth.get_user.return_value = self.user
        self.auth.normalize_email.side_effect = lambda value: value.lower()
        self.auth.valid_email.return_value = True
        self.auth.lockout_remaining.return_value = 0
        self.auth.verify_password.return_value = False
        self.addCleanup(patch.stopall)
        patch.object(web, 'auth', self.auth).start()
        patch.object(web, 'render_template', return_value='fixture page').start()

    def rows(self, captured):
        return [json.loads(record.getMessage()) for record in captured.records]

    def test_bad_password_and_header(self):
        with self.assertLogs(f.logger, 'INFO') as logs:
            response = self.client.post('/login', data={'email': self.user['email'], 'password': 'fixture-password'}, headers={'X-Request-ID': 'client-controlled'})
        row = self.rows(logs)[0]
        self.assertEqual(row['event'], 'AUTH_LOGIN_FAILURE')
        self.assertEqual(row['target_id'], '42')
        self.assertEqual(row['request_id'], response.headers['X-Request-ID'])
        self.assertNotEqual(row['request_id'], 'client-controlled')
        self.assertNotIn('fixture-', json.dumps(row))
        self.auth.record_failure.assert_called_once()

    def test_password_then_totp(self):
        self.auth.verify_password.return_value = True
        self.auth.verify_totp.return_value = 2
        with self.assertLogs(f.logger, 'INFO') as logs:
            a = self.client.post('/login', data={'email': self.user['email'], 'password': 'fixture-password'})
            b = self.client.post('/login/verify', data={'otp': '123456'})
        rows = self.rows(logs)
        self.assertEqual([r['event'] for r in rows], ['AUTH_PASSWORD_SUCCESS', 'AUTH_2FA_SUCCESS', 'AUTH_LOGIN_SUCCESS'])
        self.assertNotEqual(a.headers['X-Request-ID'], b.headers['X-Request-ID'])
        self.assertEqual(rows[1]['request_id'], rows[2]['request_id'])
        self.assertNotIn('"123456"', json.dumps(rows))

    def test_denial(self):
        with self.assertLogs(f.logger, 'INFO') as logs:
            response = self.client.get('/predictions')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.rows(logs)[0]['event'], 'AUTHORIZATION_DENIED')

    def test_prediction_save_and_lock(self):
        with self.client.session_transaction() as s:
            s['user'] = {'id': 42}
        race = {'meeting_key': 20, 'session_key': 21, 'start': datetime.now(timezone.utc) + timedelta(days=1)}
        patch.object(web, 'get_prediction_races', return_value=[race]).start()
        selection = patch.object(web, 'choose_prediction_race', return_value=(race, 'upcoming')).start()
        patch.object(web, 'get_driver_directory', return_value={}).start()
        patch.object(web, 'get_session_drivers', return_value=[{'number': i, 'name': str(i)} for i in (1, 2, 3)]).start()
        patch.object(web, 'get_podium', return_value={}).start()
        patch.object(web, 'build_prediction_history', return_value=[]).start()
        self.auth.get_prediction.return_value = None
        self.auth.save_prediction.return_value = {'id': 91}
        with self.assertLogs(f.logger, 'INFO') as logs:
            response = self.client.post('/predictions', data={'p1': '1', 'p2': '2', 'p3': '3'})
        self.assertEqual(response.status_code, 302)
        row = self.rows(logs)[0]
        self.assertEqual((row['event'], row['target_id'], row['actor_id']), ('PREDICTION_SAVED', '91', '42'))
        selection.return_value = (race, 'finished')
        self.auth.save_prediction.reset_mock()
        with self.assertLogs(f.logger, 'INFO') as logs:
            self.client.post('/predictions', data={'p1': '1', 'p2': '2', 'p3': '3'})
        self.assertEqual(self.rows(logs)[0]['event'], 'PREDICTION_REJECTED')
        self.auth.save_prediction.assert_not_called()
