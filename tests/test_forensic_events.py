import json
import unittest
from datetime import datetime
from unittest.mock import patch
import forensic_events as f


class EventTests(unittest.TestCase):
    def test_all_catalogue_events(self):
        for name, (outcome, reason, _) in f.EVENTS.items():
            with self.subTest(name=name):
                row = f.event_record(name)
                self.assertEqual(row['event'], name)
                self.assertEqual((row['outcome'], row['reason']), (outcome, reason))
                self.assertEqual(datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00')).utcoffset().total_seconds(), 0)

    def test_unique_ids(self):
        self.assertNotEqual(f.new_request_id(), f.new_request_id())
        self.assertNotEqual(f.event_record('AUTH_LOGOUT')['event_id'], f.event_record('AUTH_LOGOUT')['event_id'])

    def test_request_correlation(self):
        rid = f.new_request_id()
        rows = [f.event_record(n, request_id=rid) for n in ('AUTH_2FA_SUCCESS', 'AUTH_LOGIN_SUCCESS')]
        self.assertEqual({r['request_id'] for r in rows}, {rid})

    def test_actor_target(self):
        row = f.event_record('AUTH_LOGIN_FAILURE', target_id=42, source_ip='192.0.2.1', route='/login', method='POST')
        self.assertEqual(row['target_id'], '42')
        self.assertIsNone(row['actor_id'])
        self.assertEqual(row['source_ip'], '192.0.2.1')

    def test_invalid_metadata_dropped(self):
        row = f.event_record('AUTH_LOGIN_FAILURE', target_id='email@example.test', actor_id=True,
                             source_ip='192.0.2.1\nforged', route='/login?password=secret', method='injected', request_id='fake')
        for name in ('target_id', 'actor_id', 'source_ip', 'route', 'method', 'request_id'):
            self.assertIsNone(row[name])
        self.assertNotIn('secret', json.dumps(row))

    def test_unknown_fields_rejected(self):
        with self.assertRaises(TypeError):
            f.event_record('AUTH_LOGIN_FAILURE', password='never-log-me')

    def test_prediction_metadata(self):
        row = f.event_record('PREDICTION_SAVED', actor_id=4, target_id=8, meeting_id=99, race_session_id=11, previously_present=False)
        self.assertEqual((row['actor_id'], row['target_id'], row['meeting_id']), ('4', '8', '99'))
        self.assertIs(row['previously_present'], False)

    def test_json_log(self):
        with self.assertLogs(f.logger, level='INFO') as captured:
            f.emit('AUTH_LOGIN_FAILURE', target_id=8)
        row = json.loads(captured.records[0].getMessage())
        self.assertEqual(row['target_id'], '8')
        self.assertEqual(row['severity'], 'WARNING')

    def test_unknown_event_rejected(self):
        with self.assertRaises(KeyError):
            f.event_record('unknown\nforged')
