"""CVAP 离线契约测试，不使用真实密钥或网络。"""
import io
import json
import socket
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fpk' / 'app'))
import cvap

KEY = 'offline-test-key'
HASH = 'ab12' * 16


class CVAPTest(unittest.TestCase):
    def setUp(self):
        stub = patch('cvap.http.client.HTTPSConnection')
        self.factory = stub.start()
        self.addCleanup(stub.stop)
        self.conn = self.factory.return_value
        self.response = self.conn.getresponse.return_value.__enter__.return_value
        self.response.status = 200

    def query(self, data, multi=False):
        self.response.read.return_value = json.dumps({'code': 0, 'data': data}).encode()
        return cvap.query_report(api_key=KEY, sha256=HASH.upper(), multiscan=multi)

    def check_request(self, path):
        self.factory.assert_called_once_with('virus.cverc.org.cn', timeout=5)
        self.conn.set_debuglevel.assert_called_once_with(0)
        self.conn.request.assert_called_once_with(
            'POST', path, body=json.dumps({'hash': HASH}),
            headers={'X-API-Key': KEY, 'Content-Type': 'application/json'})
        self.conn.close.assert_called_once()

    def test_reputation(self):
        row = dict(sha256=HASH, malware_name='Example', trust='malicious',
                   total_multiscan=12, positives_multiscan=3)
        with patch('builtins.open', side_effect=AssertionError):
            result = self.query(dict(row, extra=KEY))
        self.assertEqual(result, {'status': 'reported', 'data': row})
        self.check_request('/api/v1/file/report')

    def test_multiscan(self):
        rows = [dict(name='A', malname='Example', trust=1),
                dict(name='B', malname=None, trust='unknown')]
        self.assertEqual(self.query(rows, True), {'status': 'reported', 'data': rows})
        self.check_request('/api/v1/file/multiscan/report')

    def test_unknown_is_not_clean(self):
        for data in (None, {}, 'unknown', dict(sha256=HASH, trust='Unknown', positives_multiscan=0)):
            self.assertEqual(self.query(data)['status'], 'unknown')
        for data in ([], [dict(name='A', trust='unknown')]):
            self.assertEqual(self.query(data, True)['status'], 'unknown')

    def test_invalid_input_no_connection(self):
        for key, digest in [('', HASH), ('\r\nInjected: x', HASH), (None, HASH),
                            (KEY, HASH + '\n'), (KEY, 'g' * 64), (KEY, '/tmp/file')]:
            self.assertEqual(cvap.query_report(api_key=key, sha256=digest), {'status': 'invalid_input'})
        self.factory.assert_not_called()

    def test_redirect_and_http_errors(self):
        for status in (301, 302, 307, 308, 401, 429, 503):
            self.response.status = status
            self.assertEqual(self.query(None), {'status': 'http_error', 'http_status': status})
            self.conn.request.assert_called_once()
            self.conn.request.reset_mock()
        self.response.read.assert_not_called()

    def test_malformed_data(self):
        for data in ([{}], dict(sha256='0' * 64), dict(sha256=HASH, trust={}),
                     dict(sha256=HASH, malware_name=KEY)):
            self.assertEqual(self.query(data), {'status': 'invalid_response'})
        self.assertEqual(self.query([None], True), {'status': 'invalid_response'})

    def test_response_limits_and_errors(self):
        for body, status in [(b'x' * 262145, 'too_large'), (b'\xff', 'invalid_response'),
                             (b'{', 'invalid_response'), (b'{"code":false}', 'invalid_response'),
                             (b'{"code":1,"message":"offline-test-key"}', 'api_error')]:
            self.response.read.return_value = body
            self.assertEqual(cvap.query_report(api_key=KEY, sha256=HASH), {'status': status})
            self.response.read.assert_called_with(262145)

    def test_transport_errors_do_not_echo_secrets(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            for error, status in [(socket.timeout(KEY), 'timeout'), (OSError(KEY), 'network_error')]:
                self.conn.request.side_effect = error
                self.assertEqual(self.query(None), {'status': status})
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(self.conn.close.call_count, 2)
