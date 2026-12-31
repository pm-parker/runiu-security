"""Offline HTTP handler tests: no listener, scan, gateway or engine needed."""
import copy
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fpk' / 'app'))
import server


class MessageTests(unittest.TestCase):
    def request(self, path, lang=None, body=None):
        handler = object.__new__(server.Handler)
        handler.path = path
        handler.headers = {} if lang is None else {'Accept-Language': lang}
        handler._uid = lambda: 1
        handler.wfile = io.BytesIO()
        codes = []
        handler.send_response = codes.append
        handler.send_header = lambda *args: None
        handler.end_headers = lambda: None
        if body is None:
            handler._v1('GET')
        else:
            handler._json(body)
        return codes[0], json.loads(handler.wfile.getvalue())

    def test_negotiation(self):
        for lang in (None, 'zh-CN', 'ja', '*', 'en;q=0', 'en;q=oops', 'zh;q=1,en;q=0.3', 'zh,en'):
            with self.subTest(lang=lang):
                self.assertEqual(self.request('/api/v1/missing', lang),
                                 (404, {'error': {'code': 'NOT_FOUND', 'message': '资源不存在'}}))
        for lang in ('en', 'EN-us', 'fr, en-GB;q=0.8, zh;q=0.2', 'en,zh'):
            self.assertEqual(self.request('/api/v1/missing', lang),
                             (404, {'error': {'code': 'NOT_FOUND', 'message': 'Resource not found'}}))

    def test_v1_error_contract(self):
        with patch.object(server._tasks, 'get', return_value=None):
            code, result = self.request('/api/v1/scans/任务已结束', 'en')
            self.assertEqual(code, 404)
            self.assertEqual(result['error'], {'code': 'SCAN_NOT_FOUND', 'message': 'Scan not found',
                                               'fields': {'scanId': '任务已结束'}})
            self.assertEqual(self.request('/api/v1/scans/任务已结束')[1]['error']['message'], '扫描任务不存在')

    def test_scans(self):
        path = '/app/runiu-security/api/v1/scans/?limit=10'
        raw = '/目录/正在统计 /任务已结束'
        data = {'items': [{'currentFilePath': '正在遍历 ' + raw, 'state': 'running', 'snapshot': {'message': '更新失败'}},
                          {'currentFilePath': raw, 'error': {'code': 'INTERRUPTED_BY_RESTART', 'message': '服务重启，任务被中断', 'retryable': True}}],
                'nextCursor': '资源不存在'}
        original = copy.deepcopy(data)
        expected = copy.deepcopy(data)
        expected['items'][0]['currentFilePath'] = 'Traversing ' + raw
        expected['items'][1]['error']['message'] = 'Task interrupted by a service restart'
        self.assertEqual(self.request(path, 'en', data)[1], expected)
        self.assertEqual(self.request(path, None, data)[1], original)
        self.assertEqual(data, original)

    def test_legacy(self):
        data = {'current': 'YARA-X 批量扫描 22 个文件…', 'phase': 'yara',
                'findings_detail': [{'name': '更新失败', 'message': '任务已结束', 'path': '/目录/文件'}]}
        self.assertEqual(self.request('/api/scan/status', 'en', data)[1],
                         dict(data, current='YARA-X batch scan (22 files)…'))
        self.assertEqual(self.request('/api/scan/status', 'zh', data)[1], data)
        self.assertEqual(self.request('/api/folders/list', 'en', {'error': '目录不在授权范围内', 'path': '/更新失败'})[1],
                         {'error': 'Directory outside the authorized scope', 'path': '/更新失败'})

    def test_logs(self):
        history = [{'kind': 'update_all', 'summary': '已更新 ClamAV；YARA-X 已是最新；Kaspersky 更新失败',
                    'results': {'clamav': 'updated', 'yara': 'latest', 'kaspersky': 'failed'}},
                   {'kind': 'yara_update', 'version': '已是最新版本'}]
        original = copy.deepcopy(history)
        with patch.object(server, '_history', return_value=history):
            path = '/api/v1/definitions/logs'
            en = self.request(path, 'en')[1]['items']
            zh = self.request(path)[1]['items']
            self.assertEqual(en[0]['version'], 'Updated: ClamAV; Up to date: YARA-X; Update failed: Kaspersky')
            self.assertEqual(en[0]['notes'], ['ClamAV: Updated', 'YARA-X: Already up to date', 'Kaspersky: Update failed'])
            self.assertEqual(en[1]['version'], '已是最新版本')
            self.assertEqual(zh[0]['notes'][0], 'ClamAV：已更新')
            self.assertEqual(history, original)

    def test_activities(self):
        with patch.object(server, '_history', return_value=[{'kind': 'scan_incomplete', 'message': '实时 ClamAV 未完成，请补查'}]):
            self.assertEqual(self.request('/api/v1/activities', 'en')[1]['items'][0]['summary'],
                             'Real-time ClamAV scan incomplete. Scan again.')
            self.assertEqual(self.request('/api/v1/activities')[1]['items'][0]['summary'], '实时 ClamAV 未完成，请补查')

    def test_raw_findings_and_update_status(self):
        finding = {'kind': 'finding', 'message': '任务已结束', 'name': '更新失败', 'path': '/任务已结束'}
        history = {'items': [finding, {'kind': 'scan_interrupted', 'error': '服务重启，任务被中断'}]}
        items = self.request('/api/history', 'en', history)[1]['items']
        self.assertEqual(items[0], finding)
        self.assertEqual(items[1]['error'], 'Task interrupted by a service restart')
        with patch.object(server, '_history', return_value=[finding]):
            self.assertEqual(self.request('/api/v1/activities', 'en')[1]['items'][0]['summary'], finding['message'])
        status = {'summary': '当前已是最新版本', 'engines': {'yara': {'message': '正在检查…', 'version': '更新失败'}}}
        expected = {'summary': 'Already up to date', 'engines': {'yara': {'message': 'Checking…', 'version': '更新失败'}}}
        self.assertEqual(self.request('/api/update/status', 'en', status)[1], expected)
        self.assertEqual(self.request('/api/update/status', None, status)[1]['summary'], '当前已是最新版本')

    def test_selected_fields_only(self):
        data = {'healthReason': '3 项威胁待处置', 'name': '任务已结束', 'host': {'message': '更新失败'}}
        self.assertEqual(self.request('/api/v1/overview', 'en', data)[1], dict(data, healthReason='Threats awaiting action: 3'))
        self.assertEqual(self.request('/api/v1/directories', 'en', data)[1], data)
        data = {'failed': [{'message': '检出不存在', 'detectionId': '检出不存在', 'code': 'DETECTION_NOT_FOUND'}],
                'message': '原始引擎信息：更新失败'}
        expected = copy.deepcopy(data)
        expected['failed'][0]['message'] = 'Detection not found'
        self.assertEqual(self.request('/api/v1/detections/actions', 'en', data)[1], expected)


if __name__ == '__main__':
    unittest.main()
