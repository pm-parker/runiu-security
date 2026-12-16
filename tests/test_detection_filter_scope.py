"""Read-only list API against synthetic metadata. No files scanned or disposed."""
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fpk/app'))
import api_v1
from detections import DetectionStore


class DetectionFilters(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = DetectionStore(tmp.name)
        self.srv = SimpleNamespace(_dets=store, path_allowed_for=lambda uid: lambda p: p.startswith('/visible/'))
        for i in range(206):
            key = str(i)
            store.order.append(key)
            store.items[key] = dict(id=key, path=('/hidden/' if i == 205 else '/visible/') + key,
                                    scan_id='A' if i < 2 or i == 205 else 'B', source='scan' if i != 1 else 'monitor',
                                    status='ignored' if i == 0 else 'quarantine_failed', engine='heuri',
                                    signature='r_double_ext' if i < 4 or i == 205 else 'ordinary')

    def query(self, **kwargs):
        return api_v1.detections(self.srv, 'reader', dict(limit=200, **kwargs))

    def test_contiguous_pages(self):
        first = self.query()
        self.assertEqual(first['nextCursor'], first['items'][-1]['id'])
        last = self.query(cursor=first['nextCursor'])
        self.assertIsNone(last['nextCursor'])
        self.assertEqual([d['id'] for d in first['items'] + last['items']], list(map(str, range(204, -1, -1))))

    def test_last_page_search_intersection_and_permissions(self):
        page = self.query(q='启发式规则', source='scan', scanId='A', status='ignored')
        self.assertEqual((page['total'], page['filtered']), (205, 1))
        self.assertEqual([d['id'] for d in page['items']], ['0'])
        self.assertEqual(self.query(q='启发式规则', source='scan', scanId='A', status='open')['filtered'], 0)
        self.assertEqual(self.query(q='启发式规则', source='scan', scanId='B', status='open')['filtered'], 2)
        self.assertEqual(self.query(q='/hidden/')['filtered'], 0)

    def test_task_without_status_includes_disposed(self):
        self.assertEqual([d['id'] for d in self.query(scanId='A')['items']], ['1', '0'])
