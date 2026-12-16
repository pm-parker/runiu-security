"""Synthetic, in-memory archives only. No npm, engines or installed package needed."""
import hashlib
import io
import tarfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from check_package_ui import verify


INDEX = b'''<script type="module" src="./assets/main.js?v=1"></script>
<link href="assets/theme.css#light" rel="stylesheet">
<link rel="modulepreload" href="assets/lib%20vue.js">
<script src="https://example.invalid/external.js"></script>'''
ASSETS = ('ui/assets/main.js', 'ui/assets/theme.css', 'ui/assets/lib vue.js')
ENGINES = ('cav/clamd', 'cav/clamscan', 'cav/freshclam', 'yara/yr')


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz') as t:
        for name, data in files.items():
            m = tarfile.TarInfo(name)
            m.size = len(data)
            m.mode = 0o755 if name in ENGINES else 0o644
            t.addfile(m, io.BytesIO(data))
    return out.getvalue()


def package(files, checksum=None):
    data = archive(files)
    return io.BytesIO(archive({'app.tgz': data, 'manifest': b'checksum = ' + (
        checksum or hashlib.md5(data).hexdigest().encode()), 'ICON_256.PNG': b'i', 'cmd/main': b'm'}))


class PackageUI(unittest.TestCase):
    def setUp(self):
        self.ui = dict.fromkeys((*ASSETS, 'ui/config', 'ui/images/icon_64.png', 'ui/images/icon_256.png'), b'x')
        self.ui['ui/index.html'] = INDEX

    def test_engine_free_smoke(self):
        verify(package(self.ui), 'smoke')
        with self.assertRaisesRegex(ValueError, 'cav/clamd'):
            verify(package(self.ui), 'release')

    def test_each_reference_required_and_nonempty(self):
        for ref in ASSETS:
            for empty in (True, False):
                with self.subTest(ref=ref, empty=empty):
                    files = self.ui.copy()
                    if empty:
                        files[ref] = b''
                    else:
                        del files[ref]
                    with self.assertRaisesRegex(ValueError, ref):
                        verify(package(files), 'smoke')

    def test_bad_manifest(self):
        with self.assertRaisesRegex(ValueError, 'checksum'):
            verify(package(self.ui, b'bad'), 'smoke')

    def test_not_tar(self):
        with self.assertRaises(tarfile.TarError):
            verify(io.BytesIO(b'not a package'), 'smoke')

    def test_offline_payload_contract(self):
        files = {**self.ui, **dict.fromkeys(ENGINES, b'\x7fELFfixture'),
                 'yara/seed.yarc': b'fixture', 'cav/db-seed/daily.cld': b'ClamAV-VDB:fixture',
                 'cav/db-seed/main.cvd': b'ClamAV-VDB:fixture'}
        verify(package(files), 'release')
        for name in files.keys() - self.ui.keys():
            with self.subTest(missing=name), self.assertRaises(ValueError):
                verify(package({k: v for k, v in files.items() if k != name}), 'release')
