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


def package(files, checksum=None, os_min_version=b'1.2.1202'):
    data = archive(files)
    manifest = b'os_min_version = ' + os_min_version + b'\nchecksum = ' + (
        checksum or hashlib.md5(data).hexdigest().encode())
    return io.BytesIO(archive({'app.tgz': data, 'manifest': manifest, 'ICON_256.PNG': b'i', 'cmd/main': b'm'}))


class PackageUI(unittest.TestCase):
    def setUp(self):
        self.ui: dict = dict.fromkeys((*ASSETS, 'ui/config', 'ui/images/icon_64.png', 'ui/images/icon_256.png'), b'x')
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

    def test_os_min_version_floor(self):
        """os_min_version 是飞牛安装硬门槛（fnpack 必填），smoke/release 两模式都要提前拦。"""
        for mode in ('smoke', 'release'):
            for ver, msg in ((b'1.2.1200', None), (b'1.2.1202', None), (b'1.10.0', None),
                             (b'1.2.1199', 'below required floor 1.2.1200'),
                             (b'1.2.x', 'must be N.N.N'), (b'1202', 'must be N.N.N')):
                with self.subTest(mode=mode, ver=ver):
                    if msg is None:
                        if mode == 'smoke':
                            verify(package(self.ui, os_min_version=ver), mode)
                        else:
                            # release 会先查引擎二进制，这里只关心 manifest 校验能通过
                            with self.assertRaisesRegex(ValueError, 'cav/clamd'):
                                verify(package(self.ui, os_min_version=ver), mode)
                    else:
                        with self.assertRaisesRegex(ValueError, msg):
                            verify(package(self.ui, os_min_version=ver), mode)
        # 整行缺失也要拦（用不含 os_min_version 的 manifest）
        data = archive(self.ui)
        bare = io.BytesIO(archive({'app.tgz': data, 'manifest': b'checksum = ' + hashlib.md5(data).hexdigest().encode(),
                                   'ICON_256.PNG': b'i', 'cmd/main': b'm'}))
        with self.assertRaisesRegex(ValueError, 'missing os_min_version'):
            verify(bare, 'smoke')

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
