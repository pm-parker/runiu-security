"""Read-only payload gate. release checks offline components, not fnpack signatures."""
import argparse
import hashlib
import io
import posixpath
import re
import tarfile
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit


class Entry(HTMLParser):
    def __init__(self):
        super().__init__()
        self.files = set()
        self.local_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'base' and 'href' in a:
            raise ValueError('Vue entry must use relative URLs without a base override')
        if tag == 'script' and 'src' in a:
            ref = a['src']
        elif tag == 'link' and (set((a.get('rel') or '').lower().split()) & {'stylesheet', 'modulepreload'}
                                or (a.get('as') or '').lower() in {'script', 'style'}):
            ref = a.get('href')
        else:
            return
        url = urlsplit((ref or '').strip())
        if url.scheme or url.netloc:
            return
        path = posixpath.normpath(unquote(url.path))
        if path in ('.', '..') or path.startswith(('/', '../')) or '\\' in path:
            raise ValueError(f'invalid relative UI reference: {ref!r}')
        self.files.add('ui/' + path)
        self.local_script |= tag == 'script'


def required(tar, name):
    try:
        m = tar.getmember(name)
    except KeyError:
        raise ValueError(f'missing: {name}') from None
    if not m.isfile() or not m.size:
        raise ValueError(f'not a non-empty regular file: {name}')
    return m


def verify(fileobj, mode):
    with tarfile.open(fileobj=fileobj) as outer:
        payload = outer.extractfile(required(outer, 'app.tgz')).read()
        if mode == 'smoke':
            manifest = outer.extractfile(required(outer, 'manifest')).read().decode()
            if not re.search(r'^checksum[ \t]*=[ \t]*' + hashlib.md5(payload).hexdigest() + r'[ \t]*$', manifest, re.M):
                raise ValueError('manifest checksum mismatch')
        for name in ('ICON_256.PNG', 'cmd/main'):
            required(outer, name)
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as app:
        entry = Entry()
        entry.feed(app.extractfile(required(app, 'ui/index.html')).read().decode())
        entry.close()
        if not entry.local_script:
            raise ValueError('missing local script in ui/index.html')
        for name in sorted(entry.files | {'ui/config', 'ui/images/icon_64.png', 'ui/images/icon_256.png'}):
            required(app, name)
        if mode == 'release':
            for name in ('cav/clamd', 'cav/clamscan', 'cav/freshclam', 'yara/yr'):
                m = required(app, name)
                if not m.mode & 0o111 or app.extractfile(m).read(4) != b'\x7fELF':
                    raise ValueError(f'not an executable ELF: {name}')
            required(app, 'yara/seed.yarc')
            for db in ('main', 'daily'):
                candidates = [f'cav/db-seed/{db}.{ext}' for ext in ('cvd', 'cld')]
                if not any(n in app.getnames() and app.extractfile(required(app, n)).read(10) == b'ClamAV-VDB'
                           for n in candidates):
                    raise ValueError(f'missing or invalid {db} seed database')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('smoke', 'release'), required=True)
    parser.add_argument('package', type=argparse.FileType('rb'))
    args = parser.parse_args()
    try:
        with args.package as f:
            verify(f, args.mode)
    except (ValueError, tarfile.TarError, OSError, EOFError) as exc:
        parser.exit(1, f'{args.mode} FPK check failed: {exc}\n')
    print(f'{args.mode} FPK payload OK')
