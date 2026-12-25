from hashlib import sha256
from pathlib import Path
import runpy
import tempfile
from unittest import TestCase
from zipfile import ZipFile


kit = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/bundle.py'))


class KitTests(TestCase):
    def test_allowlist_hash_and_per_file_readback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'test.zip'
            files = {key: b'fixture' for key in (*kit['DOCUMENTS'], *kit['OPERATORS'], *kit['BINARIES'], kit['wheel_name']())}
            original = kit['manifest'](files)
            for issue in ('none', 'modified', 'extra', 'missing', 'parent'):
                actual = files.copy()
                if issue == 'modified':
                    actual['README.md'] += b'!'
                elif issue == 'extra':
                    actual['operator/StoreChecks.exe'] = b'unexpected'
                elif issue == 'missing':
                    actual.pop('guest/VMHAND.ISO')
                elif issue == 'parent':
                    actual['../README.md'] = actual.pop('README.md')
                with ZipFile(path, 'w') as archive:
                    for name, data in actual.items():
                        archive.writestr(name, data)
                    archive.writestr('manifest.json', original)
                digest = sha256(path.read_bytes()).hexdigest()
                if issue == 'none':
                    kit['verify'](path, digest)
                    with self.assertRaises(ValueError):
                        kit['verify'](path, '0'*64)
                else:
                    with self.assertRaises(ValueError):
                        kit['verify'](path, digest)
