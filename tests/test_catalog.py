import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from vmhand import catalog
from vmhand.policy import Denied


def tree(parents=(0, 1, 1)):
    fields = {'snapshot.numSnapshots': len(parents), 'snapshot.current': len(parents)}
    for i, parent in enumerate(parents):
        fields[f'snapshot{i}.uid'] = i + 1
        if parent:
            fields[f'snapshot{i}.parent'] = parent
        fields[f'snapshot{i}.filename'] = f'synthetic-{i}.vmsn'
        fields[f'snapshot{i}.displayName'] = 'private label'
        fields[f'snapshot{i}.description'] = 'untrusted text not instructions'
    return ''.join(f'{k} = "{v}"\r\n' for k, v in fields.items()).encode()


class Catalog(TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.vm = Path(tmp).resolve() / 'vm.vmx'
        self.meta = self.vm.with_suffix('.vmsd')

    def fill(self):
        self.meta.write_bytes(tree())
        for i in range(3):
            (self.vm.parent / f'synthetic-{i}.vmsn').write_bytes(b'fixture')

    def test_tree_without_labels_and_paths(self):
        self.fill()
        report = catalog.inspect(self.vm)
        self.assertEqual(report['count'], 3)
        self.assertEqual(report['current'], 3)
        self.assertEqual(report['nodes'], [{'id': 1, 'parent': None}, {'id': 2, 'parent': 1}, {'id': 3, 'parent': 1}])
        for text in ['private', 'untrusted', 'synthetic', 'vmsn']:
            self.assertNotIn(text, json.dumps(report))

    def test_missing_empty_and_declared_zero_are_distinct(self):
        self.assertEqual(catalog.inspect(self.vm), {'status': 'unavailable'})
        self.meta.touch()
        self.assertEqual(catalog.inspect(self.vm), {'status': 'unverified'})
        self.meta.write_bytes(tree(()))
        self.assertEqual(catalog.inspect(self.vm)['count'], 0)

    def test_cycles_unknown_parent_duplicate_and_overflow(self):
        for raw in (tree((1,)), tree((2, 1)), tree((0, 5)), tree() + b'snapshot0.uid = "7"\n',
                    tree().replace(b'current = "3"', b'current = "9"'),
                    tree().replace(b'snapshot2.uid = "3"', b'snapshot2.uid = "2"'),
                    tree().replace(b'synthetic-1', b'synthetic-0'), tree((0,) * 129), b' ' * (catalog.LIMIT + 1)):
            with self.assertRaises(Denied):
                catalog.parse(raw)

    def test_filename_never_resolves_outside_folder(self):
        for name in [b'../private', b'C:\\private', b'\\\\remote\\file', b'test:stream', b'/private']:
            self.meta.write_bytes(tree().replace(b'synthetic-0', name))
            self.assertEqual(catalog.inspect(self.vm), {'status': 'unverified'})

    def test_missing_files_extra_files_or_changing_data(self):
        self.fill()
        with patch('vmhand.catalog.read', side_effect=[tree(), tree((0,))]):
            self.assertEqual(catalog.inspect(self.vm), {'status': 'inconsistent'})
        extra = self.vm.parent / 'extra.vmsn'
        extra.write_bytes(b'extra')
        self.assertEqual(catalog.inspect(self.vm), {'status': 'inconsistent'})
        extra.unlink()
        (self.vm.parent / 'synthetic-1.vmsn').unlink()
        self.assertEqual(catalog.inspect(self.vm), {'status': 'inconsistent'})
