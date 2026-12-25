import io
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from vmhand import workspace
from vmhand.policy import Denied


class ProjectTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_stable_archive_members_and_zero_bytes(self):
        sub = self.root/'data'
        sub.mkdir()
        (sub/'empty.txt').touch()
        (self.root/'Read me.md').write_bytes(b'test')
        data, count, size = workspace.pack(self.root)
        self.assertEqual((count, size), (2,4))
        self.assertEqual(workspace.pack(self.root)[0],data)
        with ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(),['Read me.md','data/empty.txt'])
            self.assertEqual(archive.read('Read me.md'),b'test')

    def test_unsafe_names(self):
        for value in ('..','.git','CON.txt','LPT1','aux.bin','nul .json','a:b','file.','a ',
                      'a/b','a\\b','a\n','a'*81):
            self.assertFalse(workspace.name_ok(value))

    def test_refuse_linked_input(self):
        source = self.root/'data.txt'
        source.write_bytes(b'private')
        (self.root/'second.txt').hardlink_to(source)
        with self.assertRaises(Denied):
            workspace.pack(self.root)

    def test_reject_empty_oversize_and_deep(self):
        with self.assertRaisesRegex(Denied,'workspace_empty'):
            workspace.pack(self.root)
        (self.root/'data.txt').write_bytes(b'hello')
        with patch.object(workspace, 'LIMIT', 4), self.assertRaisesRegex(Denied,'workspace_budget'):
            workspace.pack(self.root)
        self.root.joinpath(*('dir',)*9).mkdir(parents=True)
        with self.assertRaisesRegex(Denied,'workspace_depth'):
            workspace.pack(self.root)
