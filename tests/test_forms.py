import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest

from vmhand.forms import plan
from vmhand.policy import Denied


class AdaptiveFormTests(unittest.TestCase):
    def test_independent_utf16_oracle_and_marker(self):
        spec=plan('b'*64,'原文','计算','结果','待命','VMHand-Lab-Blue','f'*64)
        self.assertEqual([r['utf16_units'] for r in spec['cases']],[0,5,2,3,4,1])
        expected=b'VHF1\n0\n5\n2\n3\n4\n1\n'+b'f'*64+b'\n0 0 0 0 0 0 0 0\n'
        self.assertEqual(spec['expected_report_sha256'],hashlib.sha256(expected).hexdigest())
        self.assertFalse(spec['dispatched'])
        self.assertIn('new_file_digest',spec['assertions'])
        self.assertNotIn('f'*64,spec['form_tsv'])

    def test_actual_measurements_not_just_digest(self):
        from vmhand.forms import decode
        report=b'VHF1\n0\n5\n2\n3\n4\n1\n-\n0 0 0 0 0 0 0 0\n'
        self.assertTrue(decode(report)['all_cases_matched'])
        decoded=decode(report.replace(b'4\n',b'3\n'))
        self.assertFalse(decoded['all_cases_matched'])
        self.assertFalse(decoded['cases'][4]['matched'])
        self.assertEqual(decode(report[:-2]+b'1\n')['registry_name_changes']['run_once']['removed'],1)
        for malformed in (report+b'\n',report.replace(b'-',b'private'),report[:-2]+b'65537\n',
                          report.replace(b'5\n',b'05\n'),report.replace(b'4\n',b'')):
            with self.assertRaises(Denied):
                decode(malformed)

    def test_no_paths_or_instructions(self):
        values=['b'*64,'Original','Measure','Result','Ready','VMHand-Lab-Blue','f'*64]
        for i,bad in [(0,'a'),(1,'Result'),(1,'a\tb'),(2,'Run\n'),(3,'\x00'),(4,'0'),(4,'a'*101),
                      (5,'../bad'),(5,'-'),(5,'VMHand-Lab-a/b'),(6,'-'),(6,'F'*64)]:
            with self.subTest(i=i,bad=bad),self.assertRaises(Denied):
                plan(*(values[:i]+[bad]+values[i+1:]))

    @unittest.skipUnless(os.name=='nt','Windows build without running target')
    def test_build_without_executing(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        app=folder/'Demo.exe';app.write_bytes(b'not a program')
        sha=hashlib.sha256(app.read_bytes()).hexdigest()
        spec=plan(sha,'Text','Count','Length','Waiting')
        build=runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/form.py'))['build']
        with self.assertRaises(Denied):
            build(folder/'output',app,'a'*64,spec)
        build(folder/'output',app,sha,spec)
        self.assertEqual((folder/'output/Target.exe').read_bytes(),app.read_bytes())
        self.assertEqual((folder/'output/form.tsv').read_bytes(),spec['form_tsv'].encode('utf8'))
        with self.assertRaises(Denied):
            build(folder/'output',app,sha,spec)
