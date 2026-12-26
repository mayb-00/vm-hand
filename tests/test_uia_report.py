import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
from unittest import TestCase, skipUnless

from vmhand import controls, mission
from vmhand.policy import Denied


def tree(parents):
    return b'VHU1\n'+b''.join(f'{i} {parent} 50000 1 0 0 0 1\n'.encode() for i,parent in enumerate(parents))


class AutomationReports(TestCase):
    @skipUnless(os.name=='nt','Windows compiler required')
    def test_both_discovery_builds_compile_without_launching_target(self):
        script=Path(__file__).resolve().parents[1]/'guest'/'discover.ps1'
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'Sample.exe'
            target.write_bytes(b'not executable')
            env=dict(os.environ,PSModulePath=tmp)
            command=['powershell','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
                     '-File',script,'-Target',target,'-Sha256']
            bad=Path(tmp)/'bad'
            rejected=subprocess.run([*command,'0'*64,'-Output',bad],cwd=tmp,env=env,
                                    timeout=45,capture_output=True)
            self.assertNotEqual(rejected.returncode,0)
            self.assertFalse(bad.exists())
            for mode,extra in (('native',[]),('uia',['-Automation'])):
                out=Path(tmp)/mode
                subprocess.run([*command,hashlib.sha256(target.read_bytes()).hexdigest(),
                                '-Output',out,*extra],cwd=tmp,env=env,timeout=45,check=True)
                self.assertTrue((out/'Experiment.exe').read_bytes().startswith(b'MZ'))
                self.assertEqual((out/'Target.exe').read_bytes(),target.read_bytes())

    def test_preorder_not_arbitrary_edges(self):
        for parents in ([-1],[-1,0,1,0],range(-1,12),[-1]+[0]*127):
            rows=controls.decode_uia(tree(parents))
            self.assertEqual([r['parent'] for r in rows],list(parents))
            self.assertTrue(rows[0]['selection_available'])
        for parents in ([],[0],[-1,-1],[-1,0,1,0,1],range(-1,13),[-1]+[0]*128):
            with self.assertRaises(Denied):controls.decode_uia(tree(parents))

    def test_canonical_numeric_only(self):
        raw=tree([-1])
        for bad in (raw[:-1],raw+b'\n',raw.replace(b'\n',b'\r\n'),raw.replace(b'0 -1',b'00 -1'),
                    raw.replace(b'50000',b'50041'),raw.replace(b'1 0',b'2 0'),raw+b'private\n',
                    raw.replace(b'VHU1',b'VHC1'),bytearray(raw)):
            with self.assertRaisesRegex(Denied,'unexpected_report'):controls.decode_uia(bad)
        with self.assertRaises(Denied):controls.decode(raw)

    def test_interactive_goal_only(self):
        target=SimpleNamespace(name='lab',vmx='vm')
        args=(target,'project01','a'*32,2000000000,'b'*64,'c'*64)
        with self.assertRaises(Denied):mission.offer(*args,'batch',controls.AUTOMATION)
        raw=mission.offer(*args,'dedicated',controls.AUTOMATION)
        self.assertEqual(mission.parse(target,'project01',raw)['expected'],controls.AUTOMATION)
