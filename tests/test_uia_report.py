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
    def test_discovery_and_checkbox_builds_compile_without_launching_target(self):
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
            plan=Path(tmp)/'checkbox.tsv'
            plan.write_bytes(b'invalid plan for compiler test')
            visual=['-PublicRenderSha256',hashlib.sha256(target.read_bytes()).hexdigest()]
            for args in (visual,visual+['-DisposableTarget','-Automation'],['-PublicRenderSha256','0'*64,'-DisposableTarget'],
                         ['-RequireOwnedStartup','-Automation'],['-RequireOwnedStartup','-DisposableTarget'],
                         ['-RequireOwnedStartup','-CheckboxPlan',plan],['-DisposableTarget','-Automation']):
                reject=subprocess.run([*command,hashlib.sha256(target.read_bytes()).hexdigest(),'-Output',bad,*args],
                                      cwd=tmp,env=env,timeout=45,capture_output=True)
                self.assertNotEqual(reject.returncode,0);self.assertFalse(bad.exists())
            for mode,extra in (('native',[]),('render',visual+['-DisposableTarget']),('uia',['-Automation']),('toggle',['-CheckboxPlan',plan,'-DisposableTarget']),
                               ('startup',['-RequireOwnedStartup','-DisposableTarget','-Automation']),
                               ('startup_toggle',['-RequireOwnedStartup','-DisposableTarget','-CheckboxPlan',plan])):
                out=Path(tmp)/mode
                subprocess.run([*command,hashlib.sha256(target.read_bytes()).hexdigest(),
                                '-Output',out,*extra],cwd=tmp,env=env,timeout=45,check=True)
                self.assertTrue((out/'Experiment.exe').read_bytes().startswith(b'MZ'))
                self.assertEqual((out/'Target.exe').read_bytes(),target.read_bytes())

    def test_public_grid_never_authorizes_action(self):
        raw=b'VHV1 480 320 96\n'+(b'f'*12+b'0'*12+b'\n')*16
        frame=controls.decode_visual(raw)
        self.assertEqual(frame['luma_hex'],['f'*12+'0'*12]*16)
        self.assertFalse(frame['action_authorized']);self.assertEqual(frame['screen_visibility'],'not_proven')
        for invalid in [raw[:-1],raw+b'\n',raw.upper(),raw.replace(b'f',b'0'),raw.replace(b'96',b'95'),
                        raw.replace(b'320',b'1001'),raw.replace(b'480',b'0480'),raw.replace(b'480',b'1601'),
                        raw.replace(b'VHV1',b'VHU1'),raw.replace(b'0\n',b'\n'),raw*2,None]:
            with self.assertRaises(Denied):controls.decode_visual(invalid)
        for decoder in [controls.decode,controls.decode_uia]:
            with self.assertRaises(Denied):decoder(raw)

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

    def test_checkbox_draft_rejects_chrome_ambiguity_and_tampering(self):
        from unittest.mock import Mock,patch
        from zipfile import ZipFile
        root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        path=root/'archive.zip'
        target=hashlib.sha256(b'app').hexdigest()
        with ZipFile(path,'w') as z:
            z.writestr('Target.exe',b'app')
            z.writestr('approved.sha256',target)
            z.writestr('Experiment.exe',b'runner')
        self.enterContext(patch('vmhand.workspace.paths',return_value=(path,None,None)))
        e=Mock()
        rows=controls.decode_uia(b'VHU1\n0 -1 50032 1 0 0 0 0\n1 0 50026 1 0 0 0 0\n2 1 50002 1 0 0 1 0\n')
        status=dict(contract=controls.AUTOMATION,execution='interactive',automation=rows,report_sha256='a'*64)
        proof=dict(review_required=False,archive_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),experiment=status)
        e.experiment_report.return_value=proof
        def draft():return controls.plan_checkbox(e,'lab','survey01','Preview')
        result=draft()
        self.assertFalse(result['dispatched'])
        self.assertEqual(result['checkbox_tsv'],f"VHT1\t{target}\t{'a'*64}\t2\tPreview\n")
        for change in (dict(enabled=False),dict(type_id=50037),dict(type_id=50010),dict(type_id=50021)):
            status['automation']=[rows[0],dict(rows[1],**change),rows[2]]
            with self.assertRaisesRegex(Denied,'checkbox_not_unique'):draft()
        status['automation']=rows+[dict(rows[2],index=3)]
        with self.assertRaisesRegex(Denied,'checkbox_not_unique'):draft()
        from vmhand import adaptation
        status['automation']=rows+[dict(rows[1],index=3,parent=1),dict(rows[2],index=4,parent=3)]
        mapped=controls.ui_map(e,'lab','survey01',target)
        self.assertEqual(mapped['rows'][2],[2,1,'checkbox',True,4]);self.assertEqual(mapped['root_parent'],-1)
        self.assertFalse(mapped['live'] or mapped['action_authorized'] or mapped['dispatched'])
        self.assertEqual(len(controls._UIA_ROLES),41)
        def find(**kw):return controls.ui_map(e,'lab','survey01',target,**kw)['query']
        self.assertEqual(find(role='checkbox')['candidate_indices'],[2,4])
        self.assertEqual(find(ancestor_index=0,projection_sha256='a'*64)['candidate_indices'],[1,2,3,4])
        nested=find(ancestor_index=3,projection_sha256='a'*64,role='checkbox')
        self.assertEqual((nested['structural_state'],nested['candidate_indices']),('unique',[4]))
        self.assertNotIn('reference',find(role='checkbox'))
        self.assertNotIn('reference',find(role='calendar'))
        ref=nested['reference']
        self.assertEqual([r[0] for r in ref['path']],[0,1,3,4])
        self.assertTrue(ref['projected_path_enabled'])
        self.assertFalse(ref['action_authorized'])
        import json
        raw=json.dumps(ref,sort_keys=True,separators=(',',':')).encode('ascii')
        self.assertEqual(hashlib.sha256(raw).hexdigest(),nested['reference_sha256'])
        status['automation'][3]['enabled']=False
        disabled=find(ancestor_index=3,projection_sha256='a'*64,role='checkbox')
        self.assertFalse(disabled['reference']['projected_path_enabled'])
        self.assertNotEqual(disabled['reference_sha256'],nested['reference_sha256'])
        status['automation'][3]['enabled']=True
        for pin in (None,'b'*64):
            with self.assertRaisesRegex(Denied,'projection_mismatch'):find(ancestor_index=1,projection_sha256=pin)
        for role in ('Button','*','checkbox ',False,['checkbox']):
            with self.assertRaisesRegex(Denied,'invalid_ui_role'):find(role=role)
        with self.assertRaisesRegex(Denied,'target_mismatch'):controls.ui_map(e,'lab','survey01','0'*64)
        e.experiment_report.side_effect=[proof,dict(proof,review_required=0)]
        with self.assertRaisesRegex(Denied,'ledger_changed'):controls.ui_map(e,'lab','survey01',target)
        e.experiment_report.side_effect=None
        options=controls.probe_options(e,'lab','survey01',target)
        self.assertEqual([(o['structural_count'],o['state']) for o in options['options']],
                         [(2,'ambiguous'),(2,'needs_semantic_check')])
        self.assertEqual(options['match'],'not_tested')
        self.assertNotIn('Preview',str(options))
        self.assertNotIn('VHT',str(options))
        self.assertFalse(options['dispatched'] or options['retry_authorized'])
        proof['summary_sha256']='d'*64
        def choose():return adaptation.recipe(e,'lab','survey01','Paper::Preview',adaptation.LAYOUT)
        chosen,extra,route=choose()
        self.assertEqual(route['chosen_route'],adaptation.GROUP)
        self.assertTrue(extra[-1][1].startswith(b'VHT2\t'))
        original=status['automation']
        flat=[rows[0],dict(rows[2],index=1,parent=0)]
        status['automation']=flat
        self.assertEqual(choose()[2]['chosen_route'],adaptation.CHECKBOX)
        self.assertTrue(choose()[1][-1][1].endswith(b'\t1\tPreview\n'))
        for bad in (flat[:1],flat+[dict(flat[1],index=2)],rows+[dict(flat[1],index=3)],
                    flat+[dict(rows[1],index=2,enabled=False)]):
            status['automation']=bad
            with self.assertRaisesRegex(Denied,'no_safe_layout'):choose()
        status['automation']=original
        grouped,files,selection=adaptation.recipe(e,'lab','survey01','Paper::Preview',adaptation.GROUP)
        self.assertEqual(selection['candidate_pairs'],[[1,2],[3,4]])
        self.assertEqual(grouped['match'],'not_tested')
        self.assertEqual(files[1][1],f"VHT2\t{target}\t{'a'*64}\tPaper\tPreview\n".encode())
        self.assertNotEqual(grouped['expected_report_sha256'],result['expected_report_sha256'])
        for label in ('Paper','Paper:::Preview','::Text','A:: B','A::B::C'):
            with self.assertRaises(Denied):controls.group_labels(label)
        status['automation']=[rows[0],dict(rows[1],enabled=False),rows[2]]
        self.assertEqual(controls.probe_options(e,'lab','survey01',target)['next_step'],'stop')
        status['automation']=rows
        with self.assertRaises(Denied):controls.plan_checkbox(e,'lab','survey01','A\tB')
        e.experiment_report.side_effect=[proof,dict(proof,review_required=True)]
        with self.assertRaisesRegex(Denied,'ledger_changed'):draft()
        e.experiment_report.side_effect=None
        path.write_bytes(b'changed')
        with self.assertRaisesRegex(Denied,'workspace_mismatch'):controls.probe_options(e,'lab','survey01',target)
        with self.assertRaisesRegex(Denied,'workspace_mismatch'):draft()
        e.apply.assert_not_called()

    def test_interactive_goal_only(self):
        target=SimpleNamespace(name='lab',vmx='vm')
        args=(target,'project01','a'*32,2000000000,'b'*64,'c'*64)
        with self.assertRaises(Denied):mission.offer(*args,'batch',controls.AUTOMATION)
        raw=mission.offer(*args,'dedicated',controls.AUTOMATION)
        self.assertEqual(mission.parse(target,'project01',raw)['expected'],controls.AUTOMATION)
