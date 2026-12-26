import unittest
from vmhand.controls import decode
from vmhand.policy import Denied


class DiscoveryTests(unittest.TestCase):
    def test_local_sibling_ambiguity(self):
        result=decode(b'VHC1\n1 0 -1 group 1 1\n2 1 0 edit 1 0\n3 0 -1 label 1 1\n4 0 0 button 0 0\n')
        self.assertEqual([n['duplicate'] for n in result],[True,False,True,False])
        self.assertEqual(result[1]['role'],'edit')

    def test_draft_is_bound_to_bundle_and_not_a_dispatch(self):
        from hashlib import sha256
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock,patch
        from zipfile import ZipFile
        from vmhand.controls import CONTRACT,plan_field
        path=Path(self.enterContext(TemporaryDirectory())).resolve()/'demo.zip'
        target=sha256(b'app').hexdigest()
        with ZipFile(path,'w') as bundle:
            bundle.writestr('Experiment.exe',b'runner')
            bundle.writestr('Target.exe',b'app')
            bundle.writestr('approved.sha256',target)
        self.enterContext(patch('vmhand.workspace.paths',return_value=(path,None,None)))
        rows=decode(b'VHC1\n1 0 4 label 1 0\n2 0 5 edit 1 0\n')
        e=Mock()
        e.experiment_report.return_value=dict(review_required=False,archive_sha256=sha256(path.read_bytes()).hexdigest(),
            experiment=dict(contract=CONTRACT,execution='interactive',controls=rows,report_sha256='c'*64))
        draft=plan_field(e,'lab','survey01','Search')
        self.assertEqual(draft['target_sha256'],target)
        self.assertEqual(draft['candidate_pairs'],[[1,2]])
        self.assertFalse(draft['dispatched'])
        self.assertIn('probe-field\tSearch\tVMHand-'+'c'*12+'\n',draft['surface_tsv'])
        from vmhand.controls import probe_options,ui_map
        rows[:]=decode(b'VHC1\n1 0 4 group 1 0\n2 1 7 button 1 1\n3 1 7 button 0 1\n')
        view=ui_map(e,'lab','survey01',target)
        self.assertEqual(view['rows'],[[1,0,'group',True,0],[2,1,'button',True,1],[3,1,'button',False,1]])
        self.assertEqual(view['bits_low_first'],['duplicate_id'])
        self.assertNotIn('query',view)
        def lookup(index):return ui_map(e,'lab','survey01',target,role='button',ancestor_index=index,projection_sha256='c'*64)['query']
        self.assertEqual(lookup(1)['candidate_indices'],[2,3]);self.assertEqual(lookup(1)['structural_state'],'ambiguous')
        self.assertEqual(lookup(2)['structural_state'],'absent')
        for invalid in (0,-1,True,1.0,'1',4):
            with self.assertRaisesRegex(Denied,'invalid_ui_ancestor'):lookup(invalid)
        rows[:]=decode(b'VHC1\n1 0 4 label 1 0\n2 0 5 edit 1 0\n')
        def options():return probe_options(e,'lab','survey01',target)
        self.assertEqual(options()['scope'],'automatic_derivation_only')
        self.assertEqual(options()['next_step'],'review_public_intent')
        for bad in (None,'wrong','d'*64):
            with self.assertRaisesRegex(Denied,'target_mismatch'):probe_options(e,'lab','survey01',bad)
        rows.extend([dict(rows[0],index=3,control_id=6),dict(rows[1],index=4,control_id=7)])
        self.assertEqual(options()['next_step'],'review_public_intent')
        self.assertEqual(options()['options'][0]['state'],'ambiguous')
        self.assertEqual(options()['options'][1]['state'],'needs_semantic_check')
        from vmhand import adaptation
        with self.assertRaisesRegex(Denied,'selection_not_unique'):
            adaptation.recipe(e,'lab','survey01','Search',adaptation.FIELD)
        new,files,selection=adaptation.recipe(e,'lab','survey01','Search',adaptation.ROUNDTRIP)
        self.assertEqual(selection['candidate_pairs'],[[1,2],[3,4]])
        self.assertEqual(selection['transition'],'empty-synthetic-empty')
        self.assertIn(b'\nfield-roundtrip\tSearch\tVMHand-cccccccccccc\n',files[0][1])
        self.assertEqual(new['expected_report_sha256'],sha256(b'field-restored\n').hexdigest())
        self.assertEqual(plan_field(e,'lab','survey01','Search')['candidate_pairs'],[[1,2],[3,4]])
        e.apply.assert_not_called()
        for label in ['','\nnext','A\tB','a\u200b','a'*101]:
            with self.assertRaises(Denied):
                plan_field(e,'lab','survey01',label)
        path.write_bytes(b'drift')
        with self.assertRaisesRegex(Denied,'workspace_mismatch'):
            plan_field(e,'lab','survey01','Search')

    def test_reject_inconsistent_or_sensitive_output(self):
        for rows in (b'',b'1 0 1 edit 1 0',b'1 0 1 password 1 0\n',b'1 0 1 edit 1 0 private\n',
                     b'1 0 2147483648 edit 1 0\n',b'1 0 1 checkbox 1 1\n',b'1 1 1 list 1 0\n',
                     b'1 0 1 label 0 0\n2 1 2 edit 1 0\n',b'1 0 1 group 1 0\n2 0 2 list 1 0\n3 1 3 edit 1 0\n',
                     b''.join(f'{i} {i-1} 0 edit 1 0\n'.encode() for i in range(1,10))):
            with self.subTest(rows=rows),self.assertRaises(Denied):
                decode(b'VHC1\n'+rows)
