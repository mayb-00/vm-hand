import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock
from zipfile import ZipFile

from vmhand.after import check,prepare
from vmhand.policy import Denied


class AfterTests(TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(TemporaryDirectory())).resolve()
        self.e=e=Mock();e.policy.state=self.root;e.policy.target.return_value.name='lab'
        self.results={}
        e.experiment_report.side_effect=lambda vm,key:self.results[key]
        e.form_result.return_value=dict(marker_sha256='a'*64,review_required=False)
        self.add('original01',{'form.tsv':b'x\tText\tGo\tResult\tIdle\tVMHand-Lab-Test\n','Target.exe':b'example'})
        self.results['original01']['recovery']['status']='cold_verified'
        _,spec,expected=prepare(e,'lab','original01')
        self.add('recheck01',{'follow.tsv':spec})
        self.results['recheck01']['experiment']['report_sha256']=expected
        e.paths.side_effect=lambda vm,key:(self.root/(vm+'.'+key+'.jsonl'),None)
        self.sequence=[]
        for index,name in enumerate(('original01-return.recovery','original01.finish','recheck01.input.zip',
                                     'recheck01-boot.jsonl','recheck01-seat.jsonl','recheck01-logon.jsonl',
                                     'recheck01-signin.display','recheck01-run.jsonl')):
            path=self.root/('lab.'+name)
            if not path.exists():path.write_bytes(b'fixture')
            self.sequence.append(path)
            os.utime(path,(1700000000+index,)*2)

    def test_reject_stale_equal_or_inverted_probe_evidence(self):
        for index,path in enumerate(self.sequence[1:],1):
            for delta in (1,2):
                os.utime(path,(1700000000+index-delta,)*2)
                with self.assertRaisesRegex(Denied,'probe_order_unverified'):
                    check(self.e,'lab','original01','recheck01')
            os.utime(path,(1700000000+index,)*2)
        self.sequence[0].unlink()
        with self.assertRaises(Denied):check(self.e,'lab','original01','recheck01')
        self.e.apply.assert_not_called()

    def add(self,key,files):
        archive=self.root/('lab.'+key+'.input.zip')
        with ZipFile(archive,'x') as bundle:
            for name,content in files.items():bundle.writestr(name,content)
            bundle.writestr('Experiment.exe',b'fixture')
        self.results[key]=dict(review_required=False,console_login=dict(status='observed_transition'),
            recovery=dict(status='not_recorded'),summary_sha256=hashlib.sha256(key.encode()).hexdigest(),
            archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),validation='expected_sha256',
            experiment=dict(report_sha256='0'*64))

    def test_no_post_restore_claim_for_unapproved_dynamic_output(self):
        self.results['original01']['validation']='windows-uia-v1'
        with self.assertRaisesRegex(Denied,'cold_recovery_required'):
            prepare(self.e,'lab','original01')

    def test_extended_form_preserves_exact_watch_name(self):
        self.add('cohort01',{'form.tsv':b'x\tText\tGo\tResult\tIdle\tVMHand-Lab-Test\tjob\n','Target.exe':b'example'})
        self.results['cohort01']['recovery']['status']='cold_verified'
        with self.assertRaisesRegex(Denied,'invalid_probe_package'):prepare(self.e,'lab','cohort01')
        self.e.form_result.return_value['process_cohort']=dict(pattern='delayed-helper')
        _,spec,_=prepare(self.e,'lab','cohort01')
        self.assertTrue(spec.endswith(b'\tVMHand-Lab-Test\n'))

    def test_order_changes_between_reads(self):
        from unittest.mock import patch
        from vmhand.after import chronology
        order=chronology(self.e,'lab','original01','recheck01')
        with patch('vmhand.after.chronology',side_effect=[order,order[:-1]+[(1,2,3,order[-1][-1]+1)]]):
            with self.assertRaisesRegex(Denied,'ledger_changed'):
                check(self.e,'lab','original01','recheck01')

    def test_scoped_not_disk_restore(self):
        result=check(self.e,'lab','original01','recheck01')
        self.assertEqual(result['watched_folder'],'absent')
        self.assertEqual(result['other_changes'],'not_tested')
        self.assertFalse(result['dispatched'])
        self.e.apply.assert_not_called()
        self.e.inspect.assert_not_called()

    def test_wrong_probe_unrestored_or_unconfirmed(self):
        with self.assertRaises(Denied):check(self.e,'lab','original01','original01')
        self.add('unrelated01',{'follow.tsv':b'another folder'})
        self.results['unrelated01']['experiment']=self.results['recheck01']['experiment']
        with self.assertRaisesRegex(Denied,'wrong_probe'):check(self.e,'lab','original01','unrelated01')
        self.results['recheck01']['review_required']=True
        with self.assertRaisesRegex(Denied,'probe_unverified'):check(self.e,'lab','original01','recheck01')
        self.results['original01']['recovery']['status']='not_recorded'
        with self.assertRaisesRegex(Denied,'cold_recovery_required'):prepare(self.e,'lab','original01')
