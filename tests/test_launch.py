import runpy
from pathlib import Path
from unittest import TestCase

from test_vmhand import fixture
from vmhand import workspace
from vmhand.engine import Engine
from vmhand.policy import Denied, load

scoped = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/launch.py'))['scoped']


class LaunchTests(TestCase):
    def setUp(self):
        config = self.config = self.enterContext(fixture(False))
        root = config.parent
        config.write_text(config.read_text(encoding='utf8').replace('[hashes]', '[hashes]\nvmx="'+'a'*64+'"')+
                          'pipe="'+'a'*32+'"\nexperiment="project01"\n', encoding='utf8')
        for name in ('helper','vault','input'):
            (root/name).mkdir()
        (root/'helper/VMHand.Local.exe').touch()
        (root/'input/Experiment.exe').write_bytes(b'fixture')
        staged = workspace.stage(Engine(load(config)), 'lab', 'project01', root/'input')
        self.approved = staged['sha256']
        self.assertEqual(staged['requests'][2],'project01-run')
        self.assertEqual(staged['cold_requests'],['project01-'+suffix for suffix in
                         ('boot','before','session','push','pull','batch','after','clear','off')])
        self.profile = root/'profile.toml'
        self.profile.write_text(f'''vm="lab"
baseline=3
helper="{root.as_posix()}/helper/VMHand.Local.exe"
vault="{root.as_posix()}/vault"
helper_hash="{'a'*64}"
vix_hash="{'b'*64}"
''', encoding='utf8')

    def test_two_roles_share_one_file_without_persisting_actions(self):
        before = {p:p.read_bytes() for p in self.config.parent.rglob('*') if p.is_file()}
        policy = scoped(self.config,self.profile,'lab','project01',self.approved)
        self.assertIsNone(policy.target('lab').experiment)
        self.assertTrue(policy.target('lab').broker.ticket)
        self.assertEqual(len(policy.target('lab').actions),8)
        self.assertFalse(load(self.config).target('lab').actions)
        self.assertEqual(before,{p:p.read_bytes() for p in self.config.parent.rglob('*') if p.is_file()})
        self.profile.write_bytes(self.profile.read_bytes()+b'\n')
        with self.assertRaisesRegex(Denied,'profile_changed'):
            policy.current()

    def test_explicit_dedicated_4g_only(self):
        from vmhand import panel
        from vmhand.policy import desktop_floor
        original=self.config.read_text(encoding='utf8')
        self.assertEqual(desktop_floor(load(self.config).target('lab')),8192)
        for extra in ('dedicated_4g=true','dedicated_4g=true\nmin_free_mib=7679','dedicated_4g=1'):
            self.config.write_text(original+extra+'\n',encoding='utf8')
            with self.assertRaises(Denied):load(self.config)
        self.config.write_text(original+'min_free_mib=7680\n',encoding='utf8')
        with self.assertRaises(Denied):scoped(self.config,self.profile,'lab','project01',self.approved)
        self.config.write_text(original+'min_free_mib=7680\ndedicated_4g=true\n',encoding='utf8')
        target=scoped(self.config,self.profile,'lab','project01',self.approved,interactive=True).target('lab')
        self.assertEqual(desktop_floor(target),7680)
        base='serial0.present = "TRUE"\nserial0.fileType = "pipe"\nserial0.fileName = "'+panel.PREFIX+target.pipe+'"\n'
        for mem in ('','memsize="8192"','memsize="4096"\nMemSize="4096"'):
            target.vmx.write_text(base+mem,encoding='ascii')
            with self.assertRaises(Denied):panel.verify_config(target)
        target.vmx.write_text(base+'memsize="4096"',encoding='ascii')
        panel.verify_config(target)
        self.config.write_text(original.replace('actions = []','actions = ["desktop_resume"]').split('experiment=')[0]+'min_free_mib=7680\ndedicated_4g=true\n',encoding='utf8')
        with self.assertRaises(Denied):load(self.config)

    def test_interactive_scope_has_no_batch(self):
        policy = scoped(self.config,self.profile,'lab','project01',self.approved,interactive=True)
        actions = policy.target('lab').actions
        self.assertIn('tools_trial',actions)
        self.assertIn('workspace_run',actions)
        self.assertNotIn('workspace_batch',actions)
        self.assertFalse(load(self.config).target('lab').actions)

    def test_wrong_archive_id_or_additional_grants_denied(self):
        for key, digest in [('project02',self.approved), ('project01','a'*64)]:
            with self.assertRaises(Denied):
                scoped(self.config,self.profile,'lab',key,digest)
        self.profile.write_bytes(self.profile.read_bytes()+b'actions=["start"]\n')
        with self.assertRaisesRegex(Denied,'invalid_profile'):
            scoped(self.config,self.profile,'lab','project01',self.approved)
