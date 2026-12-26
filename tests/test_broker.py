import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from unittest import TestCase
from unittest.mock import patch

from vmhand.engine import Engine
from vmhand.policy import Denied, digest, load


class BrokerTest(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        for sub in ['guest', 'vault', 'provider', 'bin', 'ledger']:
            (root/sub).mkdir()
        self.app = root/'bin/VMHand.Local.exe'
        self.dll = root/'provider/vix.dll'
        vmx = root/'guest/test.vmx'
        for item in self.app, self.dll, vmx:
            item.write_bytes(item.name.encode('ascii'))
        base = root.as_posix()
        self.cfg = root/'operator.toml'
        self.text = f'''workstation = "{base}/provider"
state = "{base}/ledger"
[hashes]
vmrun = "{'a'*64}"
vmware = "{'b'*64}"
[vm.test]
vmx = "{vmx.as_posix()}"
actions = ["tools_trial"]
[vm.test.broker]
helper = "{self.app.as_posix()}"
vault = "{base}/vault"
helper_hash = "{digest(self.app)}"
vix_hash = "{digest(self.dll)}"
baseline = 2
'''
        self.cfg.write_text(self.text, encoding='utf8')
        self.engine = Engine(load(self.cfg))
        runner = self.engine.backend
        self.enterContext(patch.object(runner, 'vmrun', return_value=f'Total running VMs: 1\n{vmx}\n'.encode()))
        self.enterContext(patch.object(runner, 'status', return_value={'power':'running'}))
        self.enterContext(patch('vmhand.broker.verify_publisher'))
        self.base = self.enterContext(patch('vmhand.broker.baseline.review', return_value={'current':True, 'status':'metadata_matched'}))
        self.process = self.enterContext(patch('vmhand.broker.subprocess.Popen'))

    def call(self):
        return self.engine.call('apply', vm='test', action='tools_trial', request_id='trialabc')

    def test_fixed_invocation_and_receipt(self):
        self.process.return_value.wait.return_value = 117
        self.assertEqual(self.engine.plan('test','tools_trial')['expect'], 'interactive_trial_verified')
        self.process.assert_not_called()
        self.assertEqual(self.call()['stage'], 'verified')
        self.assertTrue(self.call()['prior'])
        self.process.assert_called_once()
        args = self.process.call_args.args[0]
        self.assertEqual((args[0],args[1],args[4]), (self.app,'guest-trial',self.dll))
        self.assertFalse(self.process.call_args.kwargs['shell'])
        self.assertNotIn('vault', str(self.call()))

    def test_timeout_never_dispatches_twice(self):
        self.process.return_value.wait.side_effect = subprocess.TimeoutExpired('fixture', 1)
        self.assertEqual(self.call()['reason'], 'operator_pending')
        self.assertTrue(self.call()['held'])
        self.process.assert_called_once()
        self.process.return_value.kill.assert_not_called()

    def test_refused_token_is_not_success(self):
        self.process.return_value.wait.return_value = 81
        self.assertEqual(self.call()['reason'], 'ordinary_token_required')
        self.assertEqual(self.call()['stage'], 'unconfirmed')
        self.process.assert_called_once()

    def test_requires_pinned_artifacts_and_current_baseline(self):
        self.base.return_value['current'] = False
        self.assertEqual(self.call()['reason'], 'baseline_changed')
        self.app.write_bytes(b'replaced')
        self.assertEqual(self.call()['reason'], 'binary_changed')
        self.process.assert_not_called()

    def test_window_separate_grant_and_joint_verification(self):
        text = self.text.replace('actions = ["tools_trial"]', 'pipe = "'+'a'*32+'"\nactions = ["tools_window"]')
        text = text.replace('[hashes]', '[hashes]\nvmx = "'+'b'*64+'"')
        self.cfg.write_text(text, encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.assertEqual(self.call()['reason'], 'not_allowed')
        self.process.return_value.wait.return_value = 117
        summary = dict(status='window_covered', polls=870, host_min_mib=4111, host_max_gap_ms=1300,
                       host_span_ms=900500, guest_span_ms=900510, changes=[],
                       last=dict(session_ms=905000, samples=1700, max_gap_ms=701,
                                 network_available='yes', console_default_input='yes', internet='not_tested'))
        with patch.object(self.engine.backend, 'guest_transport'), \
                patch.object(self.engine.backend, 'status', return_value={'power':'running', 'host_available_mib':4096}), \
                patch('vmhand.broker.observe_window', return_value=summary) as observe:
            result = self.engine.call('apply', vm='test', action='tools_window', request_id='windowabc')
            self.assertEqual(result['stage'], 'verified')
            self.assertEqual(result['window']['status'], 'window_covered')
            self.assertEqual(self.process.call_args.args[0][1], 'guest-window')
            reader = Engine(load(self.cfg))
            self.assertEqual(reader.receipt('test','windowabc')['window'], summary)
            self.assertEqual(reader.apply('test','tools_window','windowabc')['window'], summary)
            self.process.assert_called_once()
            file, _ = reader.paths('test','windowabc')
            rows = file.read_bytes().splitlines(keepends=True)
            terminal = json.loads(rows[-1])
            for damaged in (dict(stage='verified'), dict(terminal, window=dict(summary, host_min_mib=4100)),
                            dict(terminal, window=dict(summary, secret='never-return'))):
                file.write_bytes(b''.join(rows[:2]) + json.dumps(damaged).encode() + b'\n')
                check = reader.call('receipt',vm='test',request_id='windowabc')
                self.assertFalse(check['ok'])
                self.assertNotIn('never-return', str(check))
            observe.return_value = None
            denied = self.engine.call('apply', vm='test', action='tools_window', request_id='windowxyz')
            self.assertEqual(denied['reason'], 'window_not_verified')
            self.assertTrue(denied['held'])

    def test_operator_only_permit_cannot_be_reissued(self):
        self.cfg.write_text(self.text+'ticket=true\n', encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        issue = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/issue.py'))['issue']
        vault = self.engine.policy.target('test').broker.vault
        permit = vault/'permit-trialabc'
        with patch.dict(issue.__globals__, verify_publisher=lambda _: None):
            issue(self.engine, 'test', 'tools_trial', 'trialabc')
            fields = permit.read_bytes().decode('utf8').split('\n')
            self.assertEqual(fields[:3], ['VH-ONCE-1', 'trialabc', 'guest-trial'])
            self.assertEqual(fields[5:7], [digest(self.app),digest(self.dll)])
            self.assertEqual(len(fields), 9)
            with self.assertRaises(Denied):
                issue(self.engine, 'test', 'tools_trial', 'trialabc')
            permit.rename(vault/'permit-trialabc.spent')
            with self.assertRaises(Denied):
                issue(self.engine, 'test', 'tools_trial', 'trialabc')
            self.assertFalse(permit.exists())
            self.process.assert_not_called()
        self.assertEqual(self.engine.call('issue')['reason'], 'unknown_tool')

    def prepare_workspace(self, program=False):
        from vmhand import workspace
        folder = self.cfg.parent/'input'
        (folder/'code').mkdir(parents=True)
        (folder/'code'/'sample.txt').write_bytes(b'private fixture data')
        (folder/'input.bin').write_bytes(bytes(range(256))*600)
        if program:
            (folder/'Experiment.exe').write_bytes(b'fixture only, not executable')
        info = workspace.stage(self.engine, 'test', 'project01', folder)
        self.assertEqual(info['files'], 3 if program else 2)
        with self.assertRaisesRegex(Denied, 'workspace_conflict'):
            workspace.stage(self.engine, 'test', 'project01', folder)
        text = self.text.replace('"tools_trial"','"workspace_push","workspace_pull","workspace_clear"')
        if program:
            text = text.replace('"workspace_clear"', '"workspace_clear","workspace_run"')
        text += 'ticket=true\nworkspace="project01"\nworkspace_hash="'+info['sha256']+'"\n'
        self.cfg.write_text(text, encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.archive = None

    def workspace_action(self, step, corrupt=False):
        from vmhand import workspace
        action = 'workspace_'+step
        token = 'project01-'+step
        issue = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/issue.py'))['issue']
        with patch.dict(issue.__globals__, verify_publisher=lambda _: None):
            issue(self.engine,'test',action,token)
        def execute(args,**kwargs):
            self.assertEqual(args[-1],token)
            interactive = 'workspace_run' in self.engine.policy.target('test').actions
            prefix = 'desktop-' if interactive and step != 'run' else 'workspace-'
            self.assertTrue(args[1].startswith(prefix+step+':project01:'))
            ticket = self.engine.policy.target('test').broker.vault/('permit-'+token)
            self.assertEqual(ticket.read_text().splitlines()[2],args[1])
            ticket.rename(ticket.with_suffix('.spent'))
            if step=='push':
                self.archive=kwargs['stdin'].read()
            elif step=='pull':
                kwargs['stdout'].write(self.archive+(b'!' if corrupt else b''))
                kwargs['stdout'].flush()
            elif step=='run':
                kwargs['stdout'].write(b'local-only report')
                kwargs['stdout'].flush()
            self.process.return_value.wait.return_value=55 if step=='run' else 51+workspace.STEPS.index(action)
            return self.process.return_value
        self.process.side_effect=execute
        return self.engine.call('apply', vm='test', action=action, request_id=token)

    def test_workspace_persistent_archive_and_recovery(self):
        self.prepare_workspace()
        self.assertFalse(self.engine.call('plan', vm='test',action='workspace_pull')['ok'])
        wrong = self.engine.call('apply',vm='test',action='workspace_push',request_id='foreign01-push')
        self.assertEqual(wrong['reason'],'workspace_request_mismatch')
        self.process.assert_not_called()
        for step in ('push','pull','clear'):
            result = self.workspace_action(step)
            self.assertTrue(result['ok'], result)
            self.assertNotIn('sample.txt', str(result))
        self.assertEqual(self.process.call_count,3)
        self.assertEqual(self.engine.guide('test','workspace_clear')['next_call']['tool'],'receipt')
        self.cfg.write_text(self.text,encoding='utf8')
        reader = Engine(load(self.cfg))
        result = reader.job_result('test','project01-pull')
        self.assertEqual(result['archive_bytes'],len(self.archive))
        self.assertEqual(result['files'],2)
        self.assertEqual(reader.guide('test','recover','project01-pull')['next_call']['tool'],'job_result')

    def test_run_and_collect_validates_report_before_cleanup(self):
        self.prepare_workspace(program=True)
        self.assertTrue(self.workspace_action('push')['ok'])
        self.assertFalse(self.engine.call('plan',vm='test',action='workspace_run')['ok'])
        self.assertTrue(self.workspace_action('pull')['ok'])
        self.assertTrue(self.workspace_action('run')['ok'])
        result = Engine(load(self.cfg)).job_result('test','project01-run')
        self.assertEqual(result['exit_code'],0)
        self.assertNotIn('local-only',str(result))
        from vmhand import workspace
        policy=self.engine.policy
        local,_=workspace.report(policy,policy.target('test'),'project01')
        self.assertNotIn('exit_code',local)
        output = self.engine.policy.state/'test.project01.report'
        evidence = output.read_bytes()
        output.write_bytes(b'changed')
        self.assertEqual(self.engine.call('plan',vm='test',action='workspace_clear')['reason'],'report_mismatch')
        output.write_bytes(evidence)
        self.assertTrue(self.workspace_action('clear')['ok'])
        self.assertTrue(self.engine.call('job_result',vm='test',request_id='project01-run')['verified'])
        self.assertEqual(self.process.call_count,4)

    def project_fixture(self, desktop, batch=False):
        import io
        self.prepare_workspace(program=True)
        text = self.cfg.read_text(encoding='utf8').replace('["workspace_push"', '["tools_inventory","workspace_push"')
        if batch:
            text = text.replace('workspace_run', 'workspace_batch')
        self.cfg.write_text(text, encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.engine.backend.status.return_value = dict(power='running',host_available_mib=4500)
        root = Path(__file__).resolve().parents[1]/'operator'
        project = runpy.run_path(str(root/'project.py'))['Project'](self.engine,'test')
        issue = runpy.run_path(str(root/'issue.py'))['issue']
        self.enterContext(patch.dict(issue.__globals__, verify_publisher=lambda _: None))
        def execute(args,**kwargs):
            ticket = project.cfg.vault/('permit-'+args[-1])
            ticket.rename(ticket.with_suffix('.spent'))
            verb = args[1].split(':')[0]
            if verb.endswith(('-push','-pull','-clear')):
                self.assertTrue(verb.startswith('workspace-' if batch else 'desktop-'))
                verb = verb.replace('desktop-', 'workspace-')
            if verb=='guest-inventory':
                self.process.return_value.stdout=io.BytesIO(b'VHI1 2 4096 80 1 0 1 0 1\n' if desktop else b'VHI1 2 4096 80 0 1 1 0 0\n')
            if verb=='workspace-push':
                self.archive=kwargs['stdin'].read()
            if verb in ('workspace-pull','workspace-run','workspace-batch'):
                kwargs['stdout'].write(self.archive if verb=='workspace-pull' else b'published')
                kwargs['stdout'].flush()
            self.process.return_value.wait.return_value={'guest-inventory':54,'workspace-push':51,
                'workspace-pull':52,'workspace-run':55,'workspace-batch':56,'workspace-clear':53}[verb]
            return self.process.return_value
        self.process.side_effect=execute
        return project,issue

    def test_approved_project_runs_once(self):
        project,issue=self.project_fixture(True)
        self.assertFalse(project.preview()['dispatched'])
        with self.assertRaisesRegex(Denied,'approval_mismatch'):
            project.run('0'*64,issue)
        self.process.assert_not_called()
        result=project.run(project.cfg.workspace_hash,issue)
        self.assertEqual(result['audit']['verified'],5)
        self.assertEqual(result['report']['report_bytes'],9)
        with self.assertRaisesRegex(Denied,'project_already_reserved'):
            project.run(project.cfg.workspace_hash,issue)
        self.assertEqual(self.process.call_count,5)

    def test_explicit_batch_has_distinct_approval_and_proof(self):
        from vmhand import workspace
        project, issue = self.project_fixture(False, batch=True)
        result = project.run(project.cfg.workspace_hash, issue)
        self.assertEqual(result['report']['request_id'], 'project01-batch')
        self.assertEqual(result['audit']['verified'], 5)
        self.assertEqual(self.process.call_count, 5)
        with self.assertRaisesRegex(Denied, 'report_mismatch'):
            workspace.report(self.engine.policy, project.target, project.key, action='workspace_run')
        text = self.cfg.read_text(encoding='utf8').replace('"workspace_batch"', '"workspace_run","workspace_batch"')
        self.cfg.write_text(text, encoding='utf8')
        with self.assertRaisesRegex(Denied, 'ambiguous_execution_mode'):
            load(self.cfg)

    def test_login_screen_stops_before_upload(self):
        project,issue=self.project_fixture(False)
        with self.assertRaisesRegex(Denied,'interactive_session_not_observed'):
            project.run(project.cfg.workspace_hash,issue)
        self.process.assert_called_once()
        self.assertFalse((self.engine.policy.state/'test.project01-push.jsonl').exists())

    def test_corrupted_pull_blocks_deletion(self):
        self.prepare_workspace()
        self.assertTrue(self.workspace_action('push')['ok'])
        result = self.workspace_action('pull',corrupt=True)
        self.assertTrue(result['held'])
        self.assertEqual(result['reason'],'workspace_mismatch')
        self.assertFalse(self.engine.call('plan',vm='test',action='workspace_clear')['ok'])
        self.assertEqual(self.process.call_count,2)

    def test_inventory_projection_and_offline_recovery(self):
        import io
        from vmhand.inventory import parse
        data = b'VHI1 2 4096 105 1 0 2 0 1\n'
        for wrong in (data+b'private', data.replace(b'105',b'3'), data.replace(b'4096',b'0'), b''):
            with self.assertRaises(Denied):
                parse(wrong)
        self.cfg.write_text(self.text.replace('tools_trial','tools_inventory')+'ticket=true\n',encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.process.return_value.stdout = io.BytesIO(data)
        self.process.return_value.wait.return_value = 54
        result = self.engine.call('apply',vm='test',action='tools_inventory',request_id='counts01')
        self.assertEqual(result['inventory'],parse(data))
        self.assertEqual(self.process.call_args.args[0][1], 'guest-inventory')
        self.cfg.write_text(self.text,encoding='utf8')
        fresh = Engine(load(self.cfg))
        self.assertEqual(fresh.receipt('test','counts01')['inventory']['processes'],105)
        path, _ = fresh.paths('test','counts01')
        path.write_bytes(path.read_bytes().replace(b'105',b'150'))
        self.assertFalse(fresh.call('receipt',vm='test',request_id='counts01')['ok'])
        self.process.assert_called_once()

    def test_session_probe_is_not_a_logon(self):
        from vmhand.inventory import session, validate_session
        for code in (0, 81, 117, 118, 119, 128, 123.0):
            with self.assertRaises(Denied):
                session(code)
        for code in range(120, 128):
            self.assertEqual(validate_session(session(code)), session(code))
        with self.assertRaises(Denied):
            validate_session(dict(session(123), owner='private'))
        cfg = self.text.replace('tools_trial', 'tools_session')
        self.cfg.write_text(cfg, encoding='utf8')
        with self.assertRaisesRegex(Denied,'session_requires_ticket'):
            load(self.cfg)
        self.cfg.write_text(cfg+'ticket=true\n', encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.process.return_value.wait.return_value = 126
        result = self.engine.call('apply', vm='test', action='tools_session', request_id='session01')
        self.assertEqual(result['session'], dict(console='locked', tools_token='admin_enabled'))
        self.assertEqual(self.process.call_args.args[0][1], 'guest-session')
        self.cfg.write_text(self.text, encoding='utf8')
        fresh = Engine(load(self.cfg))
        self.assertEqual(fresh.receipt('test', 'session01')['session'], session(126))
        path, _ = fresh.paths('test', 'session01')
        path.write_bytes(path.read_bytes().replace(b'locked', b'unlocked'))
        self.assertFalse(fresh.call('receipt', vm='test', request_id='session01')['ok'])
        self.process.assert_called_once()

    def test_batch_form_is_distinct_from_desktop_form(self):
        cfg = self.text.replace('tools_trial', 'tools_batch_form')
        self.cfg.write_text(cfg, encoding='utf8')
        with self.assertRaisesRegex(Denied, 'batch_requires_ticket'):
            load(self.cfg)
        self.cfg.write_text(cfg+'ticket=true\n', encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.process.return_value.wait.return_value = 128
        result = self.engine.call('apply', vm='test', action='tools_batch_form', request_id='limited01')
        self.assertEqual(result['stage'], 'verified')
        self.assertEqual(self.process.call_args.args[0][1], 'guest-batch-test')
        self.process.return_value.wait.return_value = 118
        self.assertFalse(self.engine.call('apply', vm='test', action='tools_batch_form', request_id='limited02')['ok'])

    def test_batch_refusal_survives_disconnect_and_cannot_be_rewritten(self):
        cfg = self.text.replace('tools_trial', 'tools_batch_form')+'ticket=true\n'
        self.cfg.write_text(cfg, encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.process.return_value.wait.return_value = 93
        result = self.engine.call('apply', vm='test', action='tools_batch_form', request_id='refused01')
        self.assertFalse(result['ok'])
        self.assertEqual(result['failure'], 'batch_check_93')
        self.assertTrue(result['held'])
        self.cfg.write_text(self.text, encoding='utf8')
        reader = Engine(load(self.cfg))
        self.assertEqual(reader.receipt('test','refused01')['failure'], 'batch_check_93')
        journal, _ = reader.paths('test', 'refused01')
        journal.write_bytes(journal.read_bytes().replace(b'batch_check_93', b'batch_check_92'))
        self.assertFalse(reader.call('receipt', vm='test', request_id='refused01')['ok'])
        self.process.assert_called_once()

    def test_private_form_rejects_generic_trial_success(self):
        cfg = self.text.replace('tools_trial', 'tools_form')
        self.cfg.write_text(cfg+'ticket=true\n', encoding='utf8')
        ticketed = Engine(load(self.cfg), self.engine.backend)
        self.assertEqual(ticketed.guide('test','tools_form')['prerequisite'], 'interactive_desktop_and_operator_ticket')
        issue = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/issue.py'))['issue']
        self.assertEqual(issue.__globals__['VERBS']['tools_form'], 'guest-form')
        self.cfg.write_text(cfg, encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.assertEqual(self.engine.plan('test','tools_form')['expect'], 'private_form_verified')
        self.assertEqual(self.call()['reason'], 'not_allowed')
        self.process.return_value.wait.return_value = 118
        result = self.engine.call('apply',vm='test',action='tools_form',request_id='uicheck01')
        self.assertEqual(result['stage'], 'verified')
        self.assertEqual(self.process.call_args.args[0][1], 'guest-form')
        self.process.return_value.wait.return_value = 117
        result = self.engine.call('apply',vm='test',action='tools_form',request_id='uicheck02')
        self.assertEqual(result['stage'], 'unconfirmed')
        self.assertTrue(result['held'])

    def test_noninteractive_transfer_has_a_separate_postcondition(self):
        self.cfg.write_text(self.text.replace('tools_trial','tools_transfer')+'ticket=true\n',encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.assertEqual(self.call()['reason'],'not_allowed')
        guide = self.engine.guide('test','tools_transfer')
        self.assertEqual(guide['prerequisite'],'tools_and_operator_ticket')
        self.process.return_value.wait.return_value = 31
        result = self.engine.call('apply',vm='test',action='tools_transfer',request_id='transfer01')
        self.assertEqual(result['stage'],'verified')
        self.assertEqual(self.process.call_args.args[0][1], 'guest-transfer')
        self.process.return_value.wait.return_value = 117
        result = self.engine.call('apply',vm='test',action='tools_transfer',request_id='transfer02')
        self.assertEqual(result['stage'],'unconfirmed')
        self.assertEqual(result['reason'],'trial_not_verified')

    def test_ticket_mode_passes_only_the_bound_request_id(self):
        self.cfg.write_text(self.text+'ticket=true\n', encoding='utf8')
        self.engine.policy = self.engine.backend.policy = load(self.cfg)
        self.process.return_value.wait.return_value = 117
        self.assertEqual(self.call()['stage'], 'verified')
        args = self.process.call_args.args[0]
        self.assertEqual(len(args), 7)
        self.assertEqual(args[-1], 'trialabc')
        self.assertTrue(self.call()['prior'])
        self.process.assert_called_once()

    def test_closed_schema(self):
        for text in [self.text.replace('"tools_trial"',''), self.text.split('[vm.test.broker]')[0],
                     self.text+'ticket=1\n', self.text+'program="other"\n', self.text.replace('/vault"','/ledger"')]:
            self.cfg.write_text(text, encoding='utf8')
            with self.assertRaises(Denied):
                load(self.cfg)
