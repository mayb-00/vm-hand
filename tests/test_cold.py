from hashlib import sha256
from pathlib import Path
import runpy
from unittest import TestCase
from unittest.mock import Mock

from vmhand.policy import Denied


module = runpy.run_path(str(Path(__file__).resolve().parents[1]/'operator/cold.py'))
Cold = module['Cold']
project = module['project']


def catalog(current=2, parent=1, label='second'):
    return f'''snapshot.numSnapshots = "2"
snapshot.current = "{current}"
snapshot0.uid = "1"
snapshot0.filename = "one.vmsn"
snapshot0.displayName = "first"
snapshot1.uid = "2"
snapshot1.filename = "two.vmsn"
snapshot1.parent = "{parent}"
snapshot1.displayName = "{label}"
'''.encode()


class ColdTests(TestCase):
    def test_native_manifest_binds_labels_parent_and_cursor(self):
        sig, labels, current, tree = project(catalog())
        first, second = [sha256(label).hexdigest() for label in labels]
        text = f'VHS1 {second}\n' + ''.join(sorted([first+' -\n', second+' '+first+'\n']))
        self.assertEqual(sig, sha256(text.encode()).hexdigest())
        self.assertEqual((current, tree), (2, {1:0, 2:1}))
        for data in (catalog(current=1), catalog(parent=0), catalog(label='changed')):
            self.assertNotEqual(project(data)[0], sig)
        for data in (catalog(label='FIRST'),catalog(current=0),catalog(label=''),
                     catalog()+b'snapshot0.displayName = "other"\n'):
            with self.assertRaises(Denied):
                project(data)

    def test_exact_append_only(self):
        vm = Mock(actions=('checkpoint',))
        for child, parent in [(3,2), (4,1)]:
            cold = Mock()
            cold.guard.side_effect = [('original',[b'one',b'two'],2,{1:0,2:1}),
                                      ('updated',[b'one',b'two',b'vmhand-newtrial'],child,{1:0,2:1,child:parent})]
            if parent == 2:
                Cold.dispatch(cold,vm,'checkpoint','newtrial')
            else:
                with self.assertRaises(Denied):
                    Cold.dispatch(cold,vm,'checkpoint','newtrial')
            cold.invoke.assert_called_once_with(vm,'cold-create','newtrial','original')

    def test_cold_start_requires_exclusive_gui_and_resource_policy(self):
        cold = Mock()
        cold.guard.return_value = ('same',)
        cold.vmrun.return_value = b'Total running VMs: 0\n'
        vm = Mock(actions=('start',), gui_start=True, min_free_mib=8192)
        Cold.dispatch(cold, vm, 'start', 'newstart')
        cold.invoke.assert_called_once_with(vm, 'cold-start', 'newstart', 'same')
        cold.wait.assert_called_once_with(vm, 'running', 45)
        for enabled, minimum, count in [(False,8192,0), (True,8191,0), (True,8192,1)]:
            vm.gui_start, vm.min_free_mib = enabled, minimum
            cold.vmrun.return_value = f'Total running VMs: {count}\n'.encode()
            with self.assertRaises(Denied):
                Cold.dispatch(cold, vm, 'start', 'badstart')
        cold.invoke.assert_called_once()

    def test_soft_only_and_readback(self):
        cold = Mock()
        cold.guard.return_value = ('same',)
        vm = Mock(actions=('shutdown',))
        Cold.dispatch(cold, vm, 'shutdown','softtest')
        cold.invoke.assert_called_once_with(vm,'soft-shutdown','softtest','same')
        cold.verify_shutdown.assert_called_once_with(vm)
        for action in ('poweroff','reset','checkpoint'):
            with self.assertRaises(Denied):
                Cold.dispatch(cold,vm,action,'otherreq')
        cold.invoke.assert_called_once()

    def test_shutdown_no_fallback_on_uncertain(self):
        cold = Mock()
        cold.guard.return_value = ('same',)
        cold.invoke.side_effect = Denied('operator_pending')
        with self.assertRaisesRegex(Denied, 'operator_pending'):
            Cold.dispatch(cold, Mock(actions=('shutdown',)), 'shutdown','softtest')
        cold.invoke.assert_called_once()
        cold.verify_shutdown.assert_not_called()
