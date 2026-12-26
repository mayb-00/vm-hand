"""Trusted operator input only. VM paths and executables never come from tool calls."""
from dataclasses import dataclass
from hashlib import file_digest, sha256
import os
from pathlib import Path
import re
import tomllib

NAME = re.compile(r'[a-z][a-z0-9_-]{0,31}')
TOKEN = re.compile(r'[a-z][a-z0-9_-]{7,47}')
WORKSPACE_ACTIONS = ('workspace_push', 'workspace_pull', 'workspace_clear', 'workspace_run', 'workspace_batch')
BROKER_ACTIONS = ('tools_batch_form', 'tools_session', 'tools_inventory', 'tools_trial', 'tools_window', 'tools_transfer', 'tools_form', *WORKSPACE_ACTIONS)
ACTIONS = ('start', 'desktop_open', 'desktop_start', 'desktop_resume', 'resume', 'shutdown', 'desktop_shutdown', 'suspend', 'checkpoint', 'cancel_sysprep', 'file_trial', 'file_sample', *BROKER_ACTIONS, 'link_up', 'link_down')


class Denied(Exception):
    """Only fixed reason codes, never include native diagnostics."""


def require(condition, code='invalid_policy'):
    if not condition:
        raise Denied(code)


def checked_path(value, directory=False):
    require(isinstance(value, str) and value and not value.startswith(('\\\\', '//')))
    path = Path(value)
    require(path.is_absolute() and '..' not in path.parts and ':' not in str(path)[len(path.drive):])
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        require(not item.is_symlink() and not getattr(info, 'st_file_attributes', 0) & 1024, 'redirected_path')
    require(path.is_dir() if directory else path.is_file())
    return path


def digest(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


@dataclass(frozen=True)
class Broker:
    helper: Path
    vault: Path
    helper_hash: str
    vix_hash: str
    baseline: int
    ticket: bool = False
    workspace: str | None = None
    workspace_hash: str | None = None


@dataclass(frozen=True)
class Target:
    name: str
    vmx: Path
    actions: tuple[str, ...]
    min_free_mib: int
    gui_start: bool
    pipe: str | None = None
    broker: Broker | None = None
    sample: tuple[Path, str] | None = None
    experiment: str | None = None
    dedicated_4g: bool = False


def desktop_floor(target):
    if getattr(target,'dedicated_4g',False) is True:
        require(target.min_free_mib==7680 and target.pipe and not set(target.actions).intersection(('start','resume','desktop_resume')), 'invalid_lab_floor')
        return 7680
    return max(8192,target.min_free_mib)


@dataclass(frozen=True)
class Policy:
    root: Path
    hashes: dict[str, str]
    state: Path
    targets: dict[str, Target]
    source: Path
    fingerprint: str

    def current(self):
        require(digest(checked_path(str(self.source))) == self.fingerprint, 'policy_changed')

    def binary(self, key):
        require(key in ('vmrun', 'vmware'))
        exe = checked_path(str(self.root / (key + '.exe')))
        require(digest(exe) == self.hashes[key], 'binary_changed')
        return exe

    def target(self, name):
        require(isinstance(name, str) and name in self.targets, 'unknown_vm')
        target = self.targets[name]
        checked_path(str(target.vmx))
        return target


def load(path):
    path = checked_path(str(path))
    require(path.stat().st_size <= 65536)
    with path.open('rb') as stream:
        data = stream.read(65537)
    require(len(data) <= 65536)
    identity = sha256(data).hexdigest()
    raw = tomllib.loads(data.decode('utf-8-sig'))
    require(identity == digest(path), 'policy_changed')
    return _validated(path, identity, raw)


def _validated(path, identity, raw):
    require(set(raw) == {'workstation', 'hashes', 'state', 'vm'})
    root = checked_path(raw['workstation'], True)
    state = checked_path(raw['state'], True)
    require(state != root and not state.is_relative_to(root))
    hashes = raw['hashes']
    require(isinstance(hashes, dict) and set(hashes) in ({'vmrun', 'vmware'}, {'vmrun', 'vmware', 'vmx'}))
    require(all(isinstance(h, str) and re.fullmatch('[0-9a-f]{64}', h) for h in hashes.values()))
    require(isinstance(raw['vm'], dict) and 1 <= len(raw['vm']) <= 16)
    targets = {}
    for name, spec in raw['vm'].items():
        require(NAME.fullmatch(name) and isinstance(spec, dict))
        require(not re.fullmatch('con|prn|aux|nul|com[0-9]|lpt[0-9]', name))
        require('vmx' in spec and set(spec) <= {'vmx', 'actions', 'min_free_mib', 'gui_start', 'pipe', 'broker', 'sample', 'experiment', 'dedicated_4g'})
        vmx = checked_path(spec['vmx'])
        require(vmx.suffix.lower() == '.vmx' and vmx.parent != state and not state.is_relative_to(vmx.parent))
        require(all(not os.path.samefile(vmx, t.vmx) and vmx.parent != t.vmx.parent for t in targets.values()))
        acts = spec.get('actions', [])
        require(isinstance(acts, list) and all(a in ACTIONS for a in acts) and len(set(acts)) == len(acts))
        floor = spec.get('min_free_mib', 8192)
        gui = spec.get('gui_start', False)
        require(type(floor) is int and 1024 <= floor <= 1048576 and type(gui) is bool)
        pipe = spec.get('pipe')
        if pipe is not None:
            require(isinstance(pipe, str) and re.fullmatch('[0-9a-f]{32}', pipe) and 'vmx' in hashes)
            require(all(t.pipe != pipe for t in targets.values()))
        require(not {'cancel_sysprep', 'file_trial', 'file_sample', 'desktop_shutdown', 'desktop_open', 'desktop_start', 'desktop_resume', 'link_up', 'link_down'}.intersection(acts) or pipe is not None)
        broker = None
        require(('broker' in spec) == bool(set(BROKER_ACTIONS).intersection(acts)))
        require('tools_window' not in acts or pipe is not None)
        if 'broker' in spec:
            b = spec['broker']
            required = {'helper', 'vault', 'helper_hash', 'vix_hash', 'baseline'}
            require(isinstance(b, dict))
            if set(WORKSPACE_ACTIONS).intersection(acts):
                require(not {'workspace_run', 'workspace_batch'}.issubset(acts), 'ambiguous_execution_mode')
                required.update(('workspace', 'workspace_hash'))
                key, sha = b.get('workspace'), b.get('workspace_hash')
                require(b.get('ticket') is True and isinstance(key, str) and TOKEN.fullmatch(key) and
                        len(key) <= 40 and isinstance(sha, str) and re.fullmatch('[a-f0-9]{64}', sha))
            require(set(b) - {'ticket'} == required)
            require(type(b.get('ticket', False)) is bool)
            require('tools_batch_form' not in acts or b.get('ticket') is True, 'batch_requires_ticket')
            require('tools_session' not in acts or b.get('ticket') is True, 'session_requires_ticket')
            require('tools_inventory' not in acts or b.get('ticket') is True, 'inventory_requires_ticket')
            helper = checked_path(b['helper'])
            vault = checked_path(b['vault'], True)
            require(helper.name == 'VMHand.Local.exe' and type(b['baseline']) is int and b['baseline'] > 0)
            require(all(isinstance(b[k], str) and re.fullmatch('[0-9a-f]{64}', b[k]) for k in ('helper_hash', 'vix_hash')))
            require(all(not vault.is_relative_to(d) and not d.is_relative_to(vault)
                        for d in (root, vmx.parent, state, helper.parent)))
            require(not helper.is_relative_to(vmx.parent) and not helper.is_relative_to(state))
            broker = Broker(helper, vault, b['helper_hash'], b['vix_hash'], b['baseline'], b.get('ticket', False),
                            b.get('workspace'), b.get('workspace_hash'))
        sample = None
        require(('sample' in spec) == ('file_sample' in acts))
        if 'sample' in spec:
            item = spec['sample']
            require(isinstance(item, dict) and set(item) == {'path', 'sha256'} and
                    isinstance(item['sha256'], str) and re.fullmatch('[a-f0-9]{64}', item['sha256']))
            source = checked_path(item['path'])
            require(source.name == 'VMHAND-SAMPLE.bin' and source.stat().st_nlink == 1)
            sample = source, item['sha256']
        experiment = spec.get('experiment')
        if experiment is not None:
            require(not acts and isinstance(experiment, str) and TOKEN.fullmatch(experiment) and len(experiment) <= 40,
                    'invalid_experiment_policy')
        lab = spec.get('dedicated_4g',False)
        require(type(lab) is bool and (not lab or len(raw['vm'])==1),'invalid_lab_floor')
        targets[name] = Target(name, vmx, tuple(acts), floor, gui, pipe, broker, sample, experiment,lab)
        desktop_floor(targets[name])
    excluded = [root, state, *(target.vmx.parent for target in targets.values())]
    for target in targets.values():
        if target.broker:
            excluded.extend((target.broker.vault, target.broker.helper.parent))
    for target in targets.values():
        if target.sample:
            require(not any(target.sample[0].is_relative_to(directory) for directory in excluded))
    return Policy(root, hashes, state, targets, path, identity)
