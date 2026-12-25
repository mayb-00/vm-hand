"""Local-only Workstation cold checkpoint and soft shutdown adapter. No automatic restore."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import tomllib

from vmhand import baseline, catalog, panel, saved
from vmhand.engine import Engine
from vmhand.policy import Denied, TOKEN, checked_path, digest, load, require
from vmhand.setup import verify_publisher
from vmhand.workstation import Workstation, parse_list


def project(raw):
    current, links, _ = catalog.parse(raw)
    fields = {}
    for line in raw.removeprefix(b'\xef\xbb\xbf').splitlines():
        key, _, value = line.partition(b'=')
        key = key.strip().lower()
        if re.fullmatch(rb'snapshot[0-9]+\.(uid|displayname)', key):
            value = value.strip()
            require(key not in fields and len(value) >= 3 and value.startswith(b'"') and value.endswith(b'"'),
                    'invalid_catalog')
            fields[key] = value[1:-1]
    names = {}
    for index in range(len(links)):
        prefix = f'snapshot{index}.'.encode()
        node = catalog.number(fields.pop(prefix+b'uid', b''))
        name = fields.pop(prefix+b'displayname', b'')
        require(0 < len(name) <= 1024 and node in links and node not in names, 'invalid_label')
        names[node] = name
    require(not fields and current in links and len({n.lower() for n in names.values()}) == len(links),
            'ambiguous_catalog')
    keys = {node: hashlib.sha256(name).hexdigest() for node, name in names.items()}
    rows = sorted(f'{keys[node]} {keys.get(parent, "-")}\n' for node, parent in links.items())
    text = f'VHS1 {keys[current]}\n' + ''.join(rows)
    return hashlib.sha256(text.encode('ascii')).hexdigest(), list(names.values()), current, links


class Cold(Workstation):
    def __init__(self, policy, vm, profile):
        super().__init__(policy)
        self.target = policy.target(vm)
        self.profile = checked_path(str(profile))
        require(self.profile.stat().st_size <= 4096, 'profile_size')
        with self.profile.open('rb') as stream:
            data = stream.read(4097)
        require(len(data) <= 4096, 'profile_size')
        self.fingerprint = hashlib.sha256(data).hexdigest()
        cfg = tomllib.loads(data.decode('utf8'))
        require(set(cfg) == {'vm', 'baseline', 'helper', 'helper_hash', 'vault', 'vix_hash'} and cfg['vm'] == vm)
        self.node = cfg['baseline']
        self.app = checked_path(cfg['helper'])
        self.vault = checked_path(cfg['vault'], True)
        self.dll = checked_path(str(policy.root/'vix.dll'))
        require(self.app.name == 'VMHand.Local.exe' and all(not d.is_relative_to(self.vault) and
                not self.vault.is_relative_to(d) for d in (policy.state, policy.root, self.target.vmx.parent,
                                                          self.app.parent)))
        self.app_hash, self.dll_hash = cfg['helper_hash'], cfg['vix_hash']
        verify_publisher(self.dll)

    def guard(self, vm, running=False):
        self.policy.current()
        require(vm == self.target and digest(checked_path(str(self.profile))) == self.fingerprint, 'profile_changed')
        require(digest(checked_path(str(self.app))) == self.app_hash and
                digest(checked_path(str(self.dll))) == self.dll_hash, 'binary_changed')
        checked_path(str(self.vault), True)
        if running:
            raw = self.vmrun('list')
            require(parse_list(raw, vm.vmx) and len(raw.splitlines()) == 2 and
                    self.status(vm)['power'] == 'running', 'dedicated_guest_required')
            panel.verify_config(vm)
        else:
            require(self.status(vm)['power'] == 'off', 'cold_required')
            saved.require_cold(vm.vmx)
        baseline.review(self.policy, vm, self.node)
        index = vm.vmx.with_suffix('.vmsd')
        raw = catalog.read(index)
        result = project(raw)
        require(catalog.inspect(vm.vmx)['status'] == 'metadata_only' and catalog.read(index) == raw, 'catalog_changed')
        cursor = result[2]
        while cursor and cursor != self.node:
            cursor = result[3][cursor]
        require(cursor == self.node, 'foreign_branch')
        return result

    def invoke(self, vm, verb, request, manifest):
        codes = {'cold-list': 41, 'cold-create': 42, 'tools-ready': 43, 'soft-shutdown': 44, 'cold-start': 45}
        require(verb in codes and TOKEN.fullmatch(request), 'invalid_operation')
        running = verb in ('tools-ready', 'soft-shutdown')
        scope = verb if running else verb + ':' + manifest
        target_hash = digest(vm.vmx)
        require(self.guard(vm, running)[0] == manifest and digest(vm.vmx) == target_hash, 'catalog_changed')
        if verb == 'cold-start':
            require(self.status(vm)['host_available_mib'] >= max(8192, vm.min_free_mib), 'low_memory')
        ticket = self.vault/('permit-'+request)
        spent = self.vault/(ticket.name+'.spent')
        require(not os.path.lexists(spent), 'ticket_consumed')
        data = '\n'.join(['VH-ONCE-1', request, scope, str(vm.vmx), target_hash, self.app_hash,
                          self.dll_hash, str(int(time.time())), '']).encode('utf8')
        require(len(data) <= 4096 and data.count(b'\n') == 8)
        with ticket.open('xb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        child = subprocess.Popen([self.app, scope, vm.vmx, self.vault, self.dll, self.dll_hash, request],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 cwd=self.app.parent, close_fds=True, shell=False)
        try:
            code = child.wait(timeout=150)
        except subprocess.TimeoutExpired:
            raise Denied('operator_pending') from None
        if verb == 'tools-ready' and code >> 16 == 0x5650:
            raise Denied('unexpected_power_bits_%04x' % (code & 65535))
        require(code == codes[verb] and spent.is_file() and not ticket.exists(), 'native_unconfirmed')

    def tools(self, vm):
        proof = self.guard(vm, True)[0]
        self.invoke(vm, 'tools-ready', 'tools'+secrets.token_hex(12), proof)
        require(self.guard(vm, True)[0] == proof, 'catalog_changed')
        return 'running'

    def snapshots(self, vm):
        before = self.guard(vm)
        self.invoke(vm, 'cold-list', 'check'+secrets.token_hex(12), before[0])
        require(self.guard(vm) == before, 'catalog_changed')
        return before[1]

    def dispatch(self, vm, action, token):
        if action == 'start':
            require(action in vm.actions and vm.gui_start and vm.min_free_mib >= 8192, 'boot_guard_required')
            proof = self.guard(vm)[0]
            require(self.vmrun('list').strip() == b'Total running VMs: 0', 'dedicated_guest_required')
            self.invoke(vm, 'cold-start', token, proof)
            self.wait(vm, 'running', 45)
            require(self.guard(vm, True)[0] == proof, 'catalog_changed')
            return
        if action == 'shutdown':
            require(action in vm.actions, 'not_allowed')
            proof = self.guard(vm, True)[0]
            self.invoke(vm, 'soft-shutdown', token, proof)
            self.wait(vm, 'off', 60)
            self.verify_shutdown(vm)
            require(self.guard(vm)[0] == proof, 'catalog_changed')
            return
        require(action == 'checkpoint' and action in vm.actions, 'not_allowed')
        before, labels, current, links = self.guard(vm)
        name = ('vmhand-'+token).encode('ascii')
        require(len(links) < 128 and name not in [n.lower() for n in labels], 'checkpoint_exists')
        self.invoke(vm, 'cold-create', token, before)
        _, updated, new, tree = self.guard(vm)
        require(new not in links and tree == {**links, new: current} and sorted(updated) == sorted([*labels, name]),
                'branch_changed')


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('vm')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('list')
    commands.add_parser('tools')
    commands.add_parser('shutdown').add_argument('request_id')
    commands.add_parser('start').add_argument('request_id')
    commands.add_parser('checkpoint').add_argument('request_id')
    review = commands.add_parser('review')
    review.add_argument('anchor')
    review.add_argument('safety')
    args = parser.parse_args()
    try:
        policy = load(args.config)
        engine = Engine(policy, Cold(policy, args.vm, args.profile))
        if args.command in ('checkpoint', 'shutdown', 'start'):
            result = engine.call('apply', vm=args.vm, action=args.command, request_id=args.request_id)
        elif args.command == 'tools':
            require(not engine.inspect(args.vm)['held'], 'operator_review_required')
            result = dict(ok=True, tools=engine.backend.tools(policy.target(args.vm)))
        elif args.command == 'review':
            result = engine.call('restore_review', vm=args.vm, anchor=args.anchor, safety=args.safety)
        else:
            require(not engine.inspect(args.vm)['held'], 'operator_review_required')
            result = dict(ok=True, count=len(engine.check_catalog(policy.target(args.vm))))
    except Denied as error:
        result = dict(ok=False, reason=str(error))
    except Exception:
        result = dict(ok=False, reason='operator_review_required')
    print(json.dumps(result, separators=(',', ':')))
    return 0 if result.get('ok') else 1


if __name__ == '__main__':
    raise SystemExit(main())
