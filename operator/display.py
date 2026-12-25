"""Local-only console capture and witnessed non-secret HID transitions. Never an MCP issuer."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import time

from vmhand.desktop import Desktop
from vmhand.engine import Engine, append
from vmhand.panel import verify_config
from vmhand.policy import checked_path, digest, load, require
from vmhand.setup import verify_publisher
from vmhand.viewport import capture
from vmhand.workstation import parse_list


KEYS = {'space': 'mks-space', 'backspace': 'mks-back', 'sample-6': 'mks-digit'}


def transition(read, send, before, after):
    require(before != after and all(isinstance(h, str) and re.fullmatch('[a-f0-9]{64}', h)
                                    for h in (before, after)), 'distinct_frames_required')
    require(read() == before, 'frame_changed')
    send()
    require(read() == after, 'check_original_action')


def key(engine, vm, guard, frame, args, bind_hold):
    target = engine.policy.target(vm)
    journal, hold = engine.paths(vm, args.request_id)
    note = journal.with_suffix('.display')
    root = checked_path(str(args.vault), True)
    app = checked_path(str(Path(__file__).resolve().with_name('VMHand.Mks.exe')))
    cli = checked_path(str(engine.policy.root/'vmcli.exe'))
    verify_publisher(cli)
    hashes = (digest(target.vmx), digest(app), digest(cli))
    require(args.helper_sha256 == hashes[1] and args.cli_sha256 == hashes[2], 'identity_changed')
    ticket = root/('permit-'+args.request_id)
    spent = ticket.with_suffix('.spent')
    require(not any(os.path.lexists(f) for f in (journal, hold, note, ticket, spent,
                                                 journal.with_suffix('.recovery'))), 'not_fresh')
    verb = KEYS[args.key]
    guard()
    with hold.open('x', encoding='ascii') as lock:
        append(lock, dict(request_id=args.request_id))
    identity = digest(hold)
    bind_hold(hold, identity)
    with note.open('x', encoding='ascii') as log:
        append(log, dict(stage='reserved', verb=verb, before=args.before, after=args.after))

        def send():
            guard()
            require((digest(target.vmx), digest(app), digest(cli)) == hashes, 'identity_changed')
            fields = ['VH-ONCE-1', args.request_id, verb, str(target.vmx), *hashes, str(int(time.time())), '']
            data = '\n'.join(fields).encode('utf8')
            require(len(data) <= 4096 and data.count(b'\n') == 8, 'invalid_target')
            with ticket.open('xb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            try:
                si = subprocess.STARTUPINFO()
                si.dwFlags = subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 0
                append(log, dict(stage='dispatched'))
                child = subprocess.Popen([app, verb, target.vmx, root, cli, hashes[2], args.request_id],
                                         startupinfo=si, creationflags=subprocess.CREATE_NEW_CONSOLE)
                require(child.wait(timeout=35) == 60 and spent.is_file(), 'check_original_action')
                time.sleep(1)
            finally:
                if ticket.exists():
                    ticket.rename(spent)

        transition(lambda: sha256(frame()[0]).hexdigest(), send, args.before, args.after)
        append(log, dict(stage='verified', login='not_tested'))
    require(digest(hold) == identity, 'hold_changed')
    hold.unlink()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--baseline', type=int, required=True)
    parser.add_argument('vm')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--key', choices=KEYS)
    for name in ('request-id', 'before', 'after', 'helper-sha256', 'cli-sha256', 'vault'):
        parser.add_argument('--'+name)
    args = parser.parse_args()
    try:
        policy = load(args.config)
        vm = policy.target(args.vm)
        require(os.name == 'nt' and len(policy.targets) == 1 and not vm.actions and not vm.experiment and vm.pipe,
                'dedicated_readonly_policy')
        engine = Engine(policy)
        own = None

        def guard():
            policy.current()
            state = engine.inspect(args.vm)
            require(state['power'] == 'running' and state['host_available_mib'] >= 3072, 'review_state')
            if own is None:
                require(not state['held'], 'busy')
            else:
                require(state['held'] and digest(own[0]) == own[1], 'hold_changed')
            raw = engine.backend.vmrun('list')
            require(len(raw.splitlines()) == 2 and parse_list(raw, vm.vmx), 'dedicated_guest_required')
            require(engine.baseline_check(args.vm, args.baseline)['current'], 'baseline_changed')
            verify_config(vm)

        guard()
        d = Desktop(policy.binary('vmware'), vm.vmx.stem, guard)
        try:
            def frame():
                return capture(d, policy.root/'x64/vmware-vmx.exe', policy.hashes['vmx'])
            if args.key:
                require(all((args.request_id, args.before, args.after, args.vault, args.helper_sha256,
                             args.cli_sha256)), 'approval_required')
                def bind_hold(path, identity):
                    nonlocal own
                    own = (path, identity)
                key(engine, args.vm, guard, frame, args, bind_hold)
                print(json.dumps(dict(stage='verified', login='not_tested')))
            else:
                require(args.output.is_absolute() and args.output.suffix.lower()=='.png', 'invalid_output')
                checked_path(str(args.output.parent), True)
                raw, width, height = frame()
                with args.output.open('xb') as out:
                    out.write(raw)
                require(digest(args.output) == sha256(raw).hexdigest(), 'output_changed')
                print(json.dumps(dict(width=width, height=height, sha256=sha256(raw).hexdigest())))
        finally:
            d.close()
    except Exception:
        parser.exit(1, 'Not confirmed. Inspect the original request and hold; never replay.\n')


if __name__ == '__main__':
    main()
