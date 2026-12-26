"""Operator-only result-gated recovery, preserving a new rescue child and every old snapshot."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import secrets

from vmhand import recovery, saved
from vmhand.engine import Engine, append
from vmhand.policy import Denied, TOKEN, digest, load, require

adapter = runpy.run_path(str(Path(__file__).with_name('restore.py')))


def snapshots(target, links):
    # Cold metadata only. Refuse RAM-bearing or unexpected-sized snapshot files.
    result = {}
    for i, path in enumerate(target.vmx.parent.iterdir()):
        require(i < 4096, 'directory_limit')
        if path.suffix.lower() == '.vmsn':
            stamp = saved.stamp(path)
            require(stamp[3] <= 8*1024**2 and len(result) < 128, 'cold_metadata_required')
            result[path.name] = digest(path)
            require(saved.stamp(path) == stamp, 'snapshot_changed')
    require(len(result) == len(links), 'unmatched_snapshot_files')
    return result


class Finish:
    def __init__(self, engine, vm, key, anchor):
        require(TOKEN.fullmatch(key) and len(key) <= 40 and TOKEN.fullmatch(anchor), 'invalid_scope')
        self.e, self.vm, self.key, self.anchor = engine, vm, key, anchor
        self.safety, self.request = key+'-save', key+'-return'
        self.target = engine.policy.target(vm)
        self.record = engine.paths(vm, key)[0].with_suffix('.finish')
        self.stop = self.record.with_suffix('.stop')
        require(len(engine.policy.targets)==1 and self.target.actions==('checkpoint',) and
                len({self.safety,self.request,anchor})==3, 'invalid_scope')

    def result(self):
        status = self.e.experiment_status(self.vm, self.key)
        require(status['status']=='verified' and status['expected_output_matched'] and
                status['recorded_final_power']=='off' and not status['stop_requested'], 'collect_first')
        return status['report_sha256']

    def preview(self):
        e, vm, target = self.e, self.vm, self.target
        require(not os.path.lexists(self.record), 'finish_already_reserved')
        expected = self.result()
        for key in (self.safety, self.request):
            journal, hold = e.paths(vm, key)
            ticket = e.backend.vault / ('permit-' + key)
            require(not any(os.path.lexists(item) for item in (journal, hold, journal.with_suffix('.recovery'),
                    journal.with_suffix('.anchor'), ticket, ticket.with_suffix('.spent'))), 'not_fresh')
        anchor = e.receipt(vm,self.anchor)
        require(anchor['action']=='checkpoint' and anchor['scope']=='bound' and anchor['stage']=='verified', 'anchor_required')
        _, labels, current, links = e.backend.guard(target)
        uid, active, _ = recovery.evidence(e.policy,target,self.anchor,labels)
        require(current == active == uid and uid != e.backend.node and e.baseline_check(vm,uid)['current'], 'wrong_anchor')
        require(e.backend.vmrun('list').strip()==b'Total running VMs: 0', 'exclusive_required')
        old = snapshots(target, links)
        return dict(vm=vm, experiment_id=self.key, anchor=uid, protected=e.backend.node, preserved=len(old),
                    safety_request=self.safety, restore_request=self.request, report_sha256=expected, dispatched=False), old

    def run(self, expected, disposable):
        require(disposable is True and isinstance(expected,str) and re.fullmatch('[a-f0-9]{64}',expected), 'approval_required')
        plan, old = self.preview()
        require(expected == plan['report_sha256'], 'unexpected_report')
        e, vm, target = self.e, self.vm, self.target
        def results():
            require(not os.path.lexists(self.stop) and self.result()==expected, 'review_result')
            require(e.backend.vmrun('list').strip()==b'Total running VMs: 0', 'exclusive_required')
        with self.record.open('x', encoding='ascii') as stream:
            append(stream,dict(stage='reserved', **plan))
            results()
            result = e.call('apply',vm=vm,action='checkpoint',request_id=self.safety)
            require(result.get('ok') and not result.get('prior') and result['stage']=='verified' and
                    result['scope']=='bound' and not result['held'], 'review_checkpoint')
            append(stream,dict(stage='rescue_verified', request_id=self.safety))
            _, _, current, links = e.backend.guard(target)
            kept = snapshots(target,links)
            require(len(kept)==len(old)+1 and old.items() <= kept.items() and links[current]==plan['anchor'],
                    'rescue_mismatch')
            def protect():
                results()
                require(snapshots(target,links)==kept,'snapshot_changed')
            protect()
            final = adapter['restore'](e,vm,self.request,self.anchor,self.safety,collected=True,
                                       disposable=True,protect=protect)
            require(final['current']==plan['anchor'] and final['safety']==current and
                    e.baseline_check(vm,plan['anchor'])['current'], 'review_recovery')
            protect()
            # Mint only after cold verification. Future probe packages embed the
            # report digest, so they cannot be prepared from a predictable plan.
            append(stream,dict(stage='complete',challenge=secrets.token_hex(32),
                               **{k:v for k,v in final.items() if k!='stage'}))
            return dict(**final, report_sha256=expected, snapshots_preserved=len(kept))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config',required=True,type=Path)
    parser.add_argument('--profile',required=True,type=Path)
    parser.add_argument('--discard-current-changes',action='store_true')
    parser.add_argument('--collected-report-sha256')
    parser.add_argument('vm')
    parser.add_argument('experiment_id')
    parser.add_argument('anchor_request')
    args = parser.parse_args()
    try:
        require(os.name=='nt', 'windows_required')
        policy=load(args.config)
        engine=Engine(policy,adapter['Cold'](policy,args.vm,args.profile))
        finish=Finish(engine,args.vm,args.experiment_id,args.anchor_request)
        if args.discard_current_changes:
            out=finish.run(args.collected_report_sha256,True)
        else:
            out=finish.preview()[0]
        print(json.dumps(out,separators=(',',':')))
    except Denied as err:
        parser.exit(1,f'{err}: check original receipts; do not repeat.\n')
    except Exception:
        parser.exit(1,'Review original requests; do not repeat.\n')


if __name__=='__main__':
    main()
