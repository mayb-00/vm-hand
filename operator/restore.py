"""Explicit local recovery of one direct child. No entry point exposed to MCP."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import time

from vmhand import recovery
from vmhand.engine import Engine, append, binding
from vmhand.policy import Denied, TOKEN, checked_path, digest, load, require

Cold = runpy.run_path(str(Path(__file__).resolve().with_name('cold.py')))['Cold']


def validate(before, anchor, safety, protected):
    _, _, current, links = before
    require(current == safety and links.get(safety) == anchor and protected not in (anchor, safety)
            and anchor != safety and safety not in links.values(), 'direct_leaf_required')
    cursor = anchor
    while cursor and cursor != protected:
        cursor = links.get(cursor, 0)
    require(cursor == protected, 'protected_lineage_required')


def unchanged(before, after, anchor):
    require(after[2] == anchor and after[3] == before[3] and sorted(after[1]) == sorted(before[1]),
            'restored_tree_mismatch')


def invoke(backend, target, request, anchor, safety, before):
    scope = ':'.join(('cold-restore', before[0], anchor, safety))
    cfg = digest_file(target.vmx)
    require(backend.guard(target) == before and digest_file(target.vmx) == cfg, 'catalog_changed')
    ticket = backend.vault / ('permit-'+request)
    spent = backend.vault / (ticket.name+'.spent')
    require(not os.path.lexists(spent), 'ticket_consumed')
    data = '\n'.join(['VH-ONCE-1',request,scope,str(target.vmx),cfg,backend.app_hash,backend.dll_hash,
                      str(int(time.time())), '']).encode('utf8')
    require(len(data) <= 4096 and data.count(b'\n') == 8)
    with ticket.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    child = subprocess.Popen([backend.app,scope,target.vmx,backend.vault,backend.dll,backend.dll_hash,request],
                             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                             cwd=backend.app.parent,close_fds=True,shell=False)
    try:
        code = child.wait(timeout=180)
    except subprocess.TimeoutExpired:
        raise Denied('operator_pending') from None
    require(code == 46 and spent.is_file() and not ticket.exists(), 'restore_unconfirmed')


def digest_file(path):
    return digest(checked_path(str(path)))


def restore(engine, vm, request, anchor, safety, *, collected, disposable, protect=None):
    require(collected is True and disposable is True, 'operator_approval_required')
    require(all(TOKEN.fullmatch(x) for x in (request, anchor, safety)) and len({request,anchor,safety}) == 3,
            'distinct_requests_required')
    target = engine.policy.target(vm)
    backend = engine.backend
    journal, hold = engine.paths(vm, request)
    log = journal.with_suffix('.recovery')
    require(not any(os.path.lexists(path) for path in (journal,hold,log)), 'request_conflict')
    review = engine.restore_review(vm,anchor,safety)
    first, second = review['anchor_id'], review['safety_id']
    before = backend.guard(target)
    validate(before,first,second,backend.node)
    with hold.open('x',encoding='ascii') as lock:
        append(lock,dict(request_id=request))
    # From here on, an error or crash leaves the hold and the operator journal intact.
    with log.open('x',encoding='ascii') as out:
        require(not os.path.lexists(journal),'request_conflict')
        append(out, dict(stage='reserved',binding=binding(target,request,'cold-restore:'+anchor+':'+safety),
                         anchor=anchor,safety=safety,collected=True,disposable=True))
        try:
            labels = backend.snapshots(target)
            for req, uid in ((anchor,first),(safety,second)):
                require(recovery.evidence(engine.policy,target,req,labels)[:2] == (uid,second), 'checkpoint_changed')
            if protect is not None:
                protect()
            append(out,dict(stage='dispatched'))
            invoke(backend,target,request,anchor,safety,before)
            after = backend.guard(target)
            unchanged(before,after,first)
            labels = backend.snapshots(target)
            for req, uid in ((anchor,first),(safety,second)):
                require(recovery.evidence(engine.policy,target,req,labels)[:2] == (uid,first), 'checkpoint_changed')
            require(backend.guard(target) == after, 'catalog_changed')
            if protect is not None:
                protect()
            append(out,dict(stage='cold_verified',guest='not_tested'))
        except Exception:
            append(out,dict(stage='unconfirmed'))
            raise
    hold.unlink()
    return dict(ok=True,stage='cold_verified',current=first,safety=second,guest='not_tested')


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--results-collected',action='store_true',required=True)
    parser.add_argument('--discard-current-changes',action='store_true',required=True)
    for field in ('vm','request','anchor','safety'):
        parser.add_argument(field)
    args = parser.parse_args()
    try:
        policy = load(args.config)
        engine = Engine(policy,Cold(policy,args.vm,args.profile))
        result = restore(engine,args.vm,args.request,args.anchor,args.safety,
                         collected=args.results_collected,disposable=args.discard_current_changes)
    except Denied as error:
        result = dict(ok=False,reason=str(error))
    except Exception:
        result = dict(ok=False,reason='operator_review_required')
    print(json.dumps(result,separators=(',',':')))
    return 0 if result.get('ok') else 1


if __name__ == '__main__':
    raise SystemExit(main())
