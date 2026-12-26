"""Strict projection of a launched GUI. IDs alone are not action authorizations."""
from collections import Counter
import io
from zipfile import ZipFile, ZIP_STORED, BadZipFile
import hashlib
import re

from .policy import checked_path, require
from .workspace import report_paths

CONTRACT = 'windows-controls-v1'
AUTOMATION = 'windows-uia-v1'
VISUAL = 'windows-public-render-v1'
SURVEYS = (CONTRACT, AUTOMATION, VISUAL)
ROLES = frozenset('button checkbox radio group label static edit combo list tree listview tabs other'.split())
ROW = re.compile(rb'([1-9][0-9]{0,2}) (0|[1-9][0-9]{0,2}) (0|-?[1-9][0-9]{0,9}) ([a-z]{1,8}) ([01]) ([01])')


def decode(raw):
    require(type(raw) is bytes and len(raw)<=4608 and raw.startswith(b'VHC1\n') and raw.endswith(b'\n'), 'unexpected_report')
    lines=raw[5:-1].split(b'\n')
    require(1<=len(lines)<=128,'unexpected_report')
    stack=[0]
    nodes=[]
    counts=Counter()
    for index,line in enumerate(lines,1):
        match=ROW.fullmatch(line)
        require(match is not None,'unexpected_report')
        i,parent,cid,role,enabled,duplicate=match.groups()
        parent,cid,role=int(parent),int(cid),role.decode('ascii')
        require(int(i)==index and parent in stack and -(2**31)<=cid<2**31 and role in ROLES,'unexpected_report')
        stack=stack[:stack.index(parent)+1]
        require(len(stack)<=8 and (not parent or enabled==b'0' or nodes[parent-1]['enabled']),'unexpected_report')
        stack.append(index)
        counts[parent,cid]+=1
        nodes.append(dict(index=index,parent=parent,control_id=cid,role=role,enabled=enabled==b'1',duplicate=duplicate==b'1'))
    require(all(node['duplicate']==(counts[node['parent'],node['control_id']]>1) for node in nodes),'unexpected_report')
    return nodes


def decode_uia(raw):
    """Control-view preorder, including the root. Pattern bits are observations only."""
    error = 'unexpected_report'
    require(type(raw) is bytes and len(raw)<=3077 and raw.startswith(b'VHU1\n') and raw.endswith(b'\n'),error)
    rows = raw[5:-1].split(b'\n')
    require(1<=len(rows)<=128,error)
    stack, nodes = [], []
    for index,row in enumerate(rows):
        require(re.fullmatch(rb'(?:0|[1-9][0-9]{0,2}) (?:-1|0|[1-9][0-9]{0,2}) 500(?:[0-3][0-9]|40)(?: [01]){5}',row),error)
        number,parent,kind,enabled,invoke,value,toggle,selection = map(int,row.split())
        require(number==index and (parent in stack if index else parent==-1),error)
        if index:
            stack = stack[:stack.index(parent)+1]
        require(len(stack)<=12,error)
        stack.append(index)
        nodes.append(dict(index=index,parent=parent,type_id=kind,enabled=bool(enabled),
                          invoke_available=bool(invoke),value_available=bool(value),
                          toggle_available=bool(toggle),selection_available=bool(selection)))
    return nodes


def decode_visual(raw):
    error='unexpected_report'
    require(type(raw) is bytes and len(raw)<=420,error)
    unavailable=re.fullmatch(rb'VHD1 (focus|child|geometry|overlap|dpi|render|unstable|uniform)\n',raw)
    if unavailable:
        return dict(unavailable=unavailable[1].decode('ascii'),action_authorized=False)
    match=re.fullmatch(rb'VHV1 ([1-9][0-9]{1,3}) ([1-9][0-9]{1,3}) ([1-9][0-9]{1,2})\n((?:[0-9a-f]{24}\n){16})',raw)
    require(match is not None,error)
    width,height,dpi=map(int,match.groups()[:3])
    grid=match[4].decode('ascii').splitlines()
    require(48<=width<=1600 and 32<=height<=1000 and 96<=dpi<=384 and len(set(''.join(grid)))>1,error)
    return dict(client_width=width,client_height=height,window_dpi=dpi,luma_hex=grid,
                source='client_render',screen_visibility='not_proven',action_authorized=False)


def verified(engine,vm,key,report,contract=CONTRACT):
    path,_=report_paths(engine.policy,engine.policy.target(vm),key)
    with checked_path(str(path)).open('rb') as stream:
        raw=stream.read(4609)
    require(len(raw)==report['report_bytes'] and hashlib.sha256(raw).hexdigest()==report['report_sha256'],'report_mismatch')
    require(contract in SURVEYS,'unexpected_report')
    if contract==VISUAL:return decode_visual(raw)
    return decode_uia(raw) if contract==AUTOMATION else decode(raw)


def target_digest(blob):
    try:
        with ZipFile(io.BytesIO(blob)) as archive:
            entries=archive.infolist()
            require(len(entries)==3 and {x.filename for x in entries}=={'Target.exe','approved.sha256','Experiment.exe'}
                    and all(x.compress_type==ZIP_STORED and 0<x.file_size==x.compress_size<=len(blob)
                            and x.orig_filename==x.filename and not x.flag_bits&1 for x in entries), 'invalid_discovery_bundle')
            require(archive.getinfo('approved.sha256').file_size==64,'invalid_discovery_bundle')
            digest=hashlib.sha256(archive.read('Target.exe')).hexdigest()
            require(archive.read('approved.sha256')==digest.encode('ascii'),'invalid_discovery_bundle')
            return digest
    except BadZipFile:
        require(False,'invalid_discovery_bundle')


def validate_label(label):
    import unicodedata
    require(isinstance(label,str) and 1<=len(label)<=100 and label.strip()==label and
            unicodedata.normalize('NFC',label)==label and all(c.isprintable() and ord(c)<=0xffff for c in label),
            'invalid_field_label')


def group_labels(selector):
    validate_label(selector)
    parts=selector.split('::')
    require(len(parts)==2 and not any(':' in part for part in parts),'invalid_group_selector')
    for part in parts:
        validate_label(part)
    return parts


def checkbox_candidates(nodes,grouped):
    containers, candidates, groups = [], [], []
    for node in nodes:
        kind=node['type_id']
        parent=node['parent']
        active=node['enabled'] and (kind==50032 if parent==-1 else containers[parent])
        containers.append(active and (parent==-1 or kind in (50026,50033)))
        nearest=node['index'] if kind==50026 else groups[parent] if parent!=-1 else None
        groups.append(nearest)
        if active and parent!=-1 and kind==50002 and node['toggle_available']:
            if not grouped:
                candidates.append(node['index'])
            elif nearest is not None:
                candidates.append([nearest,node['index']])
    return candidates


def discovery_target(engine,vm,experiment_id,proof):
    from .workspace import LIMIT,paths
    path=paths(engine.policy,engine.policy.target(vm),experiment_id)[0]
    with checked_path(str(path)).open('rb') as stream:
        data=stream.read(LIMIT+1)
    require(len(data)<=LIMIT and hashlib.sha256(data).hexdigest()==proof['archive_sha256'],'workspace_mismatch')
    return target_digest(data)


def plan_checkbox(engine,vm,experiment_id,label,*,grouped=False):
    """Draft an off/on/off check, never identify a control from its type alone."""
    validate_label(label)
    proof=engine.experiment_report(vm,experiment_id)
    status=proof['experiment']
    require(not proof['review_required'] and status.get('contract')==AUTOMATION and
            status.get('execution')=='interactive','verified_discovery_required')
    candidates=checkbox_candidates(status['automation'],grouped)
    require(bool(candidates) if grouped else len(candidates)==1,'checkbox_not_unique')
    target=discovery_target(engine,vm,experiment_id,proof)
    projection=proof['experiment']['report_sha256']
    if grouped:
        group,control=group_labels(label)
        spec=f'VHT2\t{target}\t{projection}\t{group}\t{control}\n'
        require(engine.experiment_report(vm,experiment_id)==proof,'ledger_changed')
        return dict(dispatched=False,requires_review=True,match='not_tested',candidate_pairs=candidates,
                    target_sha256=target,projection_sha256=projection,checkbox_tsv=spec,
                    expected_report_sha256=hashlib.sha256(b'group-checkbox-off-on-off\n').hexdigest())
    spec=f'VHT1\t{target}\t{projection}\t{candidates[0]}\t{label}\n'
    require(engine.experiment_report(vm,experiment_id)==proof,'ledger_changed')
    return dict(dispatched=False,requires_review=True,match='not_tested',candidate_index=candidates[0],
                target_sha256=target,projection_sha256=projection,checkbox_tsv=spec,
                expected_report_sha256=hashlib.sha256(b'checkbox-off-on-off\n').hexdigest())


def field_candidates(rows):
    return [(a['index'],b['index']) for a,b in zip(rows,rows[1:]) if a['role']=='label' and b['role']=='edit'
            and a['parent']==b['parent']==0 and a['enabled'] and b['enabled'] and not b['duplicate']
            and 1<=b['control_id']<=65535]


_UIA_ROLES = ('button calendar checkbox combo edit link image listitem list menu menubar menuitem '
              'progress radio scroll slider spinner status tab tabitem text toolbar tooltip tree treeitem '
              'custom group thumb datagrid dataitem document splitbutton window pane header headeritem '
              'table titlebar separator semanticzoom appbar').split()


def _map_candidates(rows,contract,role,ancestor_index):
    roles=_UIA_ROLES if contract==AUTOMATION else ROLES
    require(role is None or (type(role) is str and role in roles),'invalid_ui_role')
    parents={row[0]:row[1] for row in rows}
    require(ancestor_index is None or (type(ancestor_index) is int and ancestor_index in parents),
            'invalid_ui_ancestor')
    # Preorder: only nodes already within the subtree can admit their children.
    subtree=set()
    matches=[]
    for index,parent,kind,enabled,mask in rows:
        if ancestor_index is not None and parent!=ancestor_index and parent not in subtree:continue
        subtree.add(index)
        if role is None or role==kind:matches.append(index)
    state='absent' if not matches else 'unique' if len(matches)==1 else 'ambiguous'
    return dict(role=role,ancestor_index=ancestor_index,candidate_indices=matches,
                structural_count=len(matches),structural_state=state)


def ui_map(engine,vm,experiment_id,target_sha256,*,role=None,ancestor_index=None,projection_sha256=None):
    """Compact historical view. An index has meaning only within this exact projection."""
    import json
    proof=engine.experiment_report(vm,experiment_id)
    original=json.dumps(proof,sort_keys=True,allow_nan=False)
    status=proof['experiment'];contract=status.get('contract')
    require(proof['review_required'] is False and status.get('execution')=='interactive' and
            contract in (CONTRACT,AUTOMATION),'verified_discovery_required')
    require(type(target_sha256) is str and discovery_target(engine,vm,experiment_id,proof)==target_sha256,
            'target_mismatch')
    rows=[]
    if contract==AUTOMATION:
        flags=['invoke','value','toggle','selection']
        for node in status['automation']:
            mask=sum(1<<i for i,name in enumerate(flags) if node[name+'_available'])
            rows.append([node['index'],node['parent'],_UIA_ROLES[node['type_id']-50000],node['enabled'],mask])
    else:
        flags=['duplicate_id']
        for node in status['controls']:
            rows.append([node['index'],node['parent'],node['role'],node['enabled'],int(node['duplicate'])])
    require(1<=len(rows)<=128 and json.dumps(engine.experiment_report(vm,experiment_id),sort_keys=True,
            allow_nan=False)==original,'ledger_changed')
    extra={}
    if projection_sha256 is not None or ancestor_index is not None:
        require(type(projection_sha256) is str and projection_sha256==status['report_sha256'],'projection_mismatch')
    if role is not None or ancestor_index is not None:
        query=_map_candidates(rows,contract,role,ancestor_index)
        extra['query']=query
        if query['structural_state']=='unique':
            import hashlib
            by_index={row[0]:row for row in rows}
            index,=query['candidate_indices']
            path=[]
            cursor=index
            while cursor in by_index:
                require(len(path)<len(rows),'invalid_ui_ancestor')
                path.append(by_index[cursor])
                cursor=by_index[cursor][1]
            require(cursor==(-1 if contract==AUTOMATION else 0),'invalid_ui_ancestor')
            ref=dict(schema='ui-reference-1',vm=vm,experiment_id=experiment_id,contract=contract,
                     target_sha256=target_sha256,projection_sha256=status['report_sha256'],
                     role=role,ancestor_index=ancestor_index,index=index,path=path[::-1],
                     projected_path_enabled=all(row[3] for row in path),action_authorized=False)
            raw=json.dumps(ref,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
            query['reference']=ref
            query['reference_sha256']=hashlib.sha256(raw).hexdigest()
    return dict(schema='ui-map-v1',vm=vm,experiment_id=experiment_id,contract=contract,**extra,
                target_sha256=target_sha256,projection_sha256=status['report_sha256'],
                columns=['index','parent','role','enabled','mask'],bits_low_first=flags,
                root_parent=-1 if contract==AUTOMATION else 0,rows=rows,scope='recorded_projection_only',
                live=False,match='not_tested',action_authorized=False,dispatched=False,retry_authorized=False)


def probe_options(engine,vm,experiment_id,target_sha256):
    """Narrow structural choices, not semantic matches or permission to start a study."""
    from . import adaptation
    proof=engine.experiment_report(vm,experiment_id)
    status=proof['experiment']
    contract=status.get('contract')
    require(not proof['review_required'] and status.get('execution')=='interactive' and contract in SURVEYS,
            'verified_discovery_required')
    target=discovery_target(engine,vm,experiment_id,proof)
    require(type(target_sha256) is str and target==target_sha256,'target_mismatch')
    options=[]
    def add(operation,candidates,required,unique=True):
        count=len(candidates)
        state='absent' if not count else 'ambiguous' if unique and count>1 else 'needs_semantic_check'
        options.append(dict(operation=operation,structural_count=count,state=state,required=required))
    if contract==CONTRACT:
        fields=field_candidates(status['controls'])
        add(adaptation.FIELD,fields,['public_label','empty_nonsecret_edit','no_submission'])
        add(adaptation.ROUNDTRIP,fields,['unique_public_label','empty_nonsecret_edit','safe_to_clear','no_submission'],unique=False)
    elif contract==AUTOMATION:
        nodes=status['automation']
        add(adaptation.CHECKBOX,checkbox_candidates(nodes,False),['public_label','disposable_target','initially_off'])
        add(adaptation.GROUP,checkbox_candidates(nodes,True),
            ['public_group_and_label','unique_runtime_match','disposable_target','initially_off'],unique=False)
    require(engine.experiment_report(vm,experiment_id)==proof,'ledger_changed')
    return dict(scope='automatic_derivation_only',contract=contract,target_sha256=target,projection_sha256=status['report_sha256'],
                options=options,match='not_tested',requires_review=True,dispatched=False,retry_authorized=False,
                next_step='review_public_intent' if any(o['state']=='needs_semantic_check' for o in options) else 'stop')


def plan_field(engine,vm,experiment_id,label,*,restore=False):
    """Draft only. Never write a file, register an invitation or dispatch a command."""
    validate_label(label)
    proof=engine.experiment_report(vm,experiment_id)
    status=proof['experiment']
    require(not proof['review_required'] and status.get('contract')==CONTRACT and
            status.get('execution')=='interactive','verified_discovery_required')
    pairs=field_candidates(status['controls'])
    require(pairs,'no_field_candidates')
    target=discovery_target(engine,vm,experiment_id,proof)
    projection=status['report_sha256']
    sample='VMHand-'+projection[:12]
    operation='field-roundtrip' if restore else 'probe-field'
    receipt=b'field-restored\n' if restore else b'field-verified\n'
    plan=f'projection\tTarget.exe\t{target}\t{projection}\n{operation}\t{label}\t{sample}\n'
    require(engine.experiment_report(vm,experiment_id)==proof,'ledger_changed')
    return dict(dispatched=False,requires_review=True,match='not_tested',candidate_pairs=[list(pair) for pair in pairs],
                target_sha256=target,surface_tsv=plan,expected_report_sha256=hashlib.sha256(receipt).hexdigest())
