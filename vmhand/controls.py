"""Strict projection of a launched GUI. IDs alone are not action authorizations."""
from collections import Counter
import hashlib
import re

from .policy import checked_path, require
from .workspace import report_paths

CONTRACT = 'windows-controls-v1'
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


def verified(engine,vm,key,report):
    path,_=report_paths(engine.policy,engine.policy.target(vm),key)
    with checked_path(str(path)).open('rb') as stream:
        raw=stream.read(4609)
    require(len(raw)==report['report_bytes'] and hashlib.sha256(raw).hexdigest()==report['report_sha256'],'report_mismatch')
    return decode(raw)
