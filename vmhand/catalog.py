"""Read bounded Workstation snapshot metadata. Never surface display names or descriptions."""
from pathlib import Path
import re

from .policy import checked_path, require

LIMIT = 512 * 1024
MAX_NODES = 128
FIELD = re.compile(rb'(?:snapshot\.(?:numsnapshots|current)|snapshot[0-9]{1,3}\.(?:uid|parent|filename))')


def number(value):
    require(re.fullmatch(rb'(?:0|[1-9][0-9]{0,9})', value), 'invalid_catalog')
    result = int(value)
    require(result <= 0xffffffff, 'invalid_catalog')
    return result


def parse(raw):
    require(0 < len(raw) <= LIMIT and b'\0' not in raw, 'invalid_catalog')
    fields = {}
    for line in raw.removeprefix(b'\xef\xbb\xbf').splitlines():
        key, _, value = line.partition(b'=')
        key = key.strip().lower()
        if not FIELD.fullmatch(key):
            continue
        value = value.strip()
        require(key not in fields and len(value) >= 2 and value.startswith(b'"') and value.endswith(b'"'),
                'invalid_catalog')
        fields[key] = value[1:-1]
    count = number(fields.pop(b'snapshot.numsnapshots', b''))
    require(count <= MAX_NODES, 'invalid_catalog')
    current = number(fields.pop(b'snapshot.current', b'0'))
    links = {}
    filenames = set()
    for i in range(count):
        prefix = f'snapshot{i}.'.encode()
        node = number(fields.pop(prefix + b'uid', b''))
        parent = number(fields.pop(prefix + b'parent', b'0'))
        require(node and node not in links, 'invalid_catalog')
        links[node] = parent
        name = fields.pop(prefix + b'filename', b'').decode('utf-8')
        require(0 < len(name) <= 240 and name.lower().endswith('.vmsn') and not name.startswith('.')
                and not re.search(r'[\\/:*?"<>|\x00-\x1f]', name), 'invalid_catalog')
        filenames.add(name.casefold())
    require(not fields and len(filenames) == count and (not current or current in links), 'invalid_catalog')
    for node in links:
        seen = set()
        while node:
            require(node in links and node not in seen, 'invalid_catalog')
            seen.add(node)
            node = links[node]
    return current, links, filenames


def read(path: Path):
    checked_path(str(path))
    with path.open('rb') as stream:
        return stream.read(LIMIT + 1)


def inspect(vmx: Path):
    # Compare basenames against local entries, never open a path supplied by metadata.
    path = vmx.with_suffix('.vmsd')
    if not path.exists():
        return {'status': 'unavailable'}
    try:
        original = read(path)
        current, links, names = parse(original)
        found = set()
        for i, entry in enumerate(path.parent.iterdir()):
            require(i < 4096, 'directory_limit')
            if entry.suffix.casefold() == '.vmsn':
                checked_path(str(entry))
                require(entry.stat().st_size > 0 and entry.name.casefold() not in found, 'invalid_artifact')
                found.add(entry.name.casefold())
        if names != found or read(path) != original:
            return {'status': 'inconsistent'}
        return {'status': 'metadata_only', 'count': len(links), 'current': current or None,
                'nodes': [{'id': key, 'parent': value or None} for key, value in sorted(links.items())]}
    except Exception:
        return {'status': 'unverified'}
