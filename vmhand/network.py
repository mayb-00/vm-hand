"""Project VMX NIC configuration only. Never infer a live link from configuration."""
import re

from .policy import Denied, checked_path, require

LIMIT = 2 * 1024 * 1024
FIELDS = {b'present', b'connectiontype', b'startconnected'}
MODES = {b'nat': 'nat', b'bridged': 'bridged', b'hostonly': 'host_only', b'custom': 'custom'}


def parse(data):
    require(0 < len(data) <= LIMIT and b'\0' not in data, 'invalid_config')
    nics = {}
    for row in data.splitlines():
        key, eq, raw = row.partition(b'=')
        key = key.strip().lower()
        if not key.startswith(b'ethernet'):
            continue
        match = re.fullmatch(rb'ethernet([0-9])\.([a-z0-9_.-]+)', key)
        require(eq and match, 'invalid_nic')
        slot, field = match.groups()
        fields = nics.setdefault(int(slot), {})
        if field not in FIELDS:
            continue
        token = re.fullmatch(rb'"([a-z0-9_-]{1,32})"', raw.strip().lower())
        require(token and field not in fields, 'ambiguous_nic')
        fields[field] = token[1]
    adapters = []
    for slot, fields in sorted(nics.items()):
        require(fields.get(b'present') in (b'true', b'false'), 'missing_presence')
        if fields[b'present'] == b'false':
            continue
        boot = fields.get(b'startconnected')
        require(boot in (None, b'true', b'false'), 'invalid_start')
        adapters.append(dict(slot=slot, mode=MODES.get(fields.get(b'connectiontype'), 'unknown'),
                             start_connected={None: 'unspecified', b'true': 'yes', b'false': 'no'}[boot]))
    return adapters


def inspect(path):
    result = dict(status='unverified', live_link='not_tested', internet='not_tested')
    try:
        checked_path(str(path))
        stamp = path.stat()
        require(stamp.st_size <= LIMIT, 'config_limit')
        with path.open('rb') as stream:
            data = stream.read(LIMIT + 1)
        adapters = parse(data)
        after = path.stat()
        require(stamp.st_ino == after.st_ino and stamp.st_mtime_ns == after.st_mtime_ns and
                stamp.st_size == after.st_size == len(data), 'config_changed')
        result.update(status='configuration_only', adapters=adapters)
    except (OSError, Denied):
        pass
    return result
