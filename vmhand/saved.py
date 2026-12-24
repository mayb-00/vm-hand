"""Local saved-state metadata only. Never open RAM, VMSS or checkpoint contents."""
from .policy import checked_path, require


def stamp(path):
    info = checked_path(str(path)).stat()
    require(info.st_size > 0 and info.st_nlink == 1, 'invalid_saved_state')
    return (path.name, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def files(vmx):
    found = {'.vmx': [], '.vmem': [], '.vmss': []}
    for index, path in enumerate(vmx.parent.iterdir()):
        require(index < 4096, 'directory_limit')
        suffix = path.suffix.lower()
        if suffix in found:
            found[suffix].append(path)
    return found


def reference(vmx):
    require(vmx.stat().st_size <= 2097152, 'vmx_limit')
    ref = None
    with vmx.open('rb') as stream:
        for line in stream:
            key, _, raw = line.partition(b'=')
            if key.strip().lower() == b'checkpoint.vmstate':
                value = raw.strip()
                require(ref is None and len(value) >= 2 and value.startswith(b'"') and value.endswith(b'"'),
                        'invalid_saved_state')
                ref = value[1:-1]
    return ref


def freeze(vmx):
    # Never resolve any path from VMX. Match the local files instead.
    before = stamp(vmx)
    listing = files(vmx)
    require(listing['.vmx'] == [vmx] and len(listing['.vmss']) == len(listing['.vmem']) == 1,
            'invalid_saved_state')
    state, memory = listing['.vmss'][0], listing['.vmem'][0]
    require(state.stem == memory.stem and reference(vmx) == state.name.encode('utf8'), 'invalid_saved_state')
    proof = (before, stamp(state), stamp(memory))
    require(stamp(vmx) == before, 'saved_state_changed')
    return proof


def require_cold(vmx):
    listing = files(vmx)
    require(listing['.vmx'] == [vmx] and not listing['.vmss'] and not reference(vmx), 'saved_state_present')
