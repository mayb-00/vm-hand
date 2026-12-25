"""Bounded Windows measurements. Independent of the configured hardware counters."""
import hashlib
import struct

from .policy import checked_path, require
from .workspace import report_paths

CONTRACT = 'windows-environment-v1'


def decode(raw):
    if len(raw) == 52 and raw[:4] == b'VHE3' and raw[32:36] == b'VHS1':
        result = decode(b'VHE2'+raw[4:32])
        native, wow, services, run = struct.unpack('<4I',raw[36:])
        require(max(native,wow,services)<=16384 and run<=32768,'unexpected_report')
        result['software_counts'] = dict(uninstall_64=native, uninstall_32=wow,
                                         auto_win32_services=services, machine_run_values=run)
        return result
    require(len(raw) == 32 and raw[:4] == b'VHE2', 'unexpected_report')
    build, cpus, ram, available, disk, free, link = struct.unpack('<7I', raw[4:])
    require(22000 <= build < 100000 and 1 <= cpus <= 256 and 1024 <= ram <= 2**26 and
            available <= ram and 1024 <= disk and free <= disk and link in (0,1), 'unexpected_report')
    return dict(nt_build=build, process_bits=64, logical_processors=cpus,
                physical_memory_mib=ram, available_memory_mib=available,
                system_volume_mib=disk, system_available_mib=free,
                network_interface_available=bool(link), internet='not_tested')


def verified(engine, vm, key, report):
    path, _ = report_paths(engine.policy, engine.policy.target(vm), key)
    with checked_path(str(path)).open('rb') as stream:
        raw = stream.read(53)
    require(len(raw) == report['report_bytes'] and hashlib.sha256(raw).hexdigest() == report['report_sha256'],
            'report_mismatch')
    return decode(raw)
