"""Closed projection of VIX guest process observations, without output of raw names."""
import re

from .policy import require

FIELDS = ('configured_vcpus', 'configured_memory_mib', 'processes', 'explorer', 'logon_ui',
          'tools_daemon', 'installer', 'shell_infrastructure')


def session(code):
    require(type(code) is int and 120 <= code <= 127, 'session_not_verified')
    return dict(console=('unknown', 'no_user', 'locked', 'unlocked')[code % 4],
                tools_token='admin_enabled' if code >= 124 else 'non_admin')


def validate_session(row):
    require(isinstance(row, dict) and row in [session(i) for i in range(120, 128)], 'invalid_session')
    return row


def validate(row):
    require(isinstance(row, dict) and set(row) == set(FIELDS) and
            all(type(v) is int and v >= 0 for v in row.values()), 'invalid_inventory')
    require(1 <= row['configured_vcpus'] <= 1024 and 1 <= row['configured_memory_mib'] <= 16777216
            and 1 <= row['processes'] <= 16384 and sum(row[k] for k in FIELDS[3:]) <= row['processes'],
            'invalid_inventory')
    return row


def parse(data):
    require(type(data) is bytes and re.fullmatch(rb'VHI1(?: (?:0|[1-9][0-9]{0,7})){8}\n', data),
            'invalid_inventory')
    return validate(dict(zip(FIELDS, map(int, data.split()[1:]))))
