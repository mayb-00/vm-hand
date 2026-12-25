"""Offline assessment of one approved product. No discovery or execution.

``exit_code`` is an unsigned Windows process result, or None while running.
``rebooted`` means a restart *after* this attempt was independently witnessed
and ``after`` was collected subsequently. A reboot result alone is not proof.

Returns exactly ``result`` (MSI signal), ``status`` (evidence assessment), and
``next_step`` (advisory text). Malformed inputs raise a fixed ValueError;
well-formed but conflicting observations yield ``inconsistent``. Presence
is not attribution: even a version change to an existing registration does
not establish a new install or a successful upgrade.
"""

import re


_FIELDS = frozenset(('registered', 'version', 'binary_verified'))
_VERSION = re.compile(r'(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})')
_RESULTS = {
    0: 'success', 3010: 'reboot_required', 1641: 'reboot_initiated',
    1602: 'cancelled', 1618: 'installer_busy', 1603: 'fatal_error',
}
_HINTS = {
    'pending': 'Wait for process completion and obtain the final exit result.',
    'inconsistent': 'Hold further action. Reconcile process and product evidence with an operator.',
    'reboot_required': 'Refer the restart requirement to an operator; verify again after an approved restart.',
    'reboot_initiated': 'Confirm restart completion with an operator, then collect fresh product evidence.',
    'cancelled': 'Confirm cancellation with the operator; do not assume installation.',
    'installer_busy': 'Ask the operator to confirm the other installation has finished.',
    'fatal_error': 'Refer the failure to an operator for installer diagnostics.',
    'unknown': 'Ask an operator to interpret the unrecognized result before proceeding.',
    'already_present': 'Record existing product presence; verify any intended change separately.',
    'installed': 'Record newly verified product presence.',
}


def _snapshot(value):
    if (type(value) is not dict or len(value) != len(_FIELDS)
            or any(type(key) is not str for key in value) or value.keys() != _FIELDS):
        raise ValueError('Invalid product snapshot')
    registered = value['registered']
    verified = value['binary_verified']
    version = value['version']
    if type(registered) is not bool or type(verified) is not bool:
        raise ValueError('Invalid product flags')
    if version is not None:
        # Canonical MSI major.minor.build; no ignored fourth component.
        if type(version) is not str or not _VERSION.fullmatch(version):
            raise ValueError('Invalid MSI version')
        major, minor, build = map(int, version.split('.'))
        if major > 255 or minor > 255 or build > 65535:
            raise ValueError('Invalid MSI version')
    return registered, version, verified


def assess(exit_code, before, after, running, rebooted=False):
    """Assess strict snapshots without returning any caller-provided fields."""
    if type(running) is not bool or type(rebooted) is not bool:
        raise ValueError('Invalid process flags')
    if exit_code is not None and (type(exit_code) is not int or not 0 <= exit_code <= 0xffffffff):
        raise ValueError('Invalid exit code')
    prior = _snapshot(before)
    current = _snapshot(after)
    result = 'no_exit' if exit_code is None else _RESULTS.get(exit_code, 'unknown')

    def report(status):
        return {'result': result, 'status': status, 'next_step': _HINTS[status]}

    if running != (exit_code is None) or (running and rebooted):
        return report('inconsistent')
    if running:
        # Mid-transaction observations may be transient.
        return report('pending')
    for registered, version, verified in (prior, current):
        if not registered and (version is not None or verified):
            return report('inconsistent')
    if exit_code not in (0, 3010, 1641):
        # A failure cannot explain away a change, even to verified presence.
        return report(result if prior == current else 'inconsistent')
    if exit_code in (3010, 1641) and not rebooted:
        return report(result)
    # A partial baseline cannot establish either clean absence or prior presence.
    if prior[0] and (prior[1] is None or not prior[2]):
        return report('inconsistent')
    registered, version, verified = current
    if not registered or version is None or not verified:
        return report('inconsistent')
    return report('already_present' if prior[0] else 'installed')
