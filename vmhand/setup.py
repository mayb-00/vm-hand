"""Local operator bootstrap, deliberately not exported as an MCP tool."""
from pathlib import Path
import json
import os
import secrets
import subprocess

from .policy import checked_path, digest, load, require


def verify_publisher(exe):
    require(os.name == 'nt', 'windows_required')
    system = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    # Keep the literal path out of PowerShell source, even for paths containing quotes.
    script = r"""$ErrorActionPreference='Stop'
Import-Module ($PSHOME+'\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
$s=Get-AuthenticodeSignature -LiteralPath $env:VMHAND_VERIFY_FILE
if($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -notin @('Broadcom Inc','VMware, Inc.')){exit 2}
"""
    result = subprocess.run([system, '-NoProfile', '-NonInteractive', '-Command', script],
                            env=dict(os.environ, VMHAND_VERIFY_FILE=str(exe)), stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=30)
    require(result.returncode == 0, 'publisher_not_verified')


def create(path, workstation, vmx, with_panel=False):
    folder = checked_path(str(path.parent), True)
    require(path.is_absolute() and path.suffix == '.toml' and not path.exists(), 'new_config_required')
    workstation = checked_path(str(workstation), True)
    vmx = checked_path(str(vmx))
    require(vmx.suffix.lower() == '.vmx' and not folder.is_relative_to(vmx.parent)
            and not folder.is_relative_to(workstation), 'separate_directory_required')
    hashes = {}
    programs = {'vmrun': 'vmrun.exe', 'vmware': 'vmware.exe'}
    if with_panel:
        programs['vmx'] = 'x64/vmware-vmx.exe'
    for name, relative in programs.items():
        exe = checked_path(str(workstation / relative))
        before = digest(exe)
        verify_publisher(exe)
        require(before == digest(exe), 'binary_changed')
        hashes[name] = before
    state = folder / (path.stem + '-receipts')
    state.mkdir(mode=0o700)
    lines = [f'workstation = {json.dumps(str(workstation), ensure_ascii=False)}',
             f'state = {json.dumps(str(state), ensure_ascii=False)}', '', '[hashes]',
             *(f'{name} = "{value}"' for name, value in hashes.items()), '', '[vm.lab]',
             f'vmx = {json.dumps(str(vmx), ensure_ascii=False)}', 'actions = []',
             'min_free_mib = 8192', 'gui_start = false', '']
    if with_panel:
        lines.extend([f'pipe = "{secrets.token_hex(16)}"', ''])
    with path.open('x', encoding='utf-8') as stream:
        stream.write('\n'.join(lines))
    require(not load(path).targets['lab'].actions)
