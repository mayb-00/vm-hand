"""Build an operator kit from a trusted checkout, without copying any deployment state."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = ('README.md', 'examples/lab.toml', 'docs/credentials.md', 'docs/design.md',
             'docs/desktop.md', 'docs/jobs.md', 'docs/operations.md', 'docs/panel.md', 'docs/recovery.md')
OPERATORS = ('operator/study.py','operator/adapt.py','operator/after.py','guest/AfterRestore.cs','operator/recover_report.py','guest/FormTrial.cs','guest/ProcessCounts.cs','operator/form.py','guest/MsiRoundtrip.cs', 'guest/LaunchCounts.cs', 'guest/ChangeCounts.cs', 'guest/msi.ps1', 'guest/Discover.cs', 'guest/PublicRender.cs', 'guest/discover.ps1', 'operator/signin.py', 'operator/seat.py', 'operator/display.py', 'guest/Vitals.cs', 'guest/ToolPlan.cs', 'guest/UiaProjection.cs', 'guest/SoftwareSurvey.cs', 'guest/plan.ps1', 'guest/SurfacePlan.cs', 'guest/EnvironmentReport.cs', 'guest/CommandResult.cs', 'guest/Outputs.cs', 'guest/NativeSurface.cs', 'guest/SurfaceCheck.cs', 'guest/SurfaceDemo.cs', 'guest/surface.ps1',
             'operator/console.py', 'operator/launch.py', 'operator/finish.py', 'operator/project.py', 'operator/cycle.py', 'operator/cold.py', 'operator/restore.py', 'operator/identity.py', 'operator/issue.py')
BINARIES = ('operator/VMHand.Local.exe', 'guest/VMHAND.ISO', 'operator/VMHand.Mks.exe')


def check(condition):
    if not condition:
        raise ValueError('Unexpected operator kit input or format')


def wheel_name():
    version = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf8'))['project']['version']
    return f'vm_hand-{version}-py3-none-any.whl'


def check_wheel(path):
    check(path.name == wheel_name())
    info = path.name.removesuffix('-py3-none-any.whl') + '.dist-info/'
    meta = {info + key for key in ('METADATA', 'WHEEL', 'entry_points.txt', 'top_level.txt', 'RECORD')}
    modules = {file.relative_to(ROOT).as_posix() for file in (ROOT/'vmhand').glob('*.py')}
    with ZipFile(path) as z:
        check(len(z.namelist()) == len(meta | modules) and set(z.namelist()) == meta | modules)
        check(sum(f.file_size for f in z.infolist()) <= 4 * 1024**2)
        check(all(z.read(key) == (ROOT/key).read_bytes() for key in modules))
        check(z.testzip() is None)


def manifest(files):
    rows = {key: sha256(data).hexdigest() for key, data in files.items()}
    return (json.dumps(rows, sort_keys=True, indent=2) + '\n').encode('ascii')


def verify(path, expected):
    check(path.stat().st_size <= 16 * 1024**2 and sha256(path.read_bytes()).hexdigest() == expected)
    names = {*DOCUMENTS, *OPERATORS, *BINARIES, wheel_name()}
    with ZipFile(path) as z:
        check(len(z.namelist()) == len(names)+1 and set(z.namelist()) == names | {'manifest.json'})
        check(sum(f.file_size for f in z.infolist()) <= 16 * 1024**2)
        check(z.read('manifest.json') == manifest({name: z.read(name) for name in names}))


def build(destination):
    check(sys.platform == 'win32' and destination.is_absolute() and destination.suffix == '.zip'
          and not destination.exists() and destination.parent.is_dir())
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        stage = Path(folder)
        subprocess.run([sys.executable, '-I', '-m', 'pip', 'wheel', '--no-deps', '--wheel-dir',
                        str(stage), str(ROOT)], check=True, cwd=stage)
        wheel = stage/wheel_name()
        check_wheel(wheel)
        for part in ('guest', 'operator'):
            shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
            command = [str(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                       '-File', str(ROOT/part/'build.ps1'),
                       '-Output', str(stage/part)]
            if part == 'guest':
                command.append('-Disc')
            subprocess.run(command, check=True, cwd=stage)
        files = {name: (ROOT/name).read_bytes() for name in DOCUMENTS + OPERATORS}
        files.update({name: (stage/name).read_bytes() for name in BINARIES})
        files[wheel.name] = wheel.read_bytes()
        check(files[BINARIES[0]].startswith(b'MZ') and files[BINARIES[1]][32769:32774] == b'CD001')
        check(files[BINARIES[2]].startswith(b'MZ'))
        files['manifest.json'] = manifest(files)
        with ZipFile(destination, 'x', compression=ZIP_DEFLATED) as out:
            for name, data in sorted(files.items()):
                out.writestr(name, data)
        expected = sha256(destination.read_bytes()).hexdigest()
        verify(destination, expected)
        return expected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--verify', metavar='SHA256')
    args = parser.parse_args()
    if args.verify is not None:
        verify(args.archive, args.verify.lower())
        print('Operator kit verified')
    else:
        print('SHA256:', build(args.archive))
