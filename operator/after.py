"""Compile but never execute a fresh-login check tied to an independent cold restore."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from vmhand.after import prepare
from vmhand.engine import Engine
from vmhand.policy import load,checked_path,require,Denied


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--config',type=Path,required=True)
    cli.add_argument('vm');cli.add_argument('experiment_id');cli.add_argument('output',type=Path)
    a=cli.parse_args()
    try:
        e=Engine(load(a.config));dest=a.output
        require(os.name=='nt' and not e.policy.target(a.vm).actions and not os.path.lexists(dest) and
                dest.is_absolute() and checked_path(str(dest.parent),True)==dest.parent,'invalid_probe_scope')
        report,spec,expected=prepare(e,a.vm,a.experiment_id)
        anchor=report['recovery']['recorded_anchor']
        require(e.baseline_check(a.vm,anchor)['current'] and e.inspect(a.vm)['power']=='off','anchor_required')
        guest=Path(__file__).resolve().parents[1]/'guest'
        compiler=checked_path(str(Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'))
        dest.mkdir()
        with (dest/'follow.tsv').open('xb') as stream:
            stream.write(spec)
        subprocess.run([compiler,'/nologo','/warnaserror+','/platform:x64','/target:winexe',
                        '/out:'+str(dest/'Experiment.exe'),guest/'AfterRestore.cs',guest/'Vitals.cs'],
                       cwd=guest,timeout=30,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        print(json.dumps(dict(original_summary=report['summary_sha256'],expected_report_sha256=expected,dispatched=False)))
    except Denied as exc:
        cli.exit(1,str(exc)+'\n')
    except Exception:
        cli.exit(1,'Probe build unconfirmed; check original directory.\n')


if __name__=='__main__':
    main()
