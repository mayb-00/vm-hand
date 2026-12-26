"""Build a reviewed, non-executing Win32 form test package. Never run the target on the host."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from vmhand.forms import plan
from vmhand.policy import checked_path,digest,require,Denied


def build(folder,target,sha,design):
    require(os.name=='nt' and target.suffix.lower()=='.exe' and folder.is_absolute() and
            not os.path.lexists(folder) and checked_path(str(folder.parent),True)==folder.parent,'invalid_folder')
    source=checked_path(str(target))
    require(0<source.stat().st_size<=15*1024*1024 and digest(source)==sha,'application_mismatch')
    guest=Path(__file__).resolve().parents[1]/'guest'
    compiler=checked_path(str(Path(os.environ['SystemRoot'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'))
    files=[checked_path(str(guest/name)) for name in ('NativeSurface.cs','FormTrial.cs','ProcessCounts.cs','ChangeCounts.cs','Vitals.cs')]
    folder.mkdir()
    with source.open('rb') as reader,(folder/'Target.exe').open('xb') as dest:
        dest.write(reader.read(15*1024*1024+1))
    require(digest(folder/'Target.exe')==sha,'application_mismatch')
    with (folder/'form.tsv').open('xb') as data:
        data.write(design['form_tsv'].encode('utf8'))
    # Never compile in the directory containing the application under test.
    result=subprocess.run([compiler,'/nologo','/noconfig','/warnaserror+','/target:winexe','/platform:x64',
                           '/define:SURFACE_INTERACTIVE','/r:System.dll','/r:System.Core.dll',
                           '/out:'+str(folder/'Experiment.exe'),*files],cwd=guest,stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    require(result.returncode==0 and {p.name for p in folder.iterdir()}=={'Experiment.exe','Target.exe','form.tsv'},
            'form_build_failed')


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('target',type=Path)
    cli.add_argument('sha256')
    cli.add_argument('output',type=Path)
    for name in ('input-label','action-label','result-label','initial'):
        cli.add_argument('--'+name,required=True)
    cli.add_argument('--watch',default='-')
    cli.add_argument('--marker-sha256',default='-')
    cli.add_argument('--cohort',choices=('zero','delayed-helper'))
    args=cli.parse_args()
    try:
        design=plan(args.sha256,args.input_label,args.action_label,args.result_label,args.initial,args.watch,args.marker_sha256,args.cohort)
        build(args.output,args.target,args.sha256,design)
        print(json.dumps(design,separators=(',',':')))
        return 0
    except Denied as error:
        cli.exit(1,str(error)+'\n')
    except Exception:
        cli.exit(1,'Build not confirmed. Inspect the original output directory.\n')


if __name__=='__main__':
    main()
