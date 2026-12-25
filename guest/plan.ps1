param([Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $dest){throw 'Use a new output folder'}
New-Item -ItemType Directory -Path $dest | Out-Null
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe=Join-Path $dest 'Experiment.exe'
& $csc /nologo /noconfig /warnaserror+ /target:winexe /platform:x64 /optimize+ /r:System.dll /r:System.Core.dll "/out:$exe" (Join-Path $PSScriptRoot 'NativeSurface.cs') (Join-Path $PSScriptRoot 'SurfacePlan.cs')
if($LASTEXITCODE -ne 0){throw 'Plan runner build failed'}
Write-Output 'Runner built. Add the reviewed application and surface.tsv before staging. No program executed.'
