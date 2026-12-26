param([Parameter(Mandatory=$true)][string]$Output,[switch]$LaunchChanges)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $dest){throw 'Use a new output folder'}
New-Item -ItemType Directory -Path $dest | Out-Null
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe=Join-Path $dest 'Experiment.exe'
$extra=@()
if($LaunchChanges) {
    $extra=@('/define:EXTENDED_LAUNCH','/r:Microsoft.CSharp.dll',(Join-Path $PSScriptRoot 'LaunchCounts.cs'))
}
& $csc /nologo /warnaserror+ /target:winexe /platform:x64 /optimize+ "/out:$exe" @extra (Join-Path $PSScriptRoot 'MsiRoundtrip.cs') (Join-Path $PSScriptRoot 'ChangeCounts.cs') (Join-Path $PSScriptRoot 'Vitals.cs')
if($LASTEXITCODE -ne 0){throw 'MSI experiment build failed'}
Write-Output 'Collector built, no installation executed. Review the complete package before staging.'
