param([Parameter(Mandatory=$true)][string]$Output,[switch]$Fixture,[switch]$Automation,[switch]$Interactive)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $dest){throw 'Use a new output folder'}
New-Item -ItemType Directory -Path $dest | Out-Null
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$demo=Join-Path $dest 'SurfaceDemo.exe'
$experiment=Join-Path $dest 'Experiment.exe'
$common=@('/nologo','/warnaserror+','/platform:x64','/optimize+')
& $csc @common '/target:winexe' "/out:$demo" (Join-Path $PSScriptRoot 'SurfaceDemo.cs')
if($LASTEXITCODE -ne 0){throw 'Demo build failed'}
$sha=[Security.Cryptography.SHA256]::Create()
try { $hash=[BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($demo))).Replace('-','').ToLowerInvariant() }
finally { $sha.Dispose() }
[IO.File]::WriteAllText((Join-Path $dest 'approved.sha256'),$hash,[Text.Encoding]::ASCII)
$extra=@()
if($Interactive){
    if($Fixture){throw 'Interactive requires the guest package, not the host fixture'}
    $common+='/define:SURFACE_INTERACTIVE'
    $extra+=Join-Path $PSScriptRoot 'Vitals.cs'
}
if($Automation){
    $wpf=Join-Path (Split-Path $csc) 'WPF'
    $common+=@('/define:SURFACE_UIA',"/r:$wpf\UIAutomationClient.dll","/r:$wpf\UIAutomationTypes.dll","/r:$wpf\WindowsBase.dll")
    $extra+=Join-Path $PSScriptRoot 'UiaProjection.cs'
}
if($Fixture){$common+=@('/target:exe','/define:SURFACE_FIXTURE','/debug')}
else {$common+=@('/target:winexe')}
& $csc @common "/out:$experiment" (Join-Path $PSScriptRoot 'NativeSurface.cs') (Join-Path $PSScriptRoot 'SurfaceCheck.cs') @extra
if($LASTEXITCODE -ne 0){throw 'Experiment build failed'}
if($Fixture){
    Push-Location $dest
    try {
        & $experiment
        if($LASTEXITCODE -ne 0 -or [IO.File]::ReadAllText((Join-Path $dest 'report.bin')) -cne "ORCHID 42`n"){throw 'Surface fixture failed'}
    } finally {Pop-Location}
    Write-Output 'Private process and control checks passed'
}
