param([Parameter(Mandatory)][string]$Target,[Parameter(Mandatory)][string]$Sha256,[Parameter(Mandatory)][string]$Output,[switch]$Automation)
$ErrorActionPreference='Stop'
if ($Sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $Target -notmatch '\.exe\z' -or (Test-Path -LiteralPath $Output)) {throw 'Invalid discovery package'}
$file=Get-Item -LiteralPath $Target
if ($file.Length -lt 1 -or $file.Length -gt 15MB) {throw 'Invalid image size'}
if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $Sha256) {throw 'Image mismatch'}
$dir=(New-Item -ItemType Directory -Path $Output).FullName
$image=Join-Path $dir 'Target.exe'
[IO.File]::Copy($file.FullName,$image,$false)
if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ne $Sha256) {throw 'Copy mismatch'}
[IO.File]::WriteAllText((Join-Path $dir 'approved.sha256'),$Sha256,[Text.Encoding]::ASCII)
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$program=Join-Path $dir 'Experiment.exe'
$extra=@()
if ($Automation) {
    $wpf=Join-Path (Split-Path $csc) 'WPF'
    $extra=@('/define:SURFACE_UIA',"/r:$wpf\UIAutomationClient.dll","/r:$wpf\UIAutomationTypes.dll","/r:$wpf\WindowsBase.dll",(Join-Path $PSScriptRoot 'UiaProjection.cs'))
}
& $csc /nologo /platform:x64 /optimize+ /warnaserror+ /define:SURFACE_INTERACTIVE "/out:$program" @extra (Join-Path $PSScriptRoot 'Discover.cs') (Join-Path $PSScriptRoot 'NativeSurface.cs') (Join-Path $PSScriptRoot 'Vitals.cs')
if ($LASTEXITCODE -ne 0) {throw 'Discovery build failed'}
