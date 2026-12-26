param([Parameter(Mandatory)][string]$Target,[Parameter(Mandatory)][string]$Sha256,[Parameter(Mandatory)][string]$Output,[switch]$Automation,[string]$CheckboxPlan,[switch]$DisposableTarget,[switch]$RequireOwnedStartup,[string]$PublicRenderSha256)
$ErrorActionPreference='Stop'
if ($Sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $Target -notmatch '\.exe\z' -or (Test-Path -LiteralPath $Output)) {throw 'Invalid discovery package'}
$render=$PSBoundParameters.ContainsKey('PublicRenderSha256')
if ($render -and ($PublicRenderSha256 -cne $Sha256 -or -not $DisposableTarget -or $Automation -or $RequireOwnedStartup -or $PSBoundParameters.ContainsKey('CheckboxPlan'))) {throw 'Separate reviewed public target required'}
if ($RequireOwnedStartup -and (-not $DisposableTarget -or (-not $Automation -and -not $CheckboxPlan))) {throw 'Startup observation requires a disposable UIA target'}
if ($PSBoundParameters.ContainsKey('CheckboxPlan')) {
    if (-not $DisposableTarget -or $Automation -or -not $CheckboxPlan) {throw 'Checkbox mode requires an approved disposable target'}
} elseif ($DisposableTarget -and -not $RequireOwnedStartup -and -not $render) {throw 'Unexpected disposable mode'}
$file=Get-Item -LiteralPath $Target
if ($file.Length -lt 1 -or $file.Length -gt 15MB) {throw 'Invalid image size'}
# PowerShell 5 may inherit a PS7-only module path on CI hosts. Do not depend on Get-FileHash.
function Test-ImageDigest([string]$Path) {
    $hash=[Security.Cryptography.SHA256]::Create()
    try {
        $stream=[IO.File]::OpenRead($Path)
        try { return [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','') -eq $Sha256 }
        finally { $stream.Dispose() }
    } finally { $hash.Dispose() }
}
if (-not (Test-ImageDigest $file.FullName)) {throw 'Image mismatch'}
$dir=(New-Item -ItemType Directory -Path $Output).FullName
$image=Join-Path $dir 'Target.exe'
[IO.File]::Copy($file.FullName,$image,$false)
if (-not (Test-ImageDigest $image)) {throw 'Copy mismatch'}
[IO.File]::WriteAllText((Join-Path $dir 'approved.sha256'),$Sha256,[Text.Encoding]::ASCII)
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$program=Join-Path $dir 'Experiment.exe'
$extra=@()
if ($render) { $extra+=@('/define:SURFACE_VISUAL','/r:System.Drawing.dll',(Join-Path $PSScriptRoot 'PublicRender.cs')) }
if ($RequireOwnedStartup) { $extra+=@('/define:REQUIRE_OWNED_STARTUP') }
if ($CheckboxPlan) {
    $plan=Get-Item -LiteralPath $CheckboxPlan
    if ($plan.Length -lt 1 -or $plan.Length -gt 512) {throw 'Invalid checkbox plan'}
    [IO.File]::Copy($plan.FullName,(Join-Path $dir 'checkbox.tsv'),$false)
    $extra+=@('/define:SURFACE_CHECKBOX')
}
if ($Automation -or $CheckboxPlan) {
    $wpf=Join-Path (Split-Path $csc) 'WPF'
    $extra+=@('/define:SURFACE_UIA',"/r:$wpf\UIAutomationClient.dll","/r:$wpf\UIAutomationTypes.dll","/r:$wpf\WindowsBase.dll",(Join-Path $PSScriptRoot 'UiaProjection.cs'))
}
& $csc /nologo /platform:x64 /optimize+ /warnaserror+ /define:SURFACE_INTERACTIVE "/out:$program" @extra (Join-Path $PSScriptRoot 'Discover.cs') (Join-Path $PSScriptRoot 'NativeSurface.cs') (Join-Path $PSScriptRoot 'Vitals.cs')
if ($LASTEXITCODE -ne 0) {throw 'Discovery build failed'}
