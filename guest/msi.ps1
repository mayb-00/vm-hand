param([Parameter(Mandatory=$true)][string]$Output,[switch]$LaunchChanges,[string]$UseReviewedProduct,[string]$ProductSha256,[string]$ApproveVerifiedRemoval)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $dest){throw 'Use a new output folder'}
$use=$PSBoundParameters.ContainsKey('UseReviewedProduct') -or $PSBoundParameters.ContainsKey('ProductSha256')
if($use -ne $PSBoundParameters.ContainsKey('ApproveVerifiedRemoval') -or
   ($use -and $ApproveVerifiedRemoval -cne $ProductSha256)){throw 'Explicit verified removal approval required'}
if($use) {
    if(-not $LaunchChanges -or -not $UseReviewedProduct -or $ProductSha256 -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Explicit reviewed product required'}
    $spec=[IO.Path]::GetFullPath($UseReviewedProduct)
    if($spec.Contains(',') -or ([IO.FileInfo]$spec).Length -gt 512){throw 'Invalid specification'}
    $bytes=[IO.File]::ReadAllBytes($spec)
    $hash=[Security.Cryptography.SHA256]::Create()
    try {if([BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() -cne $ProductSha256){throw 'Manifest mismatch'}} finally {$hash.Dispose()}
}
New-Item -ItemType Directory -Path $dest | Out-Null
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe=Join-Path $dest 'Experiment.exe'
$extra=@()
if($LaunchChanges) {
    $extra=@('/define:EXTENDED_LAUNCH','/r:Microsoft.CSharp.dll',(Join-Path $PSScriptRoot 'LaunchCounts.cs'))
}
if($use) {
    $extra+=@('/define:USE_PRODUCT',"/resource:$spec,ReviewedProduct$ProductSha256",(Join-Path $PSScriptRoot 'ProcessCounts.cs'))
}
& $csc /nologo /warnaserror+ /target:winexe /platform:x64 /optimize+ "/out:$exe" @extra (Join-Path $PSScriptRoot 'MsiRoundtrip.cs') (Join-Path $PSScriptRoot 'ChangeCounts.cs') (Join-Path $PSScriptRoot 'Vitals.cs')
if($LASTEXITCODE -ne 0){throw 'MSI experiment build failed'}
Write-Output 'Collector built, no installation executed. Review the complete package before staging.'
