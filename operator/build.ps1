param([Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $dest) { throw 'New output directory required' }
[IO.Directory]::CreateDirectory($dest) | Out-Null
$fw=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$csc=Join-Path $fw 'csc.exe'
$common=@('/nologo','/platform:x64','/warnaserror+','/optimize+','/codepage:65001','/r:System.Security.dll')
$exchange=Join-Path $PSScriptRoot 'Exchange.cs'
$store=Join-Path $PSScriptRoot 'LocalStore.cs'
$facts=Join-Path $PSScriptRoot 'Facts.cs'
$test=Join-Path $dest 'StoreChecks.exe'
& $csc @common "/out:$test" $store $facts $exchange (Join-Path $PSScriptRoot 'Checks.cs')
if ($LASTEXITCODE) {throw 'Fixture build failed'}
& $test $dest
if ($LASTEXITCODE) {throw 'Fixture failed'}
$wpf=Join-Path $fw 'WPF'
$app=Join-Path $dest 'VMHand.Local.exe'
& $csc @common '/target:winexe' "/out:$app" "/r:$wpf\PresentationCore.dll" "/r:$wpf\PresentationFramework.dll" "/r:$wpf\WindowsBase.dll" '/r:System.Xaml.dll' $store $facts $exchange (Join-Path $PSScriptRoot 'Workstation.cs') (Join-Path $PSScriptRoot 'Entry.cs') (Join-Path $PSScriptRoot 'GuestEntry.cs')
if ($LASTEXITCODE) {throw 'Operator build failed'}
