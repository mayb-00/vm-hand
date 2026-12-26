param([Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
$dest=[IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $dest) { throw 'New output directory required' }
[IO.Directory]::CreateDirectory($dest) | Out-Null
$fw=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$csc=Join-Path $fw 'csc.exe'
$common=@('/nologo','/platform:x64','/warnaserror+','/optimize+','/codepage:65001','/r:System.Security.dll')
$mks=@((Join-Path $PSScriptRoot 'Mks.cs'),(Join-Path $PSScriptRoot 'SignIn.cs'))
$exchange=Join-Path $PSScriptRoot 'Exchange.cs'
$workspace=Join-Path $PSScriptRoot 'Workspace.cs'
$permit=Join-Path $PSScriptRoot 'Permit.cs'
$store=Join-Path $PSScriptRoot 'LocalStore.cs'
$facts=Join-Path $PSScriptRoot 'Facts.cs'
$trial=Join-Path $dest 'FixedTrial.exe'
$guest=Join-Path $PSScriptRoot '..\guest'
& $csc @common '/target:winexe' "/out:$trial" '/r:System.IO.Compression.dll' (Join-Path $guest 'Project.cs') (Join-Path $guest 'Trial.cs') (Join-Path $guest 'ConsoleState.cs') (Join-Path $guest 'Batch.cs') (Join-Path $guest 'ControlRoute.cs') (Join-Path $guest 'LabForm.cs') (Join-Path $guest 'Vitals.cs') (Join-Path $guest 'JobScope.cs')
if ($LASTEXITCODE) {throw 'Trial build failed'}
$resource="/resource:$trial,VMHand.FixedTrial"
$test=Join-Path $dest 'StoreChecks.exe'
& $csc @common "/out:$test" $resource $store $facts $exchange $workspace $permit $mks (Join-Path $PSScriptRoot 'Checks.cs')
if ($LASTEXITCODE) {throw 'Fixture build failed'}
& $test $dest
if ($LASTEXITCODE) {throw 'Fixture failed'}
$wpf=Join-Path $fw 'WPF'
$app=Join-Path $dest 'VMHand.Local.exe'
& $csc @common '/target:winexe' "/out:$app" $resource "/r:$wpf\PresentationCore.dll" "/r:$wpf\PresentationFramework.dll" "/r:$wpf\WindowsBase.dll" '/r:System.Xaml.dll' $store $facts $exchange $workspace $permit $mks (Join-Path $PSScriptRoot 'Workstation.cs') (Join-Path $PSScriptRoot 'Snapshots.cs') (Join-Path $PSScriptRoot 'Inventory.cs') (Join-Path $PSScriptRoot 'Entry.cs') (Join-Path $PSScriptRoot 'GuestEntry.cs')
if ($LASTEXITCODE) {throw 'Operator build failed'}
$terminal=Join-Path $dest 'VMHand.Mks.exe'
& $csc @common '/define:MKS_EXE' "/out:$terminal" $store $facts $exchange $workspace $permit $mks
if ($LASTEXITCODE) {throw 'Console client build failed'}
