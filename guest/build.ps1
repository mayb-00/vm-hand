[CmdletBinding()]
param([Parameter(Mandatory)][string]$Output, [switch]$Disc)
$ErrorActionPreference='Stop'
function Digest([string]$File) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($File)
        try { [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
        finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}
$csc=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$dest=[IO.Path]::GetFullPath($Output)
if(Test-Path -LiteralPath $dest){throw 'New output directory required'}
New-Item -ItemType Directory -Path $dest | Out-Null
$common=@('/nologo','/platform:x64','/warnaserror+','/optimize+',(Join-Path $PSScriptRoot 'Panel.cs'),(Join-Path $PSScriptRoot 'Session.cs'),(Join-Path $PSScriptRoot 'Jobs.cs'),(Join-Path $PSScriptRoot 'JobScope.cs'),(Join-Path $PSScriptRoot 'IdentityOnce.cs'),(Join-Path $PSScriptRoot 'Vitals.cs'))
$test=Join-Path $dest 'Checks.exe'
& $csc "/out:$test" '/main:VmHand.Checks' '/define:FIXTURE' @common (Join-Path $PSScriptRoot 'Checks.cs') (Join-Path $PSScriptRoot 'ControlRoute.cs') (Join-Path $PSScriptRoot 'LabForm.cs') (Join-Path $PSScriptRoot 'Trial.cs') (Join-Path $PSScriptRoot 'ConsoleState.cs') (Join-Path $PSScriptRoot 'Batch.cs') '/r:System.IO.Compression.dll' (Join-Path $PSScriptRoot 'Project.cs')
if ($LASTEXITCODE) { throw 'Fixture compile failed' }
& $test
if ($LASTEXITCODE) { throw 'Fixture validation failed' }
& $test '--private-form'
if ($LASTEXITCODE) { throw 'Private form verification failed' }
$agent=Join-Path $dest 'PANEL.EXE'
& $csc "/out:$agent" '/main:VmHand.Program' @common
if ($LASTEXITCODE) { throw 'Panel compile failed' }
Digest $agent
if ($Disc) {
    $stage = Join-Path $dest 'disc'
    New-Item -ItemType Directory -Path $stage | Out-Null
    [IO.File]::Copy($agent, (Join-Path $stage 'PANEL.EXE'), $false)
    Add-Type -Path (Join-Path $PSScriptRoot 'Disc.cs')
    $fs = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fs.ChooseImageDefaultsForMediaType(2)
    $fs.FileSystemsToCreate=1
    $fs.VolumeName='VMHAND'
    $fs.Root.AddTree($stage,$false)
    $image=$fs.CreateResultImage()
    $iso=Join-Path $dest 'VMHAND.ISO'
    [VmHand.Disc]::Save($image.ImageStream,([long]$image.TotalBlocks*$image.BlockSize),$iso)
    Digest $iso
}
