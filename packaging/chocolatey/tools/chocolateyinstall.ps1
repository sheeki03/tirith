$ErrorActionPreference = 'Stop'

$packageName = 'tirith'
$toolsDir = "$(Split-Path -Parent $MyInvocation.MyCommand.Definition)"

# Version and checksum templated by CI
$version = '0.3.0'
$checksum = 'PLACEHOLDER'

$url = "https://github.com/sheeki03/tirith/releases/download/v$version/tirith-x86_64-pc-windows-msvc.zip"

$packageArgs = @{
  packageName    = $packageName
  unzipLocation  = $toolsDir
  url64bit       = $url
  checksum64     = $checksum
  checksumType64 = 'sha256'
}

Install-ChocolateyZipPackage @packageArgs

# Add to PATH via shim (Chocolatey handles this automatically for .exe in tools/)

# Print the next steps, never run them. Setup must name the installed program
# itself, not the shim. PowerShell also reads typographic apostrophes as quotes.
$tirithExe = [IO.Path]::Combine($toolsDir, 'tirith.exe') -replace '[\x27\u2018-\u201b]', '$0$0'
Write-Host ''
Write-Host 'No PowerShell profile was changed. Tirith does not check PowerShell commands until you activate it.'
Write-Host 'Review and remove any old manual Tirith init line first.'
Write-Host 'Then run this in a normal PowerShell window, as the user who will use it:'
Write-Host "  & '$tirithExe' setup shell --shell pwsh"
Write-Host 'In Windows PowerShell 5.1, write --shell powershell instead.'
Write-Host 'After an upgrade that you wanted, add --force to approve the new program.'
Write-Host 'Then open a new PowerShell window and run:'
Write-Host "  & '$tirithExe' doctor"
Write-Host 'After an upgrade, it also names the agent hooks that need a refresh.'
