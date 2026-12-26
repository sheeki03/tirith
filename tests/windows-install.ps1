param([string]$ActivationProfile)

$ErrorActionPreference = 'Stop'

# The Rust fixture supplies a generated script, never the host's $PROFILE.
# Dot-source real init output in a fresh script host. Even a second source
# must actually reach the hook, discard stale labels, and stay noninteractive.
if ($PSBoundParameters.ContainsKey('ActivationProfile')) {
    $startup = [Environment]::GetCommandLineArgs()
    if ($startup -notcontains '-NoProfile' -or $startup -notcontains '-NonInteractive') {
        throw 'Activation fixture requires -NoProfile -NonInteractive'
    }
    # Limit module discovery to this host installation, not Documents.
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    $before = (Get-FileHash -LiteralPath $ActivationProfile -Algorithm SHA256).Hash
    $observations = foreach ($attempt in 1..2) {
        $global:TIRITH_STATUS = 'not-evaluated'
        $env:TIRITH_INTEGRATION_VERSION = 'inherited'
        $env:TIRITH_INTEGRATION_SHELL = 'inherited'
        . $ActivationProfile
        [pscustomobject]@{
            status = $global:TIRITH_STATUS
            loaded = $global:_TIRITH_PS_LOADED
            version = $env:TIRITH_INTEGRATION_VERSION
            shell = $env:TIRITH_INTEGRATION_SHELL
        }
    }
    if ((Get-FileHash -LiteralPath $ActivationProfile -Algorithm SHA256).Hash -cne $before) {
        throw 'Evaluating the fixture rewrote the profile'
    }
    ConvertTo-Json -InputObject $observations -Compress
    return
}

$previousLibraryMode = $env:TIRITH_INSTALL_PS_LIB
try {
    $env:TIRITH_INSTALL_PS_LIB = '1'
    . "$PSScriptRoot/../packaging/windows/install.ps1"
} finally {
    $env:TIRITH_INSTALL_PS_LIB = $previousLibraryMode
}

$asset = [pscustomobject]@{
    name = 'tirith-x86_64-pc-windows-msvc.zip'
    browser_download_url = 'https://example.invalid/windows.zip'
}
$release = [pscustomobject]@{
    tag_name = 'v0.4.2'
    assets = @([pscustomobject]@{ name = 'Windows-unrelated.zip' }, $asset)
}
$selected = Get-TirithWindowsReleaseAsset $release
if ($selected.browser_download_url -ne $asset.browser_download_url) {
    throw 'Canonical Windows archive was not selected'
}
foreach ($assetCount in @(0, 2)) {
    $fixtureAssets = @()
    if ($assetCount -eq 2) {
        $fixtureAssets = @($asset, $asset)
    }
    $rejected = $false
    try {
        Get-TirithWindowsReleaseAsset ([pscustomobject]@{ assets = $fixtureAssets }) | Out-Null
    } catch {
        $rejected = $true
    }
    if (!$rejected) {
        throw 'Missing or duplicate Windows assets were accepted'
    }
}
$identity = Get-TirithReleaseCertificateIdentity 'v0.4.2'
if ($identity -cne 'https://github.com/sheeki03/tirith/.github/workflows/release.yml@refs/tags/v0.4.2') {
    throw 'Certificate identity is not bound to the selected release tag'
}
foreach ($tag in @('threatdb-2026-09-12', 'main', 'v0.4.2/../../main', '')) {
    $rejected = $false
    try {
        Get-TirithReleaseCertificateIdentity $tag | Out-Null
    } catch {
        $rejected = $true
    }
    if (!$rejected) {
        throw "Invalid release tag was accepted: $tag"
    }
}
# Parse the actual printed commands in the host, rather than executing
# setup (which can select the real Windows Known Folder despite a fake HOME).
$fixtureRoot = [IO.Path]::Combine([IO.Path]::GetTempPath(), [guid]::NewGuid().ToString('N'))
try {
    $directory = [IO.Path]::Combine($fixtureRoot, "Owner's `$Tools [test]")
    [void][IO.Directory]::CreateDirectory($directory)
    $image = [IO.Path]::Combine($directory, 'tirith.exe')
    [IO.File]::WriteAllText($image, 'inert fixture')
    $commands = Get-TirithPowerShellCommands $image
    $family = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell' } else { 'pwsh' }
    foreach ($entry in @(
        @{ Command = $commands.Setup; Arguments = "setup shell --shell $family" },
        @{ Command = $commands.Doctor; Arguments = 'doctor' }
    )) {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($entry.Command, [ref]$tokens, [ref]$errors)
        $statements = $ast.EndBlock.Statements
        $call = $statements[0].PipelineElements[0]
        if ($errors.Count -or $statements.Count -ne 1 -or $statements[0].PipelineElements.Count -ne 1 -or
            $call.GetCommandName() -cne $image -or $call.Redirections.Count -or
            (($call.CommandElements | Select-Object -Skip 1) -join ' ') -cne $entry.Arguments) {
            throw 'Installer guidance did not select exactly the extracted image and requested host'
        }
    }
    # A new installation and an upgrade end with different steps.
    $newSteps = @(Get-TirithNextSteps $image $false)
    $upgradeSteps = @(Get-TirithNextSteps $image $true)
    foreach ($steps in @($newSteps, $upgradeSteps)) {
        if ($steps -cnotcontains "  $($commands.Doctor)" -or
            $steps -cnotcontains "  $($commands.Setup) --remove" -or
            @($steps -match 'Invoke-Expression|eval ').Count) {
            throw 'Installer steps lost the check or removal command, or evaluate init output'
        }
    }
    if ($newSteps -cnotcontains "  $($commands.Setup)" -or
        $newSteps -ccontains "  $($commands.Setup) --force" -or
        @($newSteps -match 'agent hooks').Count) {
        throw 'A new installation must print the plain setup command'
    }
    if ($upgradeSteps -cnotcontains "  $($commands.Setup) --force" -or
        $upgradeSteps -ccontains "  $($commands.Setup)" -or
        @($upgradeSteps -match 'agent hooks').Count -ne 1) {
        throw 'An upgrade must ask for approval of the new program and name the agent hooks'
    }
    [IO.File]::Delete($image)
    foreach ($missing in @($image, 'tirith.exe')) {
        $rejected = $false
        try { Get-TirithPowerShellCommands $missing | Out-Null } catch { $rejected = $true }
        if (!$rejected) { throw 'Installer guidance accepted a missing or relative executable' }
    }
} finally {
    if ([IO.Directory]::Exists($fixtureRoot)) { [IO.Directory]::Delete($fixtureRoot, $true) }
}
Write-Output 'PASS: Windows installer resolves canonical assets and binds signature identity without installation or elevation'
