$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'windows-test-common.ps1')
. (Join-Path $PSScriptRoot 'windows-compiler-tools.ps1')
Add-Type -Path (Join-Path $PSScriptRoot 'windows-test-process.cs')
$passed = 0
function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Assert-Refuses([scriptblock]$Action, [string]$Message) {
    $refused = $false
    try { & $Action | Out-Null } catch { $refused = $true }
    Assert-True $refused $Message
}

$compilerPlan = Get-CiCompilerToolPlan
Assert-True ($compilerPlan.Tools.Count -eq 3) 'Compiler tool inventory changed'
foreach ($entry in @(@('CC', 'clang-cl.exe'), @('CXX', 'clang-cl.exe'), @('AR', 'llvm-lib.exe'))) {
    foreach ($name in @(($entry[0] + '_x86_64-pc-windows-msvc'), ($entry[0] + '_x86_64_pc_windows_msvc'), ('HOST_' + $entry[0]), ('TARGET_' + $entry[0]), $entry[0])) {
        Assert-True ($compilerPlan.Environment[$name] -ceq ('C:\Program Files\LLVM\bin\' + $entry[1])) ('Compiler environment omitted ' + $name)
    }
}
Assert-True ($compilerPlan.Environment['CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER'] -ceq 'C:\Program Files\LLVM\bin\lld-link.exe') 'Rust linker selection changed'
Assert-True ($compilerPlan.Environment['CARGO_ENCODED_RUSTFLAGS'] -ceq '-Clinker=C:\Program Files\LLVM\bin\lld-link.exe') 'Encoded linker argument split its path'
Assert-True ($compilerPlan.Environment['CARGO_ENCODED_RUSTDOCFLAGS'] -ceq $compilerPlan.Environment['CARGO_ENCODED_RUSTFLAGS']) 'Doctest linker differs'
Assert-True ($compilerPlan.Environment['RUSTC_WRAPPER'] -ceq '' -and $compilerPlan.Environment['RUSTC_WORKSPACE_WRAPPER'] -ceq '') 'Ambient compiler wrapper accepted'
Assert-True ($compilerPlan.CargoArguments.Count -eq 0 -and $null -eq $compilerPlan.Environment['CARGO_BUILD_TARGET']) 'Compiler profile did not retain native host build mode'
Assert-True ($compilerPlan.Environment['RUSTUP_TOOLCHAIN'] -ceq 'stable-x86_64-pc-windows-msvc') 'Project Rust toolchain preference accepted'
$passed++
$tool = $compilerPlan.Tools[0]
$toolPin = [ordered]@{ path = $tool.path; size = 100; sha256 = ('a' * 64) }
$toolOutput = "clang version 20.1.8`nTarget: x86_64-pc-windows-msvc`n"
Assert-CiCompilerToolIdentity $tool $toolPin '20.1.8' $toolOutput
$passed++
foreach ($index in @(1, 2)) {
    $otherTool = $compilerPlan.Tools[$index]
    $otherPin = [ordered]@{ path = $otherTool.path; size = 100; sha256 = ('b' * 64) }
    $otherOutput = if ($index -eq 1) { "OVERVIEW: LLVM Lib`nUSAGE: llvm-lib [options] file...`n" } else { 'LLD 20.1.8' }
    Assert-CiCompilerToolIdentity $otherTool $otherPin '20.1.8' $otherOutput
    Assert-Refuses { Assert-CiCompilerToolIdentity $otherTool $otherPin '20.1.8' 'unrelated tool' } 'Wrong LLVM driver accepted'
    $passed += 2
}
foreach ($bad in @('0.0.0', '', '20.1.9')) {
    Assert-Refuses { Assert-CiCompilerToolIdentity $tool $toolPin $bad $toolOutput } 'Missing or inconsistent tool version accepted'
    $passed++
}
Assert-Refuses { Assert-CiCompilerToolIdentity $tool $toolPin '20.1.8' 'unrelated tool' } 'Wrong compiler driver accepted'
Assert-Refuses { Assert-CiCompilerToolIdentity $tool $toolPin '20.1.8' $toolOutput.Replace('x86_64-pc-windows-msvc', 'x86_64-w64-windows-gnu') } 'Wrong compiler target accepted'
$toolPin.path = 'C:\project\clang-cl.exe'
Assert-Refuses { Assert-CiCompilerToolIdentity $tool $toolPin '20.1.8' $toolOutput } 'Project compiler path accepted'
$passed += 3
if (-not $IsWindows) {
    Assert-Refuses { Get-CiCompilerTools '' '' $null } 'Non-Windows compiler profile accepted'
    $passed++
}

$names = @(
    'activity_starts_with_newest_checks_and_pages_older_without_shifting_on_append',
    'real_service_reuses_identity_and_rejects_unauthorized_mutations',
    'browser_profile_plan_is_read_only_until_apply_and_retries_keep_identity',
    'no_change_request_remains_immutable_after_policy_drift',
    'trickled_body_hits_overall_deadline_without_saving_a_plan',
    'explicit_project_review_is_inert_and_revalidates_retained_files',
    'threatdb_refresh_is_a_guarded_write_and_lifecycle_writes_are_gone',
    'browser_npm_inspection_and_comparison_are_project_scoped_and_inert',
    'real_service_reports_writer_failure_even_when_no_history_record_was_saved'
)
$list = ($names | ForEach-Object { $_ + ': test' }) -join "`n"
Assert-True (@(Get-CiTestNames $list).Count -eq 9) 'Exact dashboard inventory was not preserved'
$passed++
Assert-Refuses { Get-CiTestNames (($names[0..7] | ForEach-Object { $_ + ': test' }) -join "`n") } 'Missing test accepted'
Assert-Refuses { Get-CiTestNames ($list + "`n" + $names[0] + ': test') } 'Duplicated test accepted'
Assert-Refuses { Get-CiTestNames ($list + "`nmalformed test declaration") } 'Malformed listing accepted'
$passed += 3
$stdout = (($names | ForEach-Object { 'test ' + $_ + ' ... ok' }) -join "`n") + "`n`ntest result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s`n"
$result = [pscustomobject]@{
    ExitCode = 0; TimedOut = $false; OutputOverflow = $false; Stdout = $stdout; Stderr = '';
    NativeJob = $true; JobEmpty = $true; LeaderReaped = $true; OutputDrained = $true;
    DescendantsLeaked = $false; Error = ''; CleanupError = ''
}
Assert-True ((Assert-CiDashboardResult $result $names).passed -eq 9) 'Full dashboard success rejected'
$passed++
foreach ($bad in @(
    $stdout.Replace('9 passed; 0 failed; 0 ignored', '8 passed; 0 failed; 1 ignored'),
    $stdout.Replace('0 filtered out', '1 filtered out'),
    $stdout.Replace('test result: ok.', 'test result: FAILED.'),
    $stdout.Replace(('test ' + $names[0] + ' ... ok'), ''),
    ($stdout + $stdout)
)) {
    $result.Stdout = $bad
    Assert-Refuses { Assert-CiDashboardResult $result $names } 'Incomplete or malformed result accepted'
    $passed++
}
$result.Stdout = $stdout
$result.OutputOverflow = $true
Assert-Refuses { Assert-CiDashboardResult $result $names } 'Truncated output accepted'
$passed++

# These portable fixtures test the actual controller predicate. A runner error
# maps to exit -1, so matching refusal text must never hide missing cleanup.
$result.OutputOverflow = $false
$refusal = $result.PSObject.Copy()
$refusal.ExitCode = 1
$refusal.Stdout = ''
$refusal.Stderr = 'open the dashboard from a normal, non-administrator terminal'
Assert-CiElevatedDashboardRefusal $refusal
$passed++
foreach ($fault in @(
    @{ name = 'NativeJob'; value = $false },
    @{ name = 'JobEmpty'; value = $false },
    @{ name = 'LeaderReaped'; value = $false },
    @{ name = 'OutputDrained'; value = $false },
    @{ name = 'DescendantsLeaked'; value = $true },
    @{ name = 'Error'; value = 'process launch failed' },
    @{ name = 'CleanupError'; value = 'owned descendant cleanup failed' }
)) {
    $failedRefusal = $refusal.PSObject.Copy()
    $failedRefusal.ExitCode = -1
    $failedRefusal.($fault.name) = $fault.value
    Assert-Refuses { Assert-CiElevatedDashboardRefusal $failedRefusal } ("Refusal text hid a native failure: " + $fault.name)
    $failedSuccess = $result.PSObject.Copy()
    $failedSuccess.($fault.name) = $fault.value
    Assert-Refuses { Assert-CiDashboardResult $failedSuccess $names } ("Dashboard success hid a native failure: " + $fault.name)
    $passed += 2
}
foreach ($name in @('TimedOut', 'OutputOverflow')) {
    $failedRefusal = $refusal.PSObject.Copy()
    $failedRefusal.$name = $true
    Assert-Refuses { Assert-CiElevatedDashboardRefusal $failedRefusal } ("Refusal text hid a process bound: " + $name)
    $passed++
}
$failedRefusal = $refusal.PSObject.Copy()
$failedRefusal.ExitCode = 0
Assert-Refuses { Assert-CiElevatedDashboardRefusal $failedRefusal } 'Zero exit accepted as product refusal'
$failedRefusal = $refusal.PSObject.Copy()
$failedRefusal.Stderr = 'an unrelated failure'
Assert-Refuses { Assert-CiElevatedDashboardRefusal $failedRefusal } 'Unrelated failure accepted as product refusal'
$passed += 2

$tempBase = if ($IsMacOS) { '/private/tmp' } else { [IO.Path]::GetTempPath() }
$temp = Join-Path $tempBase ('tirith-ci-contract-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    Assert-CiCompilerConfiguration $temp
    $passed++
    $configDirectory = Join-Path $temp '.cargo'
    New-Item -ItemType Directory -Path $configDirectory | Out-Null
    foreach ($configName in @('config', 'config.toml')) {
        $configPath = Join-Path $configDirectory $configName
        [IO.File]::WriteAllText($configPath, '[build]')
        try { Assert-Refuses { Assert-CiCompilerConfiguration $temp } 'Project Cargo compiler configuration accepted' }
        finally { Remove-Item -LiteralPath $configPath }
        $passed++
    }
    Remove-Item -LiteralPath $configDirectory -Force
    if ($IsWindows -and $env:GITHUB_ACTIONS -ceq 'true' -and $env:RUNNER_ENVIRONMENT -ceq 'github-hosted') {
        $compilerLeases = [Collections.Generic.List[IO.FileStream]]::new()
        try {
            $nativeTools = Get-CiCompilerTools $temp $temp $compilerLeases
            Assert-True ($nativeTools.Evidence.tools.Count -eq 3) 'Native compiler tool probes were omitted'
            foreach ($entry in $nativeTools.Evidence.tools) {
                Assert-True ($entry.probe.native_job -and $entry.probe.job_empty -and $entry.probe.leader_reaped -and $entry.probe.output_drained -and -not $entry.probe.descendants_leaked) 'Native compiler probe bypassed process cleanup'
            }
        } finally { foreach ($lease in $compilerLeases) { $lease.Dispose() } }
        $passed++
    }
    $workspace = Join-Path ([IO.Path]::GetFullPath($temp)) 'workspace'
    $target = Join-Path $workspace 'target'
    $debug = Join-Path $target 'debug'
    $deps = Join-Path $debug 'deps'
    $rustLibdir = Join-Path ([IO.Path]::GetFullPath($temp)) 'sysroot/lib/rustlib/x86_64-pc-windows-msvc/lib'
    $null = [IO.Directory]::CreateDirectory($rustLibdir)
    $rustOutput = $rustLibdir + "`r`n"
    $dashboard = @{ name = 'control_dashboard'; kind = @('test'); src_path = (Join-Path $workspace 'tirith/tests/control_dashboard.rs') }
    $bin = @{ name = 'tirith'; kind = @('bin'); src_path = (Join-Path $workspace 'tirith/src/main.rs') }
    $core = @{ name = 'tirith_core'; kind = @('lib'); src_path = (Join-Path $workspace 'tirith-core/src/lib.rs') }
    $package = @{ id = 'package#tirith'; name = 'tirith'; manifest_path = (Join-Path $workspace 'tirith/Cargo.toml'); targets = @($dashboard, $bin) }
    $corePackage = @{ id = 'package#tirith-core'; name = 'tirith-core'; manifest_path = (Join-Path $workspace 'tirith-core/Cargo.toml'); targets = @($core) }
    $metadata = [pscustomobject]@{
        workspace_root = $workspace; target_directory = $target; workspace_members = @($package.id, $corePackage.id);
        packages = @($package, $corePackage)
    }
    function New-CiFixtureArtifact($Package, $Target, [bool]$Testing, [string]$Path) {
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
        [IO.File]::WriteAllText($Path, 'immutable fixture executable bytes')
        return @{
            reason = 'compiler-artifact'; executable = $Path; filenames = @([IO.Path]::GetFullPath($Path));
            manifest_path = $Package.manifest_path; package_id = $Package.id; profile = @{ test = $Testing }; target = $Target
        }
    }
    function New-CiFixtureLink([string]$Name, [string]$Path) {
        $null = [IO.Directory]::CreateDirectory($Path)
        return @{
            reason = 'build-script-executed'; package_id = "registry+https://example.invalid/index#$Name@1.0.0";
            out_dir = [IO.Path]::GetFullPath($Path); linked_paths = @(('native=' + $Path))
        }
    }
    function Read-CiFixtureBuild([object[]]$Records, [string]$Libdir = $rustOutput) {
        $messages = ($Records | ForEach-Object { $_ | ConvertTo-Json -Depth 10 -Compress }) -join "`n"
        return Get-CiArtifactInventory $messages $metadata $workspace $Libdir
    }
    # Preserve Cargo's mixed slash spelling on Windows, including the unit
    # separator. There is deliberately no debug/deps tree in this first build.
    $separator = [IO.Path]::DirectorySeparatorChar
    $unit = (Join-Path $debug 'build/tirith') + '/0123456789abcdef' + $separator + 'out'
    $file = $unit + $separator + 'control_dashboard-0123456789abcdef.exe'
    $artifact = New-CiFixtureArtifact $package $dashboard $true $file
    $other = New-CiFixtureArtifact $corePackage $core $true (Join-Path $debug 'build/tirith-core/f1ee70c2e41296c2/out/tirith_core-f1ee70c2e41296c2.exe')
    $cliFile = Join-Path $debug 'tirith.exe'
    $cli = New-CiFixtureArtifact $package $bin $false $cliFile
    $sqlite = New-CiFixtureLink 'libsqlite3-sys' ((Join-Path $debug 'build/libsqlite3-sys') + '/4e136a90b8a1367d' + $separator + 'out')
    $ring = New-CiFixtureLink 'ring' ((Join-Path $debug 'build/ring') + '/6c2732b16cf3815a' + $separator + 'out')
    $sqlite.linked_paths += 'native=' + [IO.Path]::GetFullPath($temp)
    $finished = @{ reason = 'build-finished'; success = $true }
    $currentBuild = @($sqlite, $ring, $cli, $artifact, $other, $finished)
    $pin = Get-CiFilePin $file
    $lease = Open-CiPinnedFile $pin
    $lease.Dispose()
    $passed++
    $pin.sha256 = '0' * 64
    Assert-Refuses { Open-CiPinnedFile $pin } 'Changed input hash accepted'
    $passed++
    $inputs = Read-CiFixtureBuild $currentBuild
    Assert-True ($inputs.artifacts.Count -eq 2 -and $inputs.artifacts[0].executable.path -ceq [IO.Path]::GetFullPath($file) -and
        $inputs.artifacts[1].executable.path -ceq $other.executable) 'Cargo inventory rejected its test target'
    Assert-True ($inputs.cli.path -ceq $cliFile) 'Exact companion CLI discovery failed'
    $runtimePaths = $inputs.runtime_paths
    Assert-True ($runtimePaths.Count -eq 4 -and $runtimePaths[0] -ceq $sqlite.out_dir -and $runtimePaths[1] -ceq $ring.out_dir -and
        $runtimePaths[2] -ceq $debug -and $runtimePaths[3] -ceq $rustLibdir) 'Cargo unit runtime differs without deps'
    $passed += 3
    Assert-Refuses { Read-CiFixtureBuild @($cli, $artifact) } 'Missing build completion accepted'
    Assert-Refuses { Read-CiFixtureBuild ($currentBuild + $finished) } 'Duplicate completion accepted'
    Assert-Refuses { Read-CiFixtureBuild @($cli, $artifact, $artifact, $finished) } 'Duplicate executable accepted'
    Assert-Refuses { Read-CiFixtureBuild @($artifact, $finished) } 'Missing companion CLI accepted'
    Assert-Refuses { Read-CiFixtureBuild @($cli, $cli, $artifact, $finished) } 'Duplicate companion CLI accepted'
    $nestedCli = New-CiFixtureArtifact $package $bin $false (Join-Path $debug 'nested/tirith.exe')
    Assert-Refuses { Read-CiFixtureBuild @($nestedCli, $artifact, $finished) } 'Caller-selected CLI directory accepted'
    $duplicate = New-CiFixtureArtifact $package $dashboard $true (Join-Path $debug 'build/tirith/1111111111111111/out/control_dashboard-1111111111111111.exe')
    Assert-Refuses { Read-CiFixtureBuild @($cli, $artifact, $duplicate, $finished) } 'Ambiguous test target accepted'
    $unbound = $artifact.Clone()
    $unbound.filenames += $artifact.executable
    Assert-Refuses { Read-CiFixtureBuild @($cli, $unbound, $finished) } 'Duplicate filename witness accepted'
    $passed += 8
    foreach ($badPath in @(
        (Join-Path $temp 'outside.exe'),
        (Join-Path $debug 'build/other/0123456789abcdef/out/control_dashboard-0123456789abcdef.exe'),
        (Join-Path $debug 'build/tirith/0123456789abcdef/out/control_dashboard-0123456789abcdee.exe'),
        (Join-Path $debug 'build/tirith/0123456789ABCDEF/out/control_dashboard-0123456789ABCDEF.exe'),
        (Join-Path $debug 'build/tirith/0123456789abcde/out/control_dashboard-0123456789abcde.exe'),
        (Join-Path $debug 'build/tirith/0123456789abcdef/out/other-0123456789abcdef.exe')
    )) {
        $bad = New-CiFixtureArtifact $package $dashboard $true $badPath
        Assert-Refuses { Read-CiFixtureBuild @($cli, $bad, $finished) } 'Foreign or mismatched Cargo test path accepted'
        $passed++
    }
    $traversal = $artifact.Clone()
    $traversal.executable = $unit + '/../out/control_dashboard-0123456789abcdef.exe'
    Assert-Refuses { Read-CiFixtureBuild @($cli, $traversal, $finished) } 'Cargo executable traversal accepted'
    $wrongPackage = $ring.Clone()
    $wrongPackage.package_id = $sqlite.package_id
    Assert-Refuses { Read-CiFixtureBuild @($wrongPackage, $cli, $artifact, $finished) } 'Unrelated native package accepted'
    $wrongOutput = $ring.Clone()
    $wrongOutput.out_dir = $sqlite.out_dir
    Assert-Refuses { Read-CiFixtureBuild @($wrongOutput, $cli, $artifact, $finished) } 'Unbound native link directory accepted'
    Assert-Refuses { Read-CiFixtureBuild @($ring, $ring, $cli, $artifact, $finished) } 'Duplicate native output accepted'
    Assert-Refuses { Read-CiFixtureBuild $currentBuild ($rustOutput + $rustOutput) } 'Ambiguous rustc target-libdir accepted'
    Assert-Refuses { Read-CiFixtureBuild $currentBuild $debug } 'Cargo directory accepted as installed Rust runtime'
    $passed += 6
    $arbitrary = New-CiFixtureLink 'ring' (Join-Path $debug 'native')
    Assert-Refuses { Read-CiFixtureBuild @($arbitrary, $cli, $artifact, $finished) } 'Arbitrary in-target link directory accepted'
    $missing = New-CiFixtureLink 'ring' (Join-Path $debug 'build/ring/2222222222222222/out')
    Remove-Item -LiteralPath $missing.out_dir -Force
    Assert-Refuses { Read-CiFixtureBuild @($missing, $cli, $artifact, $finished) } 'Missing native output silently discarded'
    Assert-Refuses { Read-CiFixtureBuild @($ring, $cli, $finished) } 'Native link alone selected a test layout'
    $passed += 3
    $redirect = Join-Path $debug 'build/ring/ffffffffffffffff'
    $linkType = if ($IsWindows) { 'Junction' } else { 'SymbolicLink' }
    New-Item -ItemType $linkType -Path $redirect -Target ([IO.Path]::GetDirectoryName($ring.out_dir)) | Out-Null
    try {
        $redirected = $ring.Clone()
        $redirected.out_dir = Join-Path $redirect 'out'
        $redirected.linked_paths = @(('native=' + $redirected.out_dir))
        Assert-Refuses { Read-CiFixtureBuild @($redirected, $cli, $artifact, $finished) } 'Reparse-point runtime ancestor accepted'
        $passed++
    } finally { Remove-Item -LiteralPath $redirect -Force }
    $legacyLink = New-CiFixtureLink 'ring' (Join-Path $debug 'build/ring-6c2732b16cf3815a/out')
    $legacy = New-CiFixtureArtifact $package $dashboard $true (Join-Path $deps 'control_dashboard-0123456789abcdef.exe')
    $legacyBuild = @($legacyLink, $cli, $legacy, $finished)
    $legacyPaths = (Read-CiFixtureBuild $legacyBuild).runtime_paths
    Assert-True ($legacyPaths.Count -eq 4 -and $legacyPaths[0] -ceq $legacyLink.out_dir -and $legacyPaths[1] -ceq $deps -and
        $legacyPaths[2] -ceq $debug -and $legacyPaths[3] -ceq $rustLibdir) 'Legacy runtime omitted deps or native output'
    Assert-True ($deps -cnotin (Read-CiFixtureBuild $currentBuild).runtime_paths) 'Stale deps included in unit runtime'
    Assert-Refuses { Read-CiFixtureBuild @($cli, $legacy, $other, $finished) } 'Mixed Cargo test layouts accepted'
    Assert-Refuses { Read-CiFixtureBuild @($legacyLink, $cli, $artifact, $finished) } 'Legacy native output accepted for unit tests'
    Assert-Refuses { Read-CiFixtureBuild @($ring, $cli, $legacy, $finished) } 'Unit native output accepted for legacy tests'
    Remove-Item -LiteralPath $deps -Recurse -Force
    Assert-Refuses { Read-CiFixtureBuild $legacyBuild } 'Missing legacy deps accepted'
    Assert-Refuses { Assert-CiRuntimeDirectories $legacyPaths $rustLibdir } 'Missing deps accepted at dashboard handoff'
    $passed += 7
    $powerShellExecutable = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    $child = [TirithCi.ProcessRunner]::Run($powerShellExecutable, @('-NoProfile', '-NonInteractive', '-Command', '[Console]::Write("bounded"); [Console]::Error.Write("diagnostic"); exit 7'), $temp, $null, 10, 65536)
    Assert-True ($child.ExitCode -eq 7 -and $child.Stdout -eq 'bounded' -and $child.Stderr -eq 'diagnostic') 'Native stdout/stderr/exit capture changed'
    $passed++
    $overflow = [TirithCi.ProcessRunner]::Run($powerShellExecutable, @('-NoProfile', '-NonInteractive', '-Command', 'while ($true) { [Console]::Write("x" * 4096) }'), $temp, $null, 10, 4096)
    Assert-True ($overflow.OutputOverflow -and $overflow.Stdout.Length -le 4096) 'Output overflow did not terminate capture'
    $passed++
    $timeout = [TirithCi.ProcessRunner]::Run($powerShellExecutable, @('-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 60'), $temp, $null, 1, 4096)
    Assert-True $timeout.TimedOut 'Process deadline was not enforced'
    $passed++
    if ($IsWindows) {
        foreach ($nativeResult in @($child, $overflow, $timeout)) {
            Assert-True ($nativeResult.NativeJob -and $nativeResult.JobEmpty -and $nativeResult.LeaderReaped -and
                $nativeResult.OutputDrained -and $nativeResult.CleanupError -ceq '') 'Native process tree or output cleanup was not confirmed'
        }
        $passed++
        # Verify the native argument encoder against the actual Windows process
        # entry point, including trailing slashes, quotes and empty arguments.
        $argumentFixture = Join-Path $temp 'argument fixture.ps1'
        [IO.File]::WriteAllText($argumentFixture, '[Console]::Write((ConvertTo-Json -Compress -InputObject @($args)))')
        $expectedArguments = @('', 'space separated', 'quote"inside', 'C:\path with space\', 'slash\"quote')
        $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $argumentFixture) + $expectedArguments
        $roundtrip = [TirithCi.ProcessRunner]::Run($powerShellExecutable, $arguments, $temp, $null, 10, 65536)
        Assert-True ($roundtrip.ExitCode -eq 0 -and $roundtrip.NativeJob -and $roundtrip.JobEmpty -and
            $roundtrip.OutputDrained -and $roundtrip.CleanupError -ceq '') 'Native argument fixture failed'
        $observed = @($roundtrip.Stdout | ConvertFrom-Json)
        Assert-True ($observed.Count -eq $expectedArguments.Count) 'Native argv count changed'
        for ($i = 0; $i -lt $observed.Count; $i++) { Assert-True ($observed[$i] -ceq $expectedArguments[$i]) 'Native argument bytes changed' }
        $passed++

        $leaf = Join-Path $temp 'long-lived-leaf.ps1'
        $leader = Join-Path $temp 'exiting-leader.ps1'
        $pidFile = Join-Path $temp 'descendant.json'
        $readyFile = Join-Path $temp 'descendant-ready'
        [IO.File]::WriteAllText($leaf, @'
param([string]$Ready)
[Console]::WriteLine('descendant retains stdout')
[Console]::Error.WriteLine('descendant retains stderr')
[IO.File]::WriteAllText($Ready, 'ready')
Start-Sleep -Seconds 60
'@)
        [IO.File]::WriteAllText($leader, @'
param([string]$PowerShell, [string]$Leaf, [string]$PidFile, [string]$Ready)
$ErrorActionPreference = 'Stop'
$start = [Diagnostics.ProcessStartInfo]::new($PowerShell)
$start.UseShellExecute = $false
foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $Leaf, $Ready)) { $start.ArgumentList.Add($argument) }
$descendant = [Diagnostics.Process]::Start($start)
[IO.File]::WriteAllText($PidFile, (@{ pid = $descendant.Id; creation_ticks = $descendant.StartTime.ToUniversalTime().Ticks } | ConvertTo-Json -Compress))
$deadline = [DateTime]::UtcNow.AddSeconds(5)
while (-not [IO.File]::Exists($Ready)) {
    if ([DateTime]::UtcNow -ge $deadline) { throw 'Descendant did not reach its ready point' }
    Start-Sleep -Milliseconds 10
}
[Console]::WriteLine('leader exits before descendant')
exit 0
'@)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $orphan = [TirithCi.ProcessRunner]::Run($powerShellExecutable,
            @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $leader, $powerShellExecutable, $leaf, $pidFile, $readyFile),
            $temp, $null, 15, 65536)
        Assert-True ($orphan.ExitCode -ne 0 -and -not $orphan.TimedOut -and $orphan.DescendantsLeaked -and
            $orphan.NativeJob -and $orphan.JobEmpty -and $orphan.LeaderReaped -and $orphan.OutputDrained -and
            $orphan.CleanupError -ceq '') 'Exited leader left its descendant or output pipes alive, or leak passed as success'
        Assert-True ($clock.Elapsed.TotalSeconds -lt 35) 'Exited-leader cleanup exceeded its bound'
        Assert-True ($orphan.Stdout.Contains('descendant retains stdout') -and $orphan.Stdout.Contains('leader exits before descendant') -and
            $orphan.Stderr.Contains('descendant retains stderr')) 'Real descendant did not inherit both output channels'
        $identity = [IO.File]::ReadAllText($pidFile) | ConvertFrom-Json
        Assert-True ($orphan.LeaderExitCode -eq 0 -and $orphan.ExitCode -ne 0 -and $orphan.ProcessId -gt 0) 'Cleanup failure lost the original leader result'
        $diagnostic = $orphan.BeforeCleanup
        Assert-True ($null -ne $diagnostic -and $diagnostic.Reason -ceq 'descendant-grace-exceeded' -and
            $diagnostic.AccountingActiveProcesses -ge 1 -and $diagnostic.ListedProcesses -ge 1 -and
            $diagnostic.ProcessListComplete -and -not $diagnostic.Truncated -and $diagnostic.Error -ceq '') 'Owned Job leak diagnostics were unavailable or incomplete'
        $observedChild = @($diagnostic.Processes | Where-Object { $_.ProcessId -eq $identity.pid })
        Assert-True ($observedChild.Count -eq 1 -and $observedChild[0].JobMember -eq $true -and
            $observedChild[0].Running -eq $true -and -not $observedChild[0].IsLeader -and
            $observedChild[0].CreationTimeUtcTicks -eq $identity.creation_ticks -and
            [IO.Path]::GetFileName($observedChild[0].ImagePath) -ieq 'pwsh.exe' -and
            $observedChild[0].Error -ceq '') 'Leak diagnostics did not identify the held owned descendant'
        $survivor = Get-Process -Id $identity.pid -ErrorAction SilentlyContinue
        if ($null -ne $survivor) {
            try { Assert-True ($survivor.HasExited -or $survivor.StartTime.ToUniversalTime().Ticks -ne $identity.creation_ticks) 'Owned descendant survived cleanup' }
            finally { $survivor.Dispose() }
        }
        $passed++
        Write-Host 'Native Windows Job controls passed: argv identity, output/timeout cleanup, and exited leader with a live descendant retaining both pipes.'
    }

} finally { Remove-Item -LiteralPath $temp -Recurse -Force }

# Parse all entry points without invoking account provisioning on this host.
foreach ($name in @('test-workspace-windows.ps1', 'windows-standard-test-worker.ps1', 'windows-test-common.ps1', 'windows-compiler-tools.ps1')) {
    $tokens = $null; $errors = $null
    [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $name), [ref]$tokens, [ref]$errors) | Out-Null
    Assert-True ($errors.Count -eq 0) ("PowerShell syntax error in $name`: " + ($errors -join '; '))
    $passed++
}
Write-Host "$passed Windows runner parser and bounded-process contracts passed; token/logon/account/ACL qualification requires the separate Windows controller."
if (-not $IsWindows) { Write-Host 'Portable result only: native Windows Job and installed compiler-tool probes were not executed.' }
