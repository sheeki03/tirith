Set-StrictMode -Version Latest

function Write-CiJson([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 30), [Text.UTF8Encoding]::new($false))
}

function Get-CiPhysicalItem([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    $current = $item
    while ($null -ne $current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing a reparse-point input or ancestor: $full"
        }
        $current = if ($current -is [IO.FileInfo]) { $current.Directory } else { $current.Parent }
    }
    return $item
}

function Get-CiRegularFile([string]$Path) {
    $item = Get-CiPhysicalItem $Path
    if ($item -isnot [IO.FileInfo]) { throw 'Expected a regular file' }
    return $item
}

function Get-CiFilePin([string]$Path) {
    $item = Get-CiRegularFile $Path
    return [ordered]@{ path = $item.FullName; size = $item.Length; sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
}

function Open-CiPinnedFile($Pin) {
    $item = Get-CiRegularFile $Pin.path
    # Retain a read-only, non-write/non-delete-sharing handle through execution.
    $stream = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
        if ($stream.Length -ne $Pin.size -or $hash -cne $Pin.sha256) { throw 'Pinned input changed' }
        $stream.Position = 0
        return $stream
    } catch { $stream.Dispose(); throw }
}

function Get-CiTestNames([string]$Text) {
    $names = @(foreach ($line in ($Text -split '\r?\n')) {
        if ($line -match '^([A-Za-z0-9_:]+): test$') { $Matches[1] }
        elseif ($line.Trim().Length -ne 0) { throw 'Unexpected dashboard test list format' }
    })
    if ($names.Count -lt 9 -or $names.Count -gt 512 -or @($names | Sort-Object -Unique).Count -ne $names.Count) {
        throw 'Dashboard test list is missing, excessive or duplicated'
    }
    $required = @(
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
    foreach ($name in $required) { if ($name -cnotin $names) { throw "Missing required dashboard test: $name" } }
    return $names
}

function Assert-CiProcessCompleted($Result) {
    # Output text and a nonzero exit are not a product refusal unless the owned
    # native process tree was reaped and both bounded streams reached EOF.
    foreach ($name in @('NativeJob', 'JobEmpty', 'LeaderReaped', 'OutputDrained')) {
        if ($Result.$name -isnot [bool] -or -not $Result.$name) { throw "Native process completion was not confirmed: $name" }
    }
    foreach ($name in @('DescendantsLeaked', 'TimedOut', 'OutputOverflow')) {
        if ($Result.$name -isnot [bool] -or $Result.$name) { throw "Native process failed or exceeded a bound: $name" }
    }
    foreach ($name in @('Error', 'CleanupError')) {
        if ($Result.$name -isnot [string] -or $Result.$name.Length -ne 0) { throw "Native process reported a failure: $name" }
    }
}

function Assert-CiProcessSucceeded($Result) {
    Assert-CiProcessCompleted $Result
    if ($Result.ExitCode -ne 0) { throw 'Native process exited unsuccessfully' }
}

function Assert-CiElevatedDashboardRefusal($Result) {
    Assert-CiProcessCompleted $Result
    if ($Result.ExitCode -eq 0 -or
        $Result.Stderr -notmatch 'open the dashboard from a normal, non-administrator terminal') {
        throw 'Elevated dashboard refusal was not preserved'
    }
}

function Assert-CiDashboardResult($Result, [string[]]$Names) {
    Assert-CiProcessSucceeded $Result
    $matches = [regex]::Matches($Result.Stdout, '(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [^\r\n]+\r?$')
    if ($matches.Count -ne 1) { throw 'Missing or ambiguous dashboard test summary' }
    $counts = @($matches[0].Groups | Select-Object -Skip 1 | ForEach-Object { [int]$_.Value })
    if ($counts[0] -ne $Names.Count -or $counts[1] -ne 0 -or $counts[2] -ne 0 -or $counts[3] -ne 0 -or $counts[4] -ne 0) {
        throw 'Dashboard tests were failed, ignored, filtered or omitted'
    }
    foreach ($name in $Names) {
        if ($Result.Stdout -notmatch ('(?m)^test ' + [regex]::Escape($name) + ' \.\.\. ok\r?$')) {
            throw "Missing successful execution: $name"
        }
    }
    return [ordered]@{ passed = $counts[0]; failed = 0; ignored = 0; measured = 0; filtered = 0 }
}

function Get-CiCargoPath($Path) {
    # Cargo uses both separators within a single Windows path. Normalize only
    # separators, never a relative path, traversal, device path or PATH list.
    if ($Path -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($Path) -or $Path -match '[;"\x00-\x1f]') {
        throw 'Expected one absolute Cargo path'
    }
    if ($IsWindows) {
        $Path = $Path.Replace('/', '\')
        if ($Path -cnotmatch '\A[A-Za-z]:\\[^:]+\z' -or $Path -match '[. ](?:\\|\z)') { throw 'Invalid Windows Cargo path' }
    } elseif ($Path -match '[\\:]') { throw 'Foreign Cargo path' }
    if (-not [IO.Path]::GetFullPath($Path).Equals($Path, [StringComparison]::Ordinal)) { throw 'Noncanonical Cargo path' }
    return $Path
}

function Assert-CiRuntimeDirectories([string[]]$Paths, [string]$RustLibdir) {
    $identity = if ($IsWindows) { [Security.Principal.WindowsIdentity]::GetCurrent() }
    try {
        foreach ($path in $Paths) {
            $item = Get-CiPhysicalItem $path
            if ($item -isnot [IO.DirectoryInfo]) { throw 'Expected a Rust runtime directory' }
            if ($IsWindows) {
                $owner = (Get-Acl -LiteralPath $item.FullName -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value
                # Output belongs to the controller or its token's default owner.
                # Only the installed toolchain can instead be system-owned.
                if ($owner -cnotin @($identity.User.Value, $identity.Owner.Value) -and
                    -not ($path -ceq $RustLibdir -and $owner -cin @('S-1-5-18', 'S-1-5-32-544'))) {
                    throw 'Unexpected Rust runtime directory owner'
                }
            }
        }
    } finally { if ($null -ne $identity) { $identity.Dispose() } }
}

function Get-CiRuntimePaths($Scripts, $Packages, [string]$TargetRoot, [string]$Layout, [string]$RustLibdir) {
    $debug = Join-Path $TargetRoot 'debug'
    $prefix = $TargetRoot + [IO.Path]::DirectorySeparatorChar
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($message in $Scripts) {
        foreach ($linked in $message.linked_paths) {
            if ($linked -isnot [string]) { throw 'Invalid Cargo link search path' }
            $path = Get-CiCargoPath ($linked -creplace '\A(native|framework|all|dependency|crate)=', '')
            # Like Cargo, exclude external linker-only paths (e.g. registry
            # import libraries). Never ignore a malformed in-target directory.
            if ($path -ieq $TargetRoot) { throw 'Cargo target root is not a native output directory' }
            if (-not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($Packages.ContainsKey($message.package_id)) {
                $name = $Packages[$message.package_id].name
            } elseif ($message.package_id -cmatch '\Aregistry\+[^#]+#([A-Za-z0-9_-]+)@[^#/@]+\z') {
                $name = $Matches[1]
            } else { throw 'Unknown Cargo native output package' }
            $relative = [IO.Path]::GetRelativePath($debug, $path).Replace('\', '/')
            $unit = if ($Layout -ceq 'deps') { '-' } else { '/' }
            $pattern = '\Abuild/' + [regex]::Escape($name) + $unit + '[0-9a-f]{16}/out\z'
            if ($relative -cnotmatch $pattern -or $path -cne (Get-CiCargoPath $message.out_dir) -or -not $seen.Add($path)) {
                throw 'Mismatched or duplicate Cargo native output directory'
            }
            $paths.Add($path)
            if ($paths.Count -gt 512) { throw 'Rust runtime path inventory exceeds its bound' }
        }
    }
    # A stale deps tree beside a unit-layout build is not a runtime source.
    if ($Layout -ceq 'deps') { $paths.Add((Join-Path $debug 'deps')) }
    elseif ($Layout -cne 'unit') { throw 'Missing Cargo test layout' }
    $paths.Add($debug)
    $paths.Add($RustLibdir)
    if ($paths.Count -gt 512) { throw 'Rust runtime path inventory exceeds its bound' }
    $runtime = $paths.ToArray()
    Assert-CiRuntimeDirectories $runtime $RustLibdir
    return ,$runtime
}

function Get-CiArtifactInventory([string]$Messages, $Metadata, [string]$Workspace, [string]$RustLibdir) {
    # All three controller inputs (tests, companion and runtime) must describe
    # the same completed Cargo invocation, not independently selected binaries.
    if ((Get-CiCargoPath $Metadata.workspace_root) -cne $Workspace) { throw 'Foreign Cargo workspace' }
    $target = Get-CiCargoPath $Metadata.target_directory
    Assert-CiRuntimeDirectories @($target)
    $debug = Join-Path $target 'debug'
    $deps = Join-Path $debug 'deps'
    $build = Join-Path $debug 'build'
    $RustLibdir = Get-CiCargoPath ($RustLibdir -creplace '\r?\n\z', '')
    if (-not $RustLibdir.Replace('\', '/').EndsWith('/lib/rustlib/x86_64-pc-windows-msvc/lib', [StringComparison]::Ordinal) -or
        $RustLibdir.StartsWith(($Workspace + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase) -or
        $RustLibdir.StartsWith(($target + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Expected the installed Windows target library directory'
    }
    $packages = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($package in $Metadata.packages) {
        if ($package.id -cin $Metadata.workspace_members) { $packages.Add($package.id, $package) }
    }
    $tirith = @($packages.Values | Where-Object { $_.name -ceq 'tirith' })
    if ($tirith.Count -ne 1) { throw 'Expected one Tirith workspace package' }
    $artifacts = [Collections.Generic.List[object]]::new()
    $scripts = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $targets = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $cli = $null
    $layout = $null
    $finished = $false
    foreach ($line in ($Messages -split '\r?\n')) {
        if ($line.Length -eq 0) { continue }
        if ($finished -or -not $line.StartsWith('{')) { throw 'Unexpected Cargo output' }
        $message = $line | ConvertFrom-Json -Depth 30
        if ($message.reason -ceq 'build-finished') {
            if ($message.success -isnot [bool] -or -not $message.success) { throw 'Cargo reported a failed build' }
            $finished = $true
            continue
        }
        if ($message.reason -ceq 'compiler-message') { continue }
        if ($message.reason -ceq 'build-script-executed') {
            if ($message.linked_paths -isnot [array]) { throw 'Invalid Cargo link search inventory' }
            if ($message.linked_paths.Count) { $scripts.Add($message) }
            continue
        }
        if ($message.reason -cne 'compiler-artifact') { throw 'Unknown Cargo message' }
        if ($null -eq $message.executable) { continue }
        $path = Get-CiCargoPath $message.executable
        if (-not $seen.Add($path)) { throw 'Duplicate Cargo executable' }
        if ($message.profile.test -isnot [bool]) { throw 'Invalid Cargo test profile' }
        if (-not $message.profile.test -and ($message.package_id -cne $tirith[0].id -or $message.target.name -cne 'tirith')) { continue }
        if (-not $packages.ContainsKey($message.package_id)) { throw 'Unknown workspace test artifact' }
        $package = $packages[$message.package_id]
        $name = $message.target.name
        if ($message.target.kind -isnot [array] -or $message.target.kind.Count -ne 1 -or
            $name -cnotmatch '\A[A-Za-z0-9_-]+\z' -or $package.name -cnotmatch '\A[A-Za-z0-9_-]+\z' -or
            (Get-CiCargoPath $message.manifest_path) -cne (Get-CiCargoPath $package.manifest_path)) {
            throw 'Cargo package or target identity differs'
        }
        $kind = $message.target.kind[0]
        $source = Get-CiCargoPath $message.target.src_path
        $matchesTarget = @($package.targets | Where-Object {
            $_.name -ceq $name -and $_.kind.Count -eq 1 -and $_.kind[0] -ceq $kind -and (Get-CiCargoPath $_.src_path) -ceq $source
        })
        if ($matchesTarget.Count -ne 1 -or $message.filenames -isnot [array] -or
            @($message.filenames | Where-Object { (Get-CiCargoPath $_) -ceq $path }).Count -ne 1) {
            throw 'Missing or ambiguous Cargo executable identity'
        }
        if (-not $message.profile.test) {
            if ($null -ne $cli -or $kind -cne 'bin' -or $path -cne (Join-Path $debug 'tirith.exe')) {
                throw 'Expected the exact Cargo-built companion CLI artifact'
            }
            $cli = Get-CiFilePin $path
            continue
        }
        if ($artifacts.Count -ge 512) { throw 'Cargo test inventory exceeds its bound' }
        if (-not $targets.Add("$($package.id)|$kind|$name")) { throw 'Duplicate Cargo test target' }
        $pattern = '\A' + [regex]::Escape($name.Replace('-', '_')) + '-([0-9a-f]{16})\.exe\z'
        if ([IO.Path]::GetFileName($path) -cnotmatch $pattern) { throw 'Invalid Cargo test executable name' }
        $unit = [IO.Path]::Combine($build, $package.name, $Matches[1], 'out')
        $parent = [IO.Path]::GetDirectoryName($path)
        if ($parent -ceq $deps) { $current = 'deps' }
        elseif ($parent -ceq $unit) { $current = 'unit' }
        else { throw 'Cargo test executable does not belong to its package and unit' }
        if ($null -ne $layout -and $layout -cne $current) { throw 'Mixed Cargo test layouts' }
        $layout = $current
        $artifacts.Add([ordered]@{
            package_id = $message.package_id; package_name = $package.name; target = $name;
            kind = @($kind); cwd = [IO.Path]::GetDirectoryName($package.manifest_path);
            executable = (Get-CiFilePin $path)
        })
    }
    if (-not $finished -or $artifacts.Count -eq 0) { throw 'Cargo inventory has no unique successful completion' }
    if ($null -eq $cli) { throw 'Missing Cargo-built companion CLI artifact' }
    $dashboard = @($artifacts | Where-Object { $_.package_name -ceq 'tirith' -and $_.target -ceq 'control_dashboard' -and $_.kind[0] -ceq 'test' })
    if ($dashboard.Count -ne 1) { throw 'Expected exactly one dashboard integration target' }
    return [ordered]@{
        artifacts = $artifacts.ToArray(); cli = $cli;
        runtime_paths = Get-CiRuntimePaths $scripts $packages $target $layout $RustLibdir
    }
}

function Save-CiProcessResult([string]$Directory, [string]$Name, $Result) {
    [IO.File]::WriteAllText((Join-Path $Directory "$Name.stdout.log"), $Result.Stdout)
    [IO.File]::WriteAllText((Join-Path $Directory "$Name.stderr.log"), $Result.Stderr)
    return [ordered]@{
        exit_code = $Result.ExitCode; timed_out = $Result.TimedOut; output_overflow = $Result.OutputOverflow;
        leader_exit_code = $Result.LeaderExitCode; process_id = $Result.ProcessId;
        before_cleanup = $Result.BeforeCleanup; after_cleanup = $Result.AfterCleanup;
        native_job = $Result.NativeJob; leader_reaped = $Result.LeaderReaped; job_empty = $Result.JobEmpty;
        output_drained = $Result.OutputDrained; descendants_leaked = $Result.DescendantsLeaked;
        error = $Result.Error; cleanup_error = $Result.CleanupError
    }
}
