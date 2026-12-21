//! #296: setup must leave one trusted startup invocation or explicitly refuse,
//! never fall back to PATH. Reading a marker isn't proof that PowerShell can
//! evaluate the invocation; a script host isn't evidence of PSReadLine blocking.
//! Never run `setup shell` on Windows: Known Folders can ignore a fake HOME.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tirith_test_support::GlobalStateGuard;

fn fixture() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    state.set_env("TIRITH_OFFLINE", "1");
    state.set_env("TIRITH_LOG", "0");
    state.set_env("POWERSHELL_TELEMETRY_OPTOUT", "1");
    state.set_env("POWERSHELL_UPDATECHECK", "Off");
    state.set_env(
        "TIRITH_SHELL_DIR",
        Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/shell"),
    );
    state
}

#[track_caller]
fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "child exited with {}",
        output.status
    );
    output
}

fn activation_host(state: &GlobalStateGuard, shell: &Path, profile: &Path) -> Command {
    assert!(shell.is_absolute());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/windows-install.ps1");
    let mut host = Command::new(shell);
    state
        .apply_to_command(&mut host)
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
        .arg(script)
        .arg("-ActivationProfile")
        .arg(profile);
    host
}

fn evaluate_twice(state: &GlobalStateGuard, shell: &Path, profile: &Path, refused: bool) {
    let output = success(activation_host(state, shell, profile).output().unwrap());
    if refused {
        let mut warnings = std::str::from_utf8(&output.stderr).unwrap().lines();
        for _ in 0..2 {
            let warning = warnings.next().unwrap();
            assert!(warning.starts_with("tirith: activation refused."));
            assert!(warning.contains("setup shell --shell pwsh --force"));
            assert!(warning.contains("absolute executable"));
        }
        assert!(warnings.next().is_none());
    } else {
        assert!(output.stderr.is_empty(), "activation was not clean");
    }
    let observations: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    let inactive = serde_json::json!({
        "status": "off", "loaded": false, "version": null, "shell": null
    });
    assert_eq!(observations.len(), 2);
    for observation in observations {
        assert_eq!(observation, inactive);
    }
}

#[track_caller]
fn init_success(output: Output) -> Output {
    #[cfg(windows)]
    if !output.status.success() {
        // The native error contains paths. Report only a fixed failure class.
        let error = std::str::from_utf8(&output.stderr)
            .unwrap_or_default()
            .lines()
            .next_back()
            .unwrap_or_default();
        let class = if error.ends_with("executable or parent path grants broad write access") {
            "image ACL"
        } else if error.ends_with("executable has an untrusted owner or ancestor owner") {
            "image owner"
        } else if error.starts_with("tirith: cannot bind PowerShell to the running executable:") {
            "image selection"
        } else if error.starts_with("tirith: cannot validate executable ") {
            "image revalidation"
        } else if error.starts_with("tirith: PowerShell ")
            || error.starts_with("tirith: cannot verify the native PowerShell path")
        {
            "PowerShell path representation"
        } else {
            "unclassified"
        };
        panic!("PowerShell init failed ({class}): {}", output.status);
    }
    success(output)
}

#[cfg(windows)]
#[test]
fn powershell_init_is_safe_to_source_twice_in_a_script_host() {
    let state = fixture();
    // Cargo's hosted checkout/target can have an untrusted owner or a broadly
    // writable ancestor. Exercise current-image validation from a private
    // installation, retaining the matching external hook supplied by fixture().
    let source = Path::new(env!("CARGO_BIN_EXE_tirith"));
    let image = stage(&state.roots().home, env!("CARGO_PKG_VERSION"), source);
    let pin = sha256(source);
    with_pinned_image(&image, &pin, || {
        let init = state
            .apply_to_command(&mut Command::new(&image))
            .args(["init", "--shell", "powershell"])
            .output()
            .unwrap_or_else(|_| panic!("could not launch staged PowerShell init"));
        source_stream(&state, &windows_powershell(), &init_success(init).stdout);
    });
}

#[cfg(windows)]
fn windows_powershell() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe")
}

fn source_stream(state: &GlobalStateGuard, shell: &Path, stream: &[u8]) {
    use std::io::Write;

    let profile = state.roots().cwd.join("Owner's fixture profile.ps1");
    // Windows PowerShell 5.1 requires a BOM for UTF-8 script paths.
    {
        let mut script = fs::File::create(&profile).unwrap();
        script.write_all(b"\xef\xbb\xbf").unwrap();
        script.write_all(stream).unwrap();
    }
    evaluate_twice(state, shell, &profile, false);
}

#[test]
fn scoop_manifest_delivers_only_the_pinned_windows_binary() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/scoop/tirith.json");
    let manifest: serde_json::Value =
        serde_json::from_reader(fs::File::open(path).unwrap()).unwrap();
    let arch = &manifest["architecture"]["64bit"];
    let url = |version: &str| {
        format!("https://github.com/sheeki03/tirith/releases/download/v{version}/tirith-x86_64-pc-windows-msvc.zip")
    };
    assert_eq!(manifest["bin"], "tirith.exe");
    assert_eq!(arch["url"], url(manifest["version"].as_str().unwrap()));
    assert_eq!(arch["hash"], "PLACEHOLDER");
    assert_eq!(
        manifest["autoupdate"]["architecture"]["64bit"]["url"],
        url("$version")
    );
    for scope in [&manifest, arch] {
        for key in [
            "pre_install",
            "installer",
            "post_install",
            "pre_uninstall",
            "uninstaller",
            "post_uninstall",
            "env_set",
            "env_add_path",
        ] {
            assert!(scope.get(key).is_none(), "unexpected Scoop action: {key}");
        }
    }
    assert!(arch.get("bin").is_none());
}

// Model only Scoop's local installation layout. No bucket, shim, installer,
// user PATH or Known Folder is modified. `current` is a real junction on Windows.
fn package_fixture() -> (GlobalStateGuard, PathBuf) {
    let mut state = fixture();
    let app = state.roots().home.join("Owner's $Tools/scoop/apps/tirith");
    let stale = state.roots().home.join("old shell");
    fs::create_dir_all(stale.join("lib")).unwrap();
    fs::write(
        stale.join("lib/powershell-hook.ps1"),
        "throw 'unexpected external hook'",
    )
    .unwrap();
    state.set_env("TIRITH_SHELL_DIR", stale);
    state.set_env("PATH", state.roots().cwd.clone());
    (state, app)
}

fn stage(app: &Path, version: &str, source: &Path) -> PathBuf {
    assert!(source.is_absolute());
    let metadata = fs::metadata(source).unwrap();
    assert!(metadata.is_file() && (1..=512 * 1024 * 1024).contains(&metadata.len()));
    assert_eq!(
        tirith_core::selfupdate::SemVer::parse(version)
            .unwrap()
            .to_string(),
        version
    );
    let dir = app.join(version);
    fs::create_dir_all(&dir).unwrap();
    let image = dir.join("tirith.exe");
    #[cfg(windows)]
    {
        // Create a fresh file with the fixture directory's inherited security,
        // not a link or a copy of the build tree's security metadata.
        use std::io::Read as _;
        let mut input = fs::File::open(source)
            .unwrap_or_else(|_| panic!("could not open init image"))
            .take(metadata.len() + 1);
        let mut output = fs::File::create_new(&image)
            .unwrap_or_else(|_| panic!("could not create staged init image"));
        assert!(
            std::io::copy(&mut input, &mut output).ok() == Some(metadata.len()),
            "incomplete or changed init image"
        );
    }
    #[cfg(not(windows))]
    fs::copy(source, &image).unwrap();
    image
}

#[cfg(windows)]
fn with_pinned_image(image: &Path, pin: &str, run: impl FnOnce()) {
    use std::os::windows::fs::OpenOptionsExt;
    use tirith_core::util::{
        file_identity, open_read_no_follow_capped, sha256_from_handle, HashOutcome,
    };
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

    // Hold the verified bytes against writes and deletion through activation.
    // A parent (including Scoop's junction) can still change independently.
    const CAP: u64 = 512 * 1024 * 1024;
    let held = fs::File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .share_mode(FILE_SHARE_READ.0)
        .open(image)
        .unwrap_or_else(|_| panic!("could not hold staged init image"));
    let identity =
        file_identity(&held).unwrap_or_else(|_| panic!("could not identify staged init image"));
    let checked_file = || {
        let named = open_read_no_follow_capped(image, CAP)
            .unwrap_or_else(|_| panic!("invalid staged init image"));
        assert!(
            file_identity(&named).ok() == Some(identity),
            "staged init image identity changed"
        );
        named
    };
    let digest = sha256_from_handle(checked_file(), CAP);
    assert!(
        matches!(digest, Ok(HashOutcome::Digest(hash)) if hash == pin),
        "staged init image digest differs"
    );
    run();
    drop(checked_file());
}

fn sha256(image: &Path) -> String {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    std::io::copy(&mut fs::File::open(image).unwrap(), &mut hash).unwrap();
    format!("{:x}", hash.finalize())
}

fn select(state: &GlobalStateGuard, app: &Path, version: &str, pin: &str) -> PathBuf {
    let current = app.join("current");
    #[cfg(unix)]
    std::os::unix::fs::symlink(app.join(version), &current).unwrap();
    #[cfg(windows)]
    tirith_test_support::create_junction(&current, &app.join(version)).unwrap();
    let image = current.join("tirith.exe");
    let selected = app.join(version).join("tirith.exe").canonicalize().unwrap();
    assert!(image.canonicalize().unwrap() == selected);
    verify_image(state, &image, version, pin);
    image
}

fn verify_image(state: &GlobalStateGuard, image: &Path, version: &str, pin: &str) {
    // Even the version report must come from the approved native bytes.
    assert_eq!(sha256(image), pin);
    let output = success(
        state
            .apply_to_command(&mut Command::new(image))
            .args(["version", "--format", "json"])
            .output()
            .unwrap(),
    );
    let reported: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reported["version"], version);
}

fn unlink_current(app: &Path) {
    #[cfg(unix)]
    fs::remove_file(app.join("current")).unwrap();
    #[cfg(windows)]
    fs::remove_dir(app.join("current")).unwrap();
}

fn package_init(state: &GlobalStateGuard, image: &Path, edition: &str) -> Vec<u8> {
    let output = init_success(
        state
            .apply_to_command(&mut Command::new(image))
            .args(["--quiet", "init", "--shell", edition])
            .output()
            .unwrap(),
    );
    assert!(output.stderr.is_empty());
    output.stdout
}

fn source_package(state: &GlobalStateGuard, shell: &Path, image: &Path, edition: &str) {
    source_stream(state, shell, &package_init(state, image, edition));
}

// The complete opt-in stream must also leave a script host inactive. Render
// twice through the same private profile, without a prior native command.
fn source_inactive_prompt(state: &GlobalStateGuard, shell: &Path, image: &Path) {
    let output = init_success(
        state
            .apply_to_command(&mut Command::new(image))
            .args(["--quiet", "init", "--shell", "pwsh", "--prompt-status"])
            .output()
            .unwrap(),
    );
    assert!(output.stderr.is_empty());
    let mut stream = output.stdout;
    stream.extend_from_slice(
        br#"
if ($null -ne (Get-Variable -Scope Global -Name LASTEXITCODE -ErrorAction Ignore)) {
    Remove-Variable -Scope Global -Name LASTEXITCODE
}
$rendered = prompt
if ($rendered -isnot [string] -or -not $rendered.StartsWith('[tirith:unknown] ') -or
    $null -ne (Get-Variable -Scope Global -Name LASTEXITCODE -ErrorAction Ignore)) {
    throw 'Inactive prompt changed native status or produced unexpected output'
}
"#,
    );
    source_stream(state, shell, &stream);
}

#[cfg(windows)]
#[test]
fn scoop_current_sources_the_binary_only_install_in_windows_powershell() {
    let (state, app) = package_fixture();
    let version = env!("CARGO_PKG_VERSION");
    let source = Path::new(env!("CARGO_BIN_EXE_tirith"));
    stage(&app, version, source);
    let pin = sha256(source);
    let image = select(&state, &app, version, &pin);
    with_pinned_image(&image, &pin, || {
        source_package(&state, &windows_powershell(), &image, "powershell");
    });
    unlink_current(&app);
    assert!(!image.exists());
    fs::remove_dir_all(app.join(version)).unwrap();
}

#[cfg(unix)]
fn setup_from(state: &GlobalStateGuard, image: &Path, args: &[&str]) -> Output {
    state
        .apply_to_command(&mut Command::new(image))
        .args(["setup", "shell", "--shell", "pwsh"])
        .args(args)
        .output()
        .unwrap()
}

#[cfg(unix)]
const PERSONAL_PROFILE: &str = "\u{feff}# personal settings\r\n# no final newline";

// Published 0.5.0 sources its materialized bundle. Never let it choose a
// real data directory or source the intentionally stale external hook.
#[cfg(windows)]
fn source_published_package(state: &GlobalStateGuard, shell: &Path, image: &Path) -> Vec<u8> {
    let bundle = tirith_core::policy::data_dir().unwrap().join("shell");
    assert!(bundle.starts_with(&state.roots().root));
    let hook = bundle.join("lib/powershell-hook.ps1");
    let first_load = !hook.exists();
    let init = success(
        state
            .apply_to_command(&mut Command::new(image))
            .env_remove("TIRITH_SHELL_DIR")
            .args(["--quiet", "init", "--shell", "pwsh"])
            .output()
            .unwrap(),
    );
    if first_load {
        assert_eq!(
            std::str::from_utf8(&init.stderr).unwrap().trim_end(),
            format!("tirith: materialized shell hooks to {}", bundle.display())
        );
    } else {
        assert!(init.stderr.is_empty());
    }
    let literal = hook.to_str().unwrap().replace('\'', "''");
    let stream = std::str::from_utf8(&init.stdout).unwrap();
    assert_eq!(stream.lines().nth(1).unwrap(), format!(". '{literal}'"));
    assert!(hook
        .canonicalize()
        .unwrap()
        .starts_with(state.roots().root.canonicalize().unwrap()));
    source_stream(state, shell, &init.stdout);
    init.stdout
}

#[cfg(unix)]
fn managed_profile(profile: &Path, personal: &str) -> String {
    let installed = fs::read_to_string(profile).unwrap();
    let block = installed.strip_prefix(personal).unwrap();
    assert!(block.starts_with("# BEGIN tirith-hook "));
    assert_eq!(block.matches("# BEGIN tirith-hook ").count(), 1);
    assert_eq!(block.matches("# END tirith-hook").count(), 1);
    assert_eq!(block.lines().next_back(), Some("# END tirith-hook"));
    installed
}

#[cfg(unix)]
fn undo_repair(state: &GlobalStateGuard, image: &Path, repair: &Output) {
    let message = std::str::from_utf8(&repair.stderr).unwrap();
    let (_, undo) = message
        .split_once("undo with tirith policy operation ")
        .unwrap();
    let id = undo.split_whitespace().next().unwrap();
    assert!(uuid::Uuid::parse_str(id).is_ok());
    let undo = success(
        state
            .apply_to_command(&mut Command::new(image))
            .args(["policy", "operation", id, "--action", "undo", "--json"])
            .output()
            .unwrap(),
    );
    let status: serde_json::Value = serde_json::from_slice(&undo.stdout).unwrap();
    assert_eq!(status["state"], "undone");
    assert_eq!(status["operation_id"], id);
}

#[cfg(unix)]
fn unapproved_image(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    fs::write(path, "#!/bin/sh\n: > unapproved-launch\nexit 1\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
#[ignore = "requires pwsh and the independently pinned published Tirith 0.5.0 executable"]
fn scoop_upgrade_and_downgrade_select_the_exact_installed_release() {
    use tirith_core::selfupdate::SemVer;

    let (state, app) = package_fixture();
    let shell = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
    let previous = PathBuf::from(std::env::var_os("TIRITH_SCOOP_PREVIOUS_EXE").unwrap());
    let old = std::env::var("TIRITH_SCOOP_PREVIOUS_VERSION").unwrap();
    let mut published_pin = std::env::var("TIRITH_SCOOP_PREVIOUS_SHA256").unwrap();
    published_pin.make_ascii_lowercase();
    let new = env!("CARGO_PKG_VERSION");
    let candidate = Path::new(env!("CARGO_BIN_EXE_tirith"));
    assert_eq!(old, "0.5.0");
    assert!(SemVer::parse(&old).unwrap() <= SemVer::parse(new).unwrap());
    let candidate_pin = sha256(candidate);
    assert_ne!(published_pin, candidate_pin, "identical builds");

    let prior = stage(&app, &old, &previous);
    let image = select(&state, &app, &old, &published_pin);
    #[cfg(windows)]
    let released = source_published_package(&state, &shell, &image);
    #[cfg(unix)]
    let (profile, released, personal) = {
        let profile = unix::profile(&state);
        fs::write(&profile, PERSONAL_PROFILE).unwrap();
        success(setup_from(&state, &image, &[]));
        let released = fs::read_to_string(&profile).unwrap();
        assert_eq!(released.matches("init --shell pwsh").count(), 1);

        // Measure the release's own undo. Its separator LF is not owned
        // by the v1 block and must not disappear under the new manager.
        success(setup_from(&state, &image, &["--remove"]));
        let personal = fs::read_to_string(&profile).unwrap();
        assert_eq!(personal, format!("{PERSONAL_PROFILE}\n"));
        assert!(released
            .strip_prefix(&personal)
            .unwrap()
            .starts_with("# BEGIN tirith-hook v1\nInvoke-Expression (& "));
        success(setup_from(&state, &image, &[]));
        assert_eq!(managed_profile(&profile, &personal), released);
        (profile, released, personal)
    };
    unlink_current(&app);
    assert!(!image.exists());

    // A rebuild replaces the same slot, not a fictitious higher version.
    // For a later version leave the original install intact for rollback.
    let published = app.join("published.exe");
    if old == new {
        fs::rename(&prior, &published).unwrap();
    }
    let restore_release = || {
        if old == new {
            fs::create_dir_all(app.join(&old)).unwrap();
            fs::rename(&published, &prior).unwrap();
        }
        select(&state, &app, &old, &published_pin)
    };
    stage(&app, new, candidate);
    let image = select(&state, &app, new, &candidate_pin);
    #[cfg(windows)]
    with_pinned_image(&image, &candidate_pin, || {
        source_inactive_prompt(&state, &shell, &image);
        source_package(&state, &shell, &image, "pwsh");
    });
    #[cfg(unix)]
    let (retained, approved) = {
        source_inactive_prompt(&state, &shell, &image);
        // The unsealed release invocation cannot authenticate a replacement.
        // Inspect it without ever evaluating it against the new bytes.
        assert_eq!(fs::read_to_string(&profile).unwrap(), released);
        let conflict = setup_from(&state, &image, &[]);
        assert_eq!(conflict.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&conflict.stderr).contains("force repair"));
        assert_eq!(fs::read_to_string(&profile).unwrap(), released);
        success(setup_from(&state, &image, &["--force", "--dry-run"]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), released);

        assert_eq!(sha256(&image), candidate_pin);
        let repair = success(setup_from(&state, &image, &["--force"]));
        let approved = managed_profile(&profile, &personal);
        assert_ne!(approved, released);
        assert!(approved.contains(&candidate_pin));
        evaluate_twice(&state, &shell, &profile, false);

        // Undo the single-block replacement, not a removal. Never source the
        // restored unsealed block while the candidate occupies its slot.
        undo_repair(&state, &image, &repair);
        assert_eq!(fs::read(&profile).unwrap(), released.as_bytes());
        success(setup_from(&state, &image, &["--force"]));
        assert_eq!(fs::read(&profile).unwrap(), approved.as_bytes());
        evaluate_twice(&state, &shell, &profile, false);
        success(setup_from(&state, &image, &[]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), approved);

        // Unlike the legacy migration above, the installed record now has a
        // real approval. Select the other verified image without any repair:
        // even at the same path and version, startup must refuse both times.
        let development = app.join("development.exe");
        unlink_current(&app);
        if old == new {
            fs::rename(&prior, &development).unwrap();
        }
        restore_release();
        evaluate_twice(&state, &shell, &profile, true);
        assert_eq!(fs::read_to_string(&profile).unwrap(), approved);
        unlink_current(&app);
        if old == new {
            fs::rename(&prior, &published).unwrap();
            fs::rename(&development, &prior).unwrap();
        }
        let image = select(&state, &app, new, &candidate_pin);
        evaluate_twice(&state, &shell, &profile, false);

        let retained = state.roots().cwd.join("candidate managed profile.ps1");
        fs::copy(&profile, &retained).unwrap();
        for _ in 0..2 {
            success(setup_from(&state, &image, &["--remove"]));
            assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        }
        (retained, approved)
    };
    unlink_current(&app);
    assert!(!image.exists());
    fs::remove_dir_all(app.join(new)).unwrap();
    assert!(!app.join(new).exists());

    let image = restore_release();
    #[cfg(windows)]
    assert_eq!(source_published_package(&state, &shell, &image), released);
    #[cfg(unix)]
    {
        let shadow = state.roots().cwd.join("tirith");
        unapproved_image(&shadow);
        evaluate_twice(&state, &shell, &retained, true);
        assert!(!state.roots().cwd.join("unapproved-launch").exists());
        assert_eq!(fs::read_to_string(&retained).unwrap(), approved);
        assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        fs::remove_file(shadow).unwrap();

        success(setup_from(&state, &image, &[]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), released);
        success(setup_from(&state, &image, &["--remove"]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
    }
    assert_eq!(sha256(&image), published_pin);
    unlink_current(&app);
    assert!(!image.exists());
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(super) fn profile(state: &GlobalStateGuard) -> PathBuf {
        let dir = state.roots().xdg_config.join("powershell");
        fs::create_dir_all(&dir).unwrap();
        dir.join("Microsoft.PowerShell_profile.ps1")
    }

    fn setup(state: &GlobalStateGuard, args: &[&str]) -> Output {
        setup_from(state, Path::new(env!("CARGO_BIN_EXE_tirith")), args)
    }

    #[test]
    fn repeated_setup_pins_the_running_image_and_cleanup_leaves_user_lines() {
        let mut state = fixture();
        let profile = profile(&state);
        let personal = "\u{feff}# Invoke-Expression (& tirith init)\r\n$color = '青'\r\n";
        fs::write(&profile, personal).unwrap();
        let shadow = state.roots().cwd.join("tirith");
        fs::write(&shadow, "#!/bin/sh\n: > path-shadow-ran\nexit 1\n").unwrap();
        fs::set_permissions(&shadow, fs::Permissions::from_mode(0o700)).unwrap();
        state.set_env("PATH", shadow.parent().unwrap());

        success(setup(&state, &["--dry-run"]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        success(setup(&state, &[]));
        let installed = managed_profile(&profile, personal);
        let managed = &installed[personal.len()..];
        let binary = Path::new(env!("CARGO_BIN_EXE_tirith"))
            .canonicalize()
            .unwrap();
        assert!(managed.contains(&binary.to_str().unwrap().replace('\'', "''")));
        assert!(managed.contains(&sha256(&binary)));
        assert!(!managed.contains(shadow.to_str().unwrap()));
        success(setup(&state, &[]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), installed);

        let manual = "Invoke-Expression (& 'C:\\My Tools\\tirith.exe' init --shell pwsh)\r\n# keep";
        let edited = format!("{installed}{manual}");
        fs::write(&profile, &edited).unwrap();
        for args in [&[][..], &["--force"][..]] {
            let result = setup(&state, args);
            assert_eq!(result.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&result.stderr).contains("manual"));
            assert!(fs::read_to_string(&profile).unwrap() == edited);
        }
        success(setup(&state, &["--remove", "--dry-run"]));
        assert_eq!(fs::read_to_string(&profile).unwrap(), edited);
        for _ in 0..2 {
            success(setup(&state, &["--remove"]));
            assert_eq!(
                fs::read_to_string(&profile).unwrap(),
                format!("{personal}{manual}")
            );
        }
        assert!(!state.roots().cwd.join("path-shadow-ran").exists());
    }

    #[test]
    fn red_296_quoted_manual_activation_is_not_duplicated_by_force() {
        let (state, _) = package_fixture();
        let profile = profile(&state);
        let binary = Path::new(env!("CARGO_BIN_EXE_tirith"))
            .canonicalize()
            .unwrap();
        let manual = format!(
            "# my settings\r\nInvoke-Expression (& '{}' init --shell pwsh | Out-String)\r\n# end",
            binary.to_str().unwrap().replace('\'', "''")
        );
        fs::write(&profile, &manual).unwrap();
        let output = setup(&state, &["--force"]);
        let message = String::from_utf8_lossy(&output.stderr);
        if output.status.success() {
            assert!(message.contains("preserved manual startup configuration"));
            assert!(message.contains("remain unverified"));
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(message.contains("manual"));
        }
        assert_eq!(fs::read_to_string(&profile).unwrap(), manual);

        // A binary-only install can also save the complete init stream as
        // manual startup. The stale bundle forces the real inline handoff.
        let inline = package_init(&state, &binary, "pwsh");
        fs::write(&profile, &inline).unwrap();
        for args in [&[][..], &["--force"][..]] {
            let conflict = setup(&state, args);
            assert_eq!(conflict.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&conflict.stderr).contains("manual"));
            assert_eq!(fs::read(&profile).unwrap(), inline);
        }
        success(setup(&state, &["--remove"]));
        assert_eq!(fs::read(&profile).unwrap(), inline);
    }

    #[test]
    fn duplicate_repair_reports_an_undo_that_restores_the_exact_profile() {
        let state = fixture();
        let profile = profile(&state);
        success(setup(&state, &[]));
        let block = fs::read_to_string(&profile).unwrap();
        let user = "\u{feff}# owner\r\n";
        let tail = "$theme = '青'\r\n# keep";
        let before = format!("{user}{block}{tail}\r\n{block}");
        fs::write(&profile, &before).unwrap();
        let conflict = setup(&state, &[]);
        assert_eq!(conflict.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&conflict.stderr).contains("force repair"));
        assert!(fs::read_to_string(&profile).unwrap() == before);

        let repair = success(setup(&state, &["--force"]));
        assert!(fs::read_to_string(&profile).unwrap() == format!("{user}{block}{tail}\r\n"));
        undo_repair(&state, Path::new(env!("CARGO_BIN_EXE_tirith")), &repair);
        assert!(fs::read_to_string(&profile).unwrap() == before);
        success(setup(&state, &["--remove"]));
        assert_eq!(
            fs::read_to_string(&profile).unwrap(),
            format!("{user}{tail}\r\n")
        );
    }

    #[test]
    #[ignore = "requires TIRITH_NATIVE_PROFILE_EXECUTABLE pointing to pwsh"]
    fn scoop_replacement_and_cleanup_never_launch_an_unapproved_image() {
        let (state, app) = package_fixture();
        let shell = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
        let version = env!("CARGO_PKG_VERSION");
        let source = Path::new(env!("CARGO_BIN_EXE_tirith"));
        let real = stage(&app, version, source);
        let pin = sha256(source);
        let current = select(&state, &app, version, &pin);
        let profile = profile(&state);
        assert!(!profile.exists());
        success(setup_from(&state, &current, &[]));
        let original = managed_profile(&profile, "");
        evaluate_twice(&state, &shell, &profile, false);

        // Retarget to a distinct physical installation with identical bytes.
        // Both startup and a stale force from the old slot must refuse it.
        let replacement = app.join("replacement");
        fs::create_dir(&replacement).unwrap();
        let other = replacement.join("tirith.exe");
        fs::copy(&real, &other).unwrap();
        unapproved_image(&state.roots().cwd.join("tirith"));
        unlink_current(&app);
        std::os::unix::fs::symlink(&replacement, app.join("current")).unwrap();
        assert_eq!(
            current.canonicalize().unwrap(),
            other.canonicalize().unwrap()
        );
        assert_ne!(
            current.canonicalize().unwrap(),
            real.canonicalize().unwrap()
        );
        verify_image(&state, &current, version, &pin);
        let refuse_replacement = || {
            evaluate_twice(&state, &shell, &profile, true);
            let stale = setup_from(&state, &real, &["--force"]);
            assert_eq!(stale.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&stale.stderr).contains("selection changed"));
            assert_eq!(fs::read_to_string(&profile).unwrap(), original);
        };
        refuse_replacement();
        unapproved_image(&other);
        refuse_replacement();
        unlink_current(&app);
        evaluate_twice(&state, &shell, &profile, true);
        assert!(!state.roots().cwd.join("unapproved-launch").exists());
        success(setup_from(&state, &real, &["--remove"]));
        assert!(fs::read(&profile).unwrap().is_empty());
        fs::remove_file(real).unwrap();
    }

    // This is an actual language-host check, not evidence of PSReadLine
    // blocking. Request it explicitly on machines with PowerShell installed.
    #[test]
    #[ignore = "requires TIRITH_NATIVE_PROFILE_EXECUTABLE pointing to pwsh"]
    fn red_296_pwsh_evaluates_the_complete_generated_init_stream() {
        let (mut state, _) = package_fixture();
        let shell = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
        let profile = profile(&state);
        // Neither direct init nor managed activation should require PATH.
        state.set_env("PATH", profile.parent().unwrap());
        let image = Path::new(env!("CARGO_BIN_EXE_tirith"));
        source_package(&state, &shell, image, "pwsh");
        source_inactive_prompt(&state, &shell, image);
        success(setup(&state, &[]));
        managed_profile(&profile, "");
        evaluate_twice(&state, &shell, &profile, false);
    }
}
