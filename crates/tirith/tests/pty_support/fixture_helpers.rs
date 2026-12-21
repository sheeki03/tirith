//! Restricted PATH for fixtures that source the selected native hook directly.

use super::{embedded_hook, selected_shell, tirith_bin, IsolatedEnv};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt};
use std::path::PathBuf;

fn required_executable(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    [PathBuf::from("/bin"), PathBuf::from("/usr/bin")]
        .into_iter()
        .chain(std::env::split_paths(&path))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| {
            candidate
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
        })
        .unwrap_or_else(|| panic!("PTY fixture requires an executable {name}"))
}

// Registration works on stock macOS Bash too; it does not require Enter mode.
pub(crate) fn registration_bash() -> PathBuf {
    let system = std::env::var_os("TIRITH_CERTIFY_BASH")
        .is_none()
        .then(|| required_executable("bash"));
    selected_shell("bash", system).expect("registration requires Bash")
}

pub(crate) fn shell_env(hook: &str) -> IsolatedEnv {
    let mut env = IsolatedEnv::new();
    let home = env.home.clone();
    let bin = home.join("bin");
    std::fs::DirBuilder::new().mode(0o700).create(&bin).unwrap();
    // Fixed system paths still win inside an unmodified hook. Where absent,
    // expose only its required helpers, not the whole inherited search path.
    let helpers: &[&str] = match hook {
        "bash-hook.bash" => &["mktemp", "rm", "wc"],
        "zsh-hook.zsh" => &["mktemp", "rm", "wc", "env"],
        "fish-hook.fish" => &["mktemp", "rm", "wc", "env", "sh"],
        _ => panic!("unsupported PTY hook {hook}"),
    };
    for name in helpers {
        // Keep the basename for multicall binaries.
        symlink(required_executable(name), bin.join(name)).unwrap();
    }
    let path = std::env::join_paths([bin]).expect("single fixture PATH entry");
    env.set("FIXTURE_HOOK", embedded_hook(hook).to_str().unwrap())
        .set("FIXTURE_BIN", tirith_bin().to_str().unwrap())
        .set("PATH", path.to_str().unwrap())
        .set("TMPDIR", home.to_str().unwrap());
    env
}
