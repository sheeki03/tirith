//! Finishes the package lookups that a check had no time for.
//!
//! `tirith check` waits 500 ms at most. A lookup that needs longer goes to a
//! process of its own, which saves the answer for the next check.

use std::io::Write as _;
use std::process::{Child, Command, Stdio};

use tirith_core::threatdb_api::LateLookups;

use super::setup::fs_helpers;

/// A pipe holds this much on every system before a write has to wait for the
/// reader. The rare longer command keeps its warning.
const MAX_REQUEST: usize = 4096;

/// How many of these processes work at a time. Any more end at once.
const SLOTS: usize = 4;

/// Hand the lookups over. The command goes through a pipe, because other users
/// can read a process's arguments.
pub fn start(lookups: &LateLookups) -> Option<Child> {
    let request = serde_json::to_vec(lookups).ok()?;
    if request.len() > MAX_REQUEST {
        return None;
    }
    // Fill the pipe before the start: this process still holds the reading end,
    // so the write can neither wait nor raise SIGPIPE.
    let (reader, mut writer) = std::io::pipe().ok()?;
    writer.write_all(&request).ok()?;
    drop(writer);
    let mut command = Command::new(std::env::current_exe().ok()?);
    command
        .args(["threat-db", "finish-lookups"])
        .stdin(reader)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Do not keep a caller waiting that reads this check's output.
    tirith_core::util::keep_open_pipes_from_children();
    // Do not keep the caller's folder in use.
    if let Some(home) = home::home_dir() {
        command.current_dir(home);
    }
    // Ctrl-C at the terminal is meant for the command, not for this.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command.spawn().ok()
}

/// `tirith threat-db finish-lookups`, which only [`start`] uses.
pub fn finish() -> i32 {
    let lookups: LateLookups = match super::read_stdin_capped(MAX_REQUEST as u64)
        .map_err(|error| error.to_string())
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|error| error.to_string()))
    {
        Ok(lookups) => lookups,
        Err(error) => {
            eprintln!("tirith: cannot read the lookups to finish: {error}");
            return 1;
        }
    };
    let Some(state) = tirith_core::policy::state_dir() else {
        return 1;
    };
    if !state.exists() {
        if let Err(error) = fs_helpers::ensure_private_directory(&state, &state) {
            eprintln!("tirith: {error}");
            return 1;
        }
    }
    let slot = (0..SLOTS).find_map(|slot| {
        let path = state.join(format!("package-lookups-{slot}.lock"));
        fs_helpers::try_lock_operation(&path, &state).ok().flatten()
    });
    if slot.is_some() {
        lookups.finish();
    }
    0
}
