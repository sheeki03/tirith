//! Tirith starts for every shell command, and macOS loads every linked library
//! first. AppKit and SystemConfiguration alone take longer than the check of an
//! ordinary command, so `tirith_core::macos` loads them when they are used.
#![cfg(target_os = "macos")]

#[test]
fn no_framework_is_loaded_at_the_start() {
    let output = std::process::Command::new("/usr/bin/otool")
        .args(["-L", env!("CARGO_BIN_EXE_tirith")])
        .output()
        .expect("the developer tools that linked this program include otool");
    assert!(output.status.success(), "{output:?}");
    let listed = String::from_utf8(output.stdout).unwrap();
    let libraries: Vec<&str> = listed
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        libraries.contains(&"/usr/lib/libSystem.B.dylib"),
        "{listed}"
    );
    for library in libraries {
        assert!(library.starts_with("/usr/lib/"), "{library}\n{listed}");
    }
}
