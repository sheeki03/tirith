use super::*;

use crate::capsule_receipt::{
    CapsuleRunCoverage, CapsuleRunDecision, CapsuleRunEvidence, CapsuleRunFacts, CapsuleRunReceipt,
    CapsuleRunStatus, CapsuleRunSubject, CapsuleTreeDigest,
};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn write(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, contents).expect("write fixture file");
}

/// A small tree with two directories and three files.
fn sample_tree(root: &Path) {
    write(root, "README.md", "readme\n");
    write(root, "src/main.rs", "fn main() {}\n");
    write(root, "assets/logo.svg", "<svg/>\n");
}

fn digest_of(root: &Path) -> String {
    source_scan(root).digest
}

fn source_scan(root: &Path) -> TreeScan {
    scan_tree(root, &[], PrunedNames::GitMetadata, TreeLimits::default())
        .expect("the sample tree binds")
}

fn output_scan(root: &Path) -> TreeScan {
    scan_tree(root, &[], PrunedNames::None, TreeLimits::default()).expect("the output tree binds")
}

/// A deterministic signing key, and the anchor that trusts exactly it. Both are
/// explicit inputs so the tests never depend on whether the machine running them
/// happens to have an audit key installed.
fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

fn anchor_for(key: &ed25519_dalek::SigningKey) -> SignatureAnchor {
    SignatureAnchor {
        verifying_key: Some(key.verifying_key().to_bytes()),
        signing_expected: true,
    }
}

/// An installation that neither signs nor can check a signature.
fn unsigned_anchor() -> SignatureAnchor {
    SignatureAnchor::default()
}

fn detached(payload: &str, key: &ed25519_dalek::SigningKey) -> String {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    base64::engine::general_purpose::STANDARD.encode(key.sign(payload.as_bytes()).to_bytes())
}

/// Sign a build receipt the way a machine with an audit key would: the presence
/// flag is INSIDE the content address, so it is set before the address is
/// stamped and the signature then covers the stamped address.
fn sign_build_receipt(receipt: &mut BuildReceipt, key: &ed25519_dalek::SigningKey) {
    receipt.signature_present = true;
    receipt.receipt_id = receipt.compute_content_hash();
    receipt.signature = Some(detached(&receipt.signing_payload(), key));
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

#[test]
fn the_digest_is_independent_of_the_order_the_tree_was_created_in() {
    let first = tempfile::tempdir().expect("tempdir");
    write(first.path(), "assets/logo.svg", "<svg/>\n");
    write(first.path(), "README.md", "readme\n");
    write(first.path(), "src/main.rs", "fn main() {}\n");

    let second = tempfile::tempdir().expect("tempdir");
    write(second.path(), "src/main.rs", "fn main() {}\n");
    write(second.path(), "README.md", "readme\n");
    write(second.path(), "assets/logo.svg", "<svg/>\n");

    assert_eq!(digest_of(first.path()), digest_of(second.path()));
}

#[test]
fn every_kind_of_change_moves_the_digest() {
    let base = tempfile::tempdir().expect("tempdir");
    sample_tree(base.path());
    let baseline = digest_of(base.path());

    let mutated = tempfile::tempdir().expect("tempdir");
    sample_tree(mutated.path());
    write(mutated.path(), "README.md", "readme!\n");
    assert_ne!(
        baseline,
        digest_of(mutated.path()),
        "a one-byte content change must move the digest"
    );

    let renamed = tempfile::tempdir().expect("tempdir");
    sample_tree(renamed.path());
    std::fs::rename(
        renamed.path().join("README.md"),
        renamed.path().join("README.markdown"),
    )
    .expect("rename");
    assert_ne!(
        baseline,
        digest_of(renamed.path()),
        "a rename must move the digest"
    );

    let extra = tempfile::tempdir().expect("tempdir");
    sample_tree(extra.path());
    write(extra.path(), "src/extra.rs", "");
    assert_ne!(
        baseline,
        digest_of(extra.path()),
        "an extra file must move the digest"
    );

    let missing = tempfile::tempdir().expect("tempdir");
    sample_tree(missing.path());
    std::fs::remove_file(missing.path().join("src/main.rs")).expect("remove");
    assert_ne!(
        baseline,
        digest_of(missing.path()),
        "a missing file must move the digest"
    );
}

#[cfg(unix)]
#[test]
fn a_mode_change_moves_the_digest() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = tempfile::tempdir().expect("tempdir");
    sample_tree(base.path());
    let baseline = digest_of(base.path());

    std::fs::set_permissions(
        base.path().join("src/main.rs"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("chmod");
    assert_ne!(
        baseline,
        digest_of(base.path()),
        "a permission change must move the digest"
    );
}

#[test]
fn an_empty_directory_is_bound_and_not_silently_dropped() {
    let with_directory = tempfile::tempdir().expect("tempdir");
    sample_tree(with_directory.path());
    std::fs::create_dir(with_directory.path().join("empty")).expect("mkdir");

    let without = tempfile::tempdir().expect("tempdir");
    sample_tree(without.path());

    assert_ne!(digest_of(with_directory.path()), digest_of(without.path()));
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn a_symlink_at_a_leaf_or_at_a_directory_is_refused_and_never_followed() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let secret = tempfile::tempdir().expect("tempdir");
    write(secret.path(), "id_rsa", "PRIVATE KEY BYTES\n");

    let leaf = tempfile::tempdir().expect("tempdir");
    sample_tree(leaf.path());
    std::os::unix::fs::symlink(secret.path().join("id_rsa"), leaf.path().join("link"))
        .expect("symlink");
    let error = scan_tree(
        leaf.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("a symlinked leaf must be refused");
    assert!(matches!(error, TreeScanError::Symlink(path) if path == "link"));

    let directory = tempfile::tempdir().expect("tempdir");
    sample_tree(directory.path());
    std::os::unix::fs::symlink(secret.path(), directory.path().join("nested")).expect("symlink");
    let error = scan_tree(
        directory.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("a symlinked directory must be refused");
    assert!(matches!(error, TreeScanError::Symlink(path) if path == "nested"));
}

#[cfg(unix)]
#[test]
fn a_symlinked_root_is_refused_before_anything_is_read() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let real = tempfile::tempdir().expect("tempdir");
    sample_tree(real.path());
    let holder = tempfile::tempdir().expect("tempdir");
    let link = holder.path().join("alias");
    std::os::unix::fs::symlink(real.path(), &link).expect("symlink");

    let error = scan_tree(&link, &[], PrunedNames::GitMetadata, TreeLimits::default())
        .expect_err("a symlinked root must be refused");
    assert!(matches!(error, TreeScanError::Symlink(_)));
}

#[cfg(unix)]
#[test]
fn a_fifo_is_refused_rather_than_read() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let fifo = root.path().join("pipe");
    let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("cstring");
    // SAFETY: `name` is a NUL-terminated path inside a temporary directory this
    // test owns; mkfifo only creates a filesystem entry.
    let created = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(
        created, 0,
        "mkfifo must succeed for this test to mean anything"
    );

    let error = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("a fifo must be refused, never opened for reading");
    assert!(matches!(error, TreeScanError::UnsupportedEntry(path) if path == "pipe"));
}

#[cfg(unix)]
#[test]
fn a_retained_tree_root_cannot_be_redirected_by_visible_root_replacement() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let holder = tempfile::tempdir().expect("tempdir");
    let visible = holder.path().join("tree");
    let displaced = holder.path().join("held-tree");
    std::fs::create_dir(&visible).expect("tree");
    sample_tree(&visible);

    let outside = tempfile::tempdir().expect("outside");
    write(outside.path(), "outside-secret", "must never be scanned\n");
    let capability = DirCapability::open_root(&visible).expect("retain tree root");
    std::fs::rename(&visible, &displaced).expect("displace visible root");
    std::os::unix::fs::symlink(outside.path(), &visible).expect("replace root with symlink");

    let retained = scan_tree_from_capability(
        &capability,
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("the retained root remains readable");
    let expected = source_scan(&displaced);
    assert_eq!(retained.digest, expected.digest);
    assert!(retained
        .files
        .iter()
        .all(|entry| entry.path != "outside-secret"));
}

#[cfg(unix)]
#[test]
fn a_child_replaced_by_a_symlink_after_root_open_is_refused_not_followed() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "sub/inside", "inside\n");
    let outside = tempfile::tempdir().expect("outside");
    write(outside.path(), "secret", "must never be scanned\n");

    let capability = DirCapability::open_root(root.path()).expect("retain tree root");
    std::fs::rename(root.path().join("sub"), root.path().join("held-sub")).expect("displace child");
    std::os::unix::fs::symlink(outside.path(), root.path().join("sub"))
        .expect("replace child with symlink");

    let error = scan_tree_from_capability(
        &capability,
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("the replacement symlink must never be enumerated");
    assert!(matches!(error, TreeScanError::Symlink(path) if path == "sub"));
}

#[test]
fn names_added_after_the_initial_walk_are_refused_by_quiescence_reenumeration() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    for (added, changed_directory) in [("late.txt", "."), ("sub/late.txt", "sub")] {
        let root = tempfile::tempdir().expect("tempdir");
        write(root.path(), "keep.txt", "keep\n");
        write(root.path(), "sub/keep.txt", "keep\n");
        let capability = DirCapability::open_root(root.path()).expect("retain tree root");

        let error = scan_tree_from_capability_after_walk(
            &capability,
            &[],
            PrunedNames::None,
            TreeLimits::default(),
            || write(root.path(), added, "arrived after enumeration\n"),
        )
        .expect_err("a name added after enumeration must not be silently omitted");
        assert!(
            matches!(&error, TreeScanError::Changed(path) if path == changed_directory),
            "unexpected refusal for {added}: {error:?}"
        );
    }
}

#[test]
fn an_excluded_name_can_materialize_after_the_walk_without_false_change() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "keep.txt", "keep\n");
    let capability = DirCapability::open_root(root.path()).expect("retain tree root");

    let scan = scan_tree_from_capability_after_walk(
        &capability,
        &["receipt.json".to_string()],
        PrunedNames::None,
        TreeLimits::default(),
        || write(root.path(), "receipt.json", "excluded publication\n"),
    )
    .expect("declared exclusions remain outside the projected name set");
    assert_eq!(scan.file_count, 1);
    assert!(scan.files.iter().all(|file| file.path != "receipt.json"));
}

#[test]
fn a_case_folded_collision_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "README", "one\n");
    // A case-insensitive filesystem merges these two names, so the second write
    // silently overwrites the first and the collision cannot be staged there.
    std::fs::write(root.path().join("readme"), "two\n").expect("write");
    if std::fs::read_dir(root.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .count()
        < 2
    {
        // A case-insensitive host cannot hold both names at once; the collision
        // rule is exercised by the normalization test below on every platform.
        return;
    }
    let error = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("two case-folded names must be refused");
    assert!(matches!(error, TreeScanError::Collision { .. }));
}

#[test]
fn a_unicode_normalization_collision_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    // The same word twice: once composed (U+00E9) and once decomposed
    // (e + U+0301). Both are assembled from escapes so the source file itself
    // stays plain ASCII and the two spellings cannot be confused by an editor.
    let composed = format!("caf{}.txt", '\u{00e9}');
    let decomposed = format!("cafe{}.txt", '\u{0301}');
    if std::fs::write(root.path().join(&composed), "one\n").is_err()
        || std::fs::write(root.path().join(&decomposed), "two\n").is_err()
    {
        return;
    }
    if std::fs::read_dir(root.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .count()
        < 2
    {
        // A normalizing filesystem (Darwin's HFS+ lineage) folds the two names
        // into one on the way in, so the collision cannot be staged here.
        return;
    }
    let error = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect_err("an NFC/NFD collision must be refused");
    assert!(matches!(error, TreeScanError::Collision { .. }));
}

#[test]
fn caps_refuse_rather_than_binding_a_prefix() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    for index in 0..8 {
        write(root.path(), &format!("f{index}.txt"), "x");
    }

    let files = TreeLimits {
        max_files: 4,
        ..TreeLimits::default()
    };
    assert!(matches!(
        scan_tree(root.path(), &[], PrunedNames::GitMetadata, files),
        Err(TreeScanError::CapExceeded(_))
    ));

    let bytes = TreeLimits {
        max_bytes: 3,
        ..TreeLimits::default()
    };
    assert!(matches!(
        scan_tree(root.path(), &[], PrunedNames::GitMetadata, bytes),
        Err(TreeScanError::CapExceeded(_))
    ));

    let deep = tempfile::tempdir().expect("tempdir");
    write(deep.path(), "a/b/c/d/leaf.txt", "x");
    let depth = TreeLimits {
        max_depth: 2,
        ..TreeLimits::default()
    };
    assert!(matches!(
        scan_tree(deep.path(), &[], PrunedNames::GitMetadata, depth),
        Err(TreeScanError::CapExceeded(_))
    ));

    let long = TreeLimits {
        max_path_bytes: 4,
        ..TreeLimits::default()
    };
    assert!(matches!(
        scan_tree(root.path(), &[], PrunedNames::GitMetadata, long),
        Err(TreeScanError::PathTooLong(_))
    ));
}

#[test]
fn the_caps_are_folded_into_the_digest() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let wide = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("bind");
    let narrow = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits {
            max_files: 1_000,
            ..TreeLimits::default()
        },
    )
    .expect("bind");
    assert_ne!(
        wide.digest, narrow.digest,
        "a digest taken under looser caps must never compare equal to one taken under tighter caps"
    );
}

// ---------------------------------------------------------------------------
// The three races, exercised through the bound-file hasher directly
// ---------------------------------------------------------------------------

fn walk_entry(root: &Path, relative: &str, size: u64, mode: u32) -> WalkEntry {
    let capability = DirCapability::open_root(root).expect("open retained test root");
    let opened = capability
        .open_descendant_file(relative, u64::MAX)
        .map(|file| {
            (
                file_identity(&file).expect("read stable test identity"),
                file_generation(&file).expect("read stable test generation"),
            )
        })
        // Only the vanished-file test fabricates an already-gone walk entry; its
        // open fails before this sentinel identity can be compared.
        .ok();
    WalkEntry {
        relative: relative.to_string(),
        directory: false,
        mode,
        size,
        identity: opened.map(|(identity, _)| identity).unwrap_or((0, 0)),
        generation: opened.map(|(_, generation)| generation),
    }
}

fn hash_test_entry(
    root: &Path,
    entry: &WalkEntry,
    hasher: &mut DigestBuilder,
) -> Result<String, TreeScanError> {
    let capability = DirCapability::open_root(root).expect("open retained test root");
    hash_bound_file(&capability, entry, hasher)
}

fn fresh_hasher() -> DigestBuilder {
    DigestBuilder::new(
        ModeModel::host(),
        TreeLimits::default(),
        &[],
        PrunedNames::None,
        &[],
    )
}

#[test]
fn a_file_larger_than_the_measured_size_is_refused_as_grown() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "a.txt", "0123456789");
    let real_mode = mode_of(&std::fs::metadata(root.path().join("a.txt")).expect("stat"));
    let mut hasher = fresh_hasher();
    // The walk measured 4 bytes and the file holds 10: exactly what an append
    // between the entry scan and the hash looks like.
    let error = hash_test_entry(
        root.path(),
        &walk_entry(root.path(), "a.txt", 4, real_mode),
        &mut hasher,
    )
    .expect_err("a grown file must be refused");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "a.txt"));
}

#[test]
fn a_file_smaller_than_the_measured_size_is_refused_as_truncated() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "a.txt", "0123");
    let real_mode = mode_of(&std::fs::metadata(root.path().join("a.txt")).expect("stat"));
    let mut hasher = fresh_hasher();
    let error = hash_test_entry(
        root.path(),
        &walk_entry(root.path(), "a.txt", 10, real_mode),
        &mut hasher,
    )
    .expect_err("a truncated file must be refused");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "a.txt"));
}

#[cfg(unix)]
#[test]
fn a_file_whose_mode_no_longer_matches_is_refused_as_rebound() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "a.txt", "0123");
    let mut hasher = fresh_hasher();
    let error = hash_test_entry(
        root.path(),
        &walk_entry(root.path(), "a.txt", 4, 0o777),
        &mut hasher,
    )
    .expect_err("a rebound file must be refused");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "a.txt"));
}

#[test]
fn a_file_rebound_to_another_inode_of_the_same_size_and_mode_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    // The decoy the attacker renames INTO place, and the file the walk measured.
    // Same length, same mode: length and mode compares alone accept the swap, so
    // only the recorded filesystem identity can tell them apart.
    write(root.path(), "measured.txt", "AAAA");
    write(root.path(), "decoy.txt", "CCCC");
    #[cfg(windows)]
    make_windows_creation_and_write_times_match(
        &root.path().join("measured.txt"),
        &root.path().join("decoy.txt"),
    );
    let measured = walk_entry(root.path(), "measured.txt", 4, 0o644);
    let decoy = walk_entry(root.path(), "decoy.txt", 4, 0o644);
    assert_eq!(
        std::fs::metadata(root.path().join("measured.txt"))
            .expect("stat")
            .len(),
        std::fs::metadata(root.path().join("decoy.txt"))
            .expect("stat")
            .len(),
        "the two inodes must be the same length for this test to mean anything"
    );
    let real_mode = mode_of(&std::fs::metadata(root.path().join("measured.txt")).expect("stat"));
    assert_eq!(
        real_mode,
        mode_of(&std::fs::metadata(root.path().join("decoy.txt")).expect("stat")),
        "the two inodes must carry the same mode for this test to mean anything"
    );
    assert_ne!(measured.identity, decoy.identity);

    // The rename lands between the walk stat and the open, which is exactly the
    // window this compare exists to close.
    std::fs::rename(
        root.path().join("decoy.txt"),
        root.path().join("measured.txt"),
    )
    .expect("rename the decoy over the measured name");

    let mut hasher = fresh_hasher();
    let entry = WalkEntry {
        relative: "measured.txt".to_string(),
        directory: false,
        mode: real_mode,
        size: 4,
        identity: measured.identity,
        generation: measured.generation,
    };
    let error = hash_test_entry(root.path(), &entry, &mut hasher)
        .expect_err("a name rebound to another inode must be refused");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "measured.txt"));
}

#[cfg(windows)]
fn make_windows_creation_and_write_times_match(source: &Path, destination: &Path) {
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{GetFileTime, SetFileTime};

    let source = std::fs::OpenOptions::new()
        .read(true)
        .open(source)
        .expect("open timestamp source");
    let destination = std::fs::OpenOptions::new()
        .write(true)
        .open(destination)
        .expect("open timestamp destination");
    let mut creation = FILETIME::default();
    let mut write = FILETIME::default();
    // SAFETY: both handles are live and the output structures are writable.
    assert_ne!(
        unsafe {
            GetFileTime(
                source.as_raw_handle(),
                &mut creation,
                null::<FILETIME>().cast_mut(),
                &mut write,
            )
        },
        0,
        "read source timestamps"
    );
    // SAFETY: the destination handle is live and both timestamp pointers refer
    // to initialized FILETIME values.
    assert_ne!(
        unsafe { SetFileTime(destination.as_raw_handle(), &creation, null(), &write,) },
        0,
        "copy source timestamps"
    );

    use std::os::windows::fs::MetadataExt as _;
    let source = source.metadata().expect("source metadata");
    let destination = destination.metadata().expect("destination metadata");
    assert_eq!(source.creation_time(), destination.creation_time());
    assert_eq!(source.last_write_time(), destination.last_write_time());
}

#[test]
fn a_vanished_file_is_refused_rather_than_skipped() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    let mut hasher = fresh_hasher();
    let error = hash_test_entry(
        root.path(),
        &walk_entry(root.path(), "gone.txt", 0, 0o644),
        &mut hasher,
    )
    .expect_err("a vanished file must be refused");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "gone.txt"));
}

#[cfg(unix)]
#[test]
fn a_same_size_in_place_mutation_during_streaming_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    let path = root.path().join("changing.bin");
    std::fs::write(&path, vec![b'A'; 128 * 1024]).expect("write original");
    let mutate = path.clone();
    FILE_HASH_CHUNK_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            tirith_test_support::wait_for_new_file_time();
            std::fs::write(mutate, vec![b'B'; 128 * 1024]).expect("rewrite in place");
        }));
    });

    let error = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect_err("same-size mutation must invalidate the file generation");
    assert!(matches!(error, TreeScanError::Changed(path) if path == "changing.bin"));
}

#[cfg(windows)]
#[test]
fn a_same_size_in_place_writer_is_denied_during_windows_hashing() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    use std::cell::Cell;
    use std::rc::Rc;

    let root = tempfile::tempdir().expect("tempdir");
    let path = root.path().join("changing.bin");
    let original = vec![b'A'; 128 * 1024];
    std::fs::write(&path, &original).expect("write original");
    let expected = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect("stable original");
    let mutate = path.clone();
    let observed = Rc::new(Cell::new(false));
    let attempted = Rc::clone(&observed);
    FILE_HASH_CHUNK_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let error = std::fs::write(&mutate, vec![b'B'; 128 * 1024])
                .expect_err("the native read lease must deny the writer");
            assert_eq!(error.raw_os_error(), Some(32), "ERROR_SHARING_VIOLATION");
            attempted.set(true);
        }));
    });
    let actual = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect("a denied write leaves the original file stable");
    assert!(
        observed.get(),
        "the real write attempt must occur between chunks"
    );
    assert_eq!(actual.digest, expected.digest);
    assert_eq!(actual.files[0].sha256, sha256_hex(&original));
    assert_eq!(std::fs::read(&path).unwrap(), original);
    std::fs::write(&path, vec![b'B'; 128 * 1024]).expect("hash completion releases the lease");
    let changed = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect("a later complete generation can be scanned");
    assert_ne!(changed.digest, actual.digest);
}

#[cfg(windows)]
#[test]
fn a_preexisting_windows_writer_refuses_the_tree_scan_and_releases_handles() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    let path = root.path().join("busy.bin");
    std::fs::write(&path, b"original bytes").unwrap();
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let error = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect_err("an existing writer must prevent a stable digest");
    assert!(matches!(error, TreeScanError::Io(_)));
    drop(writer);
    assert!(scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default()).is_ok());
    std::fs::write(&path, b"later content!").expect("both success and refusal release leases");
}

#[cfg(windows)]
#[test]
fn a_preexisting_windows_writable_mapping_refuses_the_tree_scan() {
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::ptr::null;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_WRITE,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };
    struct Mapping {
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        _handle: OwnedHandle,
    }
    impl Drop for Mapping {
        fn drop(&mut self) {
            unsafe {
                UnmapViewOfFile(self.view);
            }
        }
    }
    let root = tempfile::tempdir().expect("tempdir");
    let path = root.path().join("mapped.bin");
    std::fs::write(&path, b"original bytes").unwrap();
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let handle =
        unsafe { CreateFileMappingW(writer.as_raw_handle(), null(), PAGE_READWRITE, 0, 0, null()) };
    assert!(!handle.is_null() && handle != INVALID_HANDLE_VALUE);
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    let view = unsafe { MapViewOfFile(owned.as_raw_handle(), FILE_MAP_WRITE, 0, 0, 0) };
    assert!(!view.Value.is_null());
    let mapping = Mapping {
        view,
        _handle: owned,
    };
    drop(writer);
    unsafe {
        mapping.view.Value.cast::<u8>().write(b'm');
    }
    let error = scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default())
        .expect_err("closing the writer must not hide its live writable mapping");
    assert!(matches!(error, TreeScanError::Io(_)));
    drop(mapping);
    assert!(scan_tree(root.path(), &[], PrunedNames::None, TreeLimits::default()).is_ok());
}

#[cfg(any(unix, windows))]
#[test]
#[cfg_attr(
    target_os = "android",
    ignore = "an Android app may not make hard links"
)]
fn a_file_with_an_external_hardlink_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let parent = tempfile::tempdir().expect("tempdir");
    let root = parent.path().join("source");
    std::fs::create_dir(&root).expect("source root");
    std::fs::write(root.join("shared.bin"), b"shared").expect("source file");
    std::fs::hard_link(root.join("shared.bin"), parent.path().join("outside.bin"))
        .expect("external hardlink");

    let error = scan_tree(&root, &[], PrunedNames::None, TreeLimits::default())
        .expect_err("external aliases make a tree file unstable");
    assert!(matches!(error, TreeScanError::Changed(path) if path.contains("hard links")));
}

// ---------------------------------------------------------------------------
// Exclusions
// ---------------------------------------------------------------------------

#[test]
fn exclusion_count_and_aggregate_bytes_are_bounded_before_walking() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "one.txt", "one");
    let too_many = (0..=MAX_TREE_EXCLUSIONS)
        .map(|index| format!("missing-{index}"))
        .collect::<Vec<_>>();
    assert!(matches!(
        scan_tree(
            root.path(),
            &too_many,
            PrunedNames::None,
            TreeLimits::default()
        ),
        Err(TreeScanError::CapExceeded(_))
    ));

    let wide = "x".repeat(296);
    let too_wide = (0..900)
        .map(|index| format!("{index:04}{wide}"))
        .collect::<Vec<_>>();
    assert!(scan_tree(
        root.path(),
        &too_wide,
        PrunedNames::None,
        TreeLimits::default()
    )
    .is_err());
}

#[test]
fn git_the_output_root_and_the_receipt_destination_are_all_excluded() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    write(root.path(), "dist/index.html", "<html/>\n");
    write(root.path(), ".git/HEAD", "ref: refs/heads/main\n");
    let exclusions = vec!["dist".to_string(), "build.receipt.json".to_string()];
    let baseline = scan_tree(
        root.path(),
        &exclusions,
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("bind")
    .digest;

    // One new file under each removed path. None of them may move the digest.
    write(root.path(), ".git/ORIG_HEAD", "0000\n");
    write(root.path(), "dist/app.js", "console.log(1)\n");
    write(root.path(), "build.receipt.json", "{}\n");
    let after = scan_tree(
        root.path(),
        &exclusions,
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("bind")
    .digest;
    assert_eq!(
        baseline, after,
        "an excluded path must not reach the source digest"
    );

    // And an UNEXCLUDED sibling must still move it, so the test above is not
    // passing because nothing is being hashed at all.
    write(root.path(), "src/extra.rs", "");
    assert_ne!(
        baseline,
        scan_tree(
            root.path(),
            &exclusions,
            PrunedNames::GitMetadata,
            TreeLimits::default()
        )
        .expect("bind")
        .digest
    );
}

#[test]
fn a_pruned_git_subtree_keeps_its_content_out_but_never_its_existence() {
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    write(root.path(), "vendor/dep/lib.rs", "");
    let bare = source_scan(root.path());
    assert!(bare.pruned.is_empty());

    // A submodule records `.git` as a FILE, not a directory, and it can sit at
    // any depth. Its CONTENT is the object-store pointer and stays out ...
    write(
        root.path(),
        "vendor/dep/.git",
        "gitdir: ../../.git/modules/dep\n",
    );
    let pruned = source_scan(root.path());
    assert_eq!(pruned.pruned, vec!["vendor/dep/.git".to_string()]);
    write(
        root.path(),
        "vendor/dep/.git",
        "gitdir: ../../.git/modules/other\n",
    );
    assert_eq!(
        pruned.digest,
        source_scan(root.path()).digest,
        "the content behind the prune rule is deliberately not bound"
    );

    // ... but the fact that a subtree was removed at all is folded into the
    // digest. Without that, an attacker who can create a directory named `.git`
    // anywhere in the tree ships bytes under a digest that never moves.
    assert_ne!(
        bare.digest, pruned.digest,
        "a pruned path appearing must move the digest"
    );
}

#[test]
fn the_output_tree_binds_content_under_a_directory_named_git() {
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "keep", "keep\n");
    write(root.path(), "assets/.git/app.js", "benign\n");
    let before = output_scan(root.path());
    assert!(
        before.pruned.is_empty(),
        "the output scan prunes nothing by name"
    );
    assert!(before
        .files
        .iter()
        .any(|file| file.path == "assets/.git/app.js"));

    // Build output has no object store to protect a digest from, so a directory
    // named `.git` under it is shipped content: changing it must be visible, and
    // adding a sibling under it must be visible too.
    write(root.path(), "assets/.git/app.js", "MALICIOUS\n");
    let edited = output_scan(root.path());
    assert_ne!(before.digest, edited.digest);
    write(root.path(), "assets/.git/backdoor.js", "steal()\n");
    assert_ne!(edited.digest, output_scan(root.path()).digest);
}

#[test]
fn the_prune_rule_itself_is_folded_into_the_digest() {
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    assert_ne!(
        source_scan(root.path()).digest,
        output_scan(root.path()).digest,
        "two scans that would remove different subtrees must not agree, even over a tree that \
         contains none of them"
    );
}

#[test]
fn the_exclusion_set_is_folded_into_the_digest() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let bare = scan_tree(
        root.path(),
        &[],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("bind");
    let declared = scan_tree(
        root.path(),
        &["dist".to_string()],
        PrunedNames::GitMetadata,
        TreeLimits::default(),
    )
    .expect("bind");
    assert_eq!(
        bare.file_count, declared.file_count,
        "no dist tree exists yet"
    );
    assert_ne!(
        bare.digest, declared.digest,
        "two scans that excluded different sets must not produce the same digest"
    );
}

// ---------------------------------------------------------------------------
// Surrounding facts
// ---------------------------------------------------------------------------

#[test]
fn a_tree_that_is_not_a_repository_records_no_commit() {
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let binding = capture_git_binding(root.path());
    assert_eq!(
        binding.commit, None,
        "a commit must never be fabricated for a non-repository"
    );
}

#[test]
fn a_subdirectory_commit_is_labelled_as_not_the_repository_root() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let binding = capture_git_binding(crate_dir);
    if binding.commit.is_none() {
        return;
    }
    assert_eq!(
        binding.source_is_repository_root,
        Some(false),
        "tirith-core lives inside the repository, not at its root"
    );
}

/// Git starts the filters that a repository's own config names. A receipt must
/// not run them, and must not guess what they would have answered.
#[cfg(unix)]
#[test]
fn the_dirty_flag_never_starts_a_filter_of_the_repository() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let git = |root: &Path, args: &[&str]| {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let output = crate::repo_hooks::run_trusted_git_bounded(root, &args, 64 * 1024).unwrap();
        assert!(output.success, "{args:?}");
    };
    let commit = |root: &Path| {
        git(root, &["init", "-q"]);
        git(
            root,
            &["config", "user.email", "tirith-tests@example.invalid"],
        );
        git(root, &["config", "user.name", "Tirith Tests"]);
        git(root, &["add", "--", "."]);
        git(root, &["commit", "-q", "-m", "initial"]);
    };
    let folder = tempfile::tempdir().expect("tempdir");
    let started = folder.path().join("started");
    let filter = format!(": > '{}'; cat", started.display());
    // The same content with another time makes Git read the file again.
    let touch = |path: &Path| {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
        file.set_modified(past).unwrap();
    };

    let plain = folder.path().join("plain");
    write(&plain, "file", "one\n");
    write(&plain, ".gitattributes", "file filter=probe\n");
    commit(&plain);
    touch(&plain.join("file"));
    assert_eq!(capture_git_binding(&plain).dirty, Some(false));

    // A submodule with a filter: only its recorded commit may be compared.
    let outer = folder.path().join("outer");
    let inner = outer.join("inner");
    write(&inner, "file", "one\n");
    write(&inner, ".gitattributes", "file filter=probe\n");
    commit(&inner);
    write(&outer, "package/file", "one\n");
    commit(&outer);
    git(&inner, &["config", "filter.probe.clean", &filter]);
    touch(&inner.join("file"));
    assert_eq!(capture_git_binding(&outer).dirty, None);
    // The submodule is outside of this folder, but in the same repository.
    let package = outer.join("package");
    assert_eq!(capture_git_binding(&package).dirty, None);
    assert!(!started.exists(), "the filter of a submodule ran");
    git(&outer, &["config", "status.showUntrackedFiles", "no"]);
    write(&outer, "new", "untracked\n");
    assert_eq!(capture_git_binding(&outer).dirty, Some(true));
    assert!(!started.exists(), "the filter of a submodule ran");

    for key in ["filter.probe.clean", "filter.Probe.process"] {
        git(&plain, &["config", key, &filter]);
        touch(&plain.join("file"));
        assert_eq!(capture_git_binding(&plain).dirty, None, "{key}");
        assert!(!started.exists(), "{key} ran");
        git(&plain, &["config", "--unset", key]);
    }
    write(&plain, "file", "two\n");
    assert_eq!(capture_git_binding(&plain).dirty, Some(true));
}

#[test]
fn lockfiles_are_digested_from_the_root_only() {
    let root = tempfile::tempdir().expect("tempdir");
    write(root.path(), "Cargo.lock", "# lock\n");
    write(root.path(), "nested/package-lock.json", "{}\n");
    let found = scan_lockfiles(root.path());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "Cargo.lock");
    assert_eq!(found[0].size, 7);
}

#[test]
fn the_argv_digest_is_taken_after_redaction_not_before() {
    // Two synthetic AWS-shaped keys, assembled at runtime so no credential-shaped
    // literal exists in this file. They differ, but both redact to the same
    // marker, so an argv digest taken AFTER redaction must be identical. A digest
    // taken before redaction would differ, and would also let an attacker confirm
    // a guessed secret by hashing it.
    let first = format!("AKIA{}", "A".repeat(16));
    let second = format!("AKIA{}", "B".repeat(16));
    assert_ne!(first, second);
    let (left, _) = redacted_argv_digest(&["tirith".to_string(), first]);
    let (right, _) = redacted_argv_digest(&["tirith".to_string(), second]);
    assert_eq!(
        left, right,
        "the argv digest must be taken after redaction, not before"
    );

    // A non-secret difference must still move the digest, so the equality above
    // is redaction and not a constant.
    let (other, len) = redacted_argv_digest(&["tirith".to_string(), "--source".to_string()]);
    assert_ne!(left, other);
    assert_eq!(len, 2);
}

#[test]
fn the_argv_digest_length_prefixes_every_element() {
    let (joined, _) = redacted_argv_digest(&["ab".to_string(), "c".to_string()]);
    let (split, _) = redacted_argv_digest(&["a".to_string(), "bc".to_string()]);
    assert_ne!(
        joined, split,
        "two argvs that concatenate to the same bytes must not collide"
    );
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

fn assembled(root: &Path, output: &Path) -> BuildReceipt {
    build_receipt(
        &BuildRequest {
            source: root.to_path_buf(),
            output: output.to_path_buf(),
            extra_exclusions: Vec::new(),
            extra_output_exclusions: Vec::new(),
            execution_receipt: None,
            argv: vec!["tirith".to_string(), "attest".to_string()],
            limits: TreeLimits::default(),
        },
        "a".repeat(64),
    )
}

fn clean_receipt() -> (tempfile::TempDir, BuildReceipt) {
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    write(root.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write(root.path(), "dist/index.html", "<html/>\n");
    let output = root.path().join("dist");
    let receipt = assembled(root.path(), &output);
    (root, receipt)
}

#[test]
fn a_fresh_receipt_is_content_addressed_clean_and_valid() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    assert_eq!(receipt.status, AttestStatus::Clean);
    assert_eq!(receipt.receipt_id.len(), 64);
    assert!(receipt.content_hash_matches());
    receipt.validate().expect("a coherent receipt validates");
    assert!(receipt.subject.source_tree.is_some());
    assert!(receipt.subject.output_tree.is_some());
    assert!(!receipt.coverage.audit_chain_anchored);
}

#[test]
fn receipt_validation_rejects_unbounded_or_noncanonical_exclusions() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    for exclusions in [
        (0..=MAX_TREE_EXCLUSIONS)
            .map(|index| format!("excluded-{index}"))
            .collect::<Vec<_>>(),
        vec!["/not-normalized/".to_string()],
    ] {
        let mut unsafe_receipt = receipt.clone();
        unsafe_receipt.subject.source_exclusions = exclusions;
        unsafe_receipt.signature = None;
        unsafe_receipt.signature_present = false;
        unsafe_receipt.receipt_id = unsafe_receipt.compute_content_hash();
        assert!(unsafe_receipt
            .validate()
            .expect_err("unsafe exclusions must fail before a verification walk")
            .to_string()
            .contains("exclusion"));
    }
}

#[cfg(unix)]
#[test]
fn replacing_the_visible_source_after_its_scan_makes_the_receipt_partial() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let parent = tempfile::tempdir().expect("tempdir");
    let source = parent.path().join("source");
    let retained = parent.path().join("retained-source");
    let output = parent.path().join("output");
    std::fs::create_dir(&source).expect("source");
    std::fs::create_dir(&output).expect("output");
    write(&source, "Cargo.lock", "LOCK-A");
    write(&source, "src/main.rs", "fn main() {}\n");
    write(&output, "app", "binary");

    let visible_source = source.clone();
    let receipt = build_receipt_after_source_scan(
        &BuildRequest {
            source: source.clone(),
            output,
            extra_exclusions: Vec::new(),
            extra_output_exclusions: Vec::new(),
            execution_receipt: None,
            argv: Vec::new(),
            limits: TreeLimits::default(),
        },
        "a".repeat(64),
        move || {
            std::fs::rename(&visible_source, &retained).expect("move retained source");
            std::fs::create_dir(&visible_source).expect("replacement source");
            write(&visible_source, "Cargo.lock", "LOCK-B");
        },
    );

    assert_eq!(receipt.status, AttestStatus::Partial);
    assert!(receipt.subject.source_tree.is_none());
    assert!(receipt.subject.lockfiles.is_empty());
    assert!(receipt.subject.git.commit.is_none());
    assert!(receipt
        .coverage
        .scan_refusal
        .as_deref()
        .is_some_and(|reason| reason.contains("visible source root changed")));
}

#[test]
fn receipt_tree_limits_cannot_raise_or_remove_the_schema_caps() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    type LimitMutation = (&'static str, fn(&mut TreeLimits));

    let (root, receipt) = clean_receipt();
    let output = root.path().join("dist");
    let mutations: [LimitMutation; 8] = [
        ("zero max_files", |limits| limits.max_files = 0),
        ("zero max_bytes", |limits| limits.max_bytes = 0),
        ("zero max_depth", |limits| limits.max_depth = 0),
        ("zero max_path_bytes", |limits| limits.max_path_bytes = 0),
        ("raised max_files", |limits| {
            limits.max_files = MAX_TREE_FILES + 1
        }),
        ("raised max_bytes", |limits| {
            limits.max_bytes = MAX_TREE_BYTES + 1
        }),
        ("raised max_depth", |limits| {
            limits.max_depth = MAX_TREE_DEPTH + 1
        }),
        ("raised max_path_bytes", |limits| {
            limits.max_path_bytes = MAX_RELATIVE_PATH_BYTES + 1
        }),
    ];

    for (label, mutate) in mutations {
        let mut unsafe_receipt = receipt.clone();
        mutate(&mut unsafe_receipt.evidence.limits);
        unsafe_receipt.signature_present = false;
        unsafe_receipt.signature = None;
        unsafe_receipt.receipt_id = unsafe_receipt.compute_content_hash();
        let error = unsafe_receipt
            .validate()
            .expect_err("unsafe receipt limits must fail before a verification scan");
        assert!(
            error.to_string().contains("tree limits are unsafe"),
            "{label} produced the wrong refusal: {error}"
        );

        let verification = verify_build(
            &unsafe_receipt,
            &root.path().join("missing-source"),
            &output.join("missing-output"),
            unsigned_anchor(),
        );
        assert_eq!(verification.status, AttestStatus::Mismatch, "{label}");
        assert!(verification.source_digest.is_none(), "{label}");
        assert!(verification.output_digest.is_none(), "{label}");
        assert_eq!(verification.findings.len(), 1, "{label}");
        assert!(verification.findings[0].contains("tree limits are unsafe"));
    }
}

#[test]
fn the_output_root_is_excluded_from_the_source_digest_by_assembly() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let source = receipt.subject.source_tree.expect("source tree");
    // README.md, src/main.rs, assets/logo.svg and nothing from dist or .git.
    assert_eq!(source.file_count, 3);
    assert!(receipt
        .subject
        .source_exclusions
        .iter()
        .any(|value| value == "dist"));
    assert_eq!(
        receipt.subject.source_pruned,
        vec![".git".to_string()],
        "the receipt must name the subtree the prune rule removed"
    );
    drop(root);
}

#[test]
fn the_receipt_round_trips_and_every_field_is_bound_by_the_content_address() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    let json = receipt.to_json();
    let parsed = BuildReceipt::parse(&json).expect("a receipt round-trips");
    assert_eq!(parsed.receipt_id, receipt.receipt_id);

    for mutate in [
        (|r: &mut BuildReceipt| r.status = AttestStatus::Partial) as fn(&mut _),
        |r: &mut BuildReceipt| r.subject.argv_digest = "b".repeat(64),
        |r: &mut BuildReceipt| r.subject.output_files_truncated = true,
        |r: &mut BuildReceipt| r.coverage.source_scanned = false,
        |r: &mut BuildReceipt| r.policy_projection_hash = "c".repeat(64),
        |r: &mut BuildReceipt| r.evidence.limits.max_files = 7,
        |r: &mut BuildReceipt| r.caveats.push("extra".to_string()),
    ] {
        let mut tampered = receipt.clone();
        mutate(&mut tampered);
        assert!(
            !tampered.content_hash_matches(),
            "an edited receipt must not still match its content address"
        );
        assert!(tampered.validate().is_err());
    }
}

#[test]
fn build_receipt_parsing_rejects_duplicate_members_before_validation() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    let json = receipt.to_json();
    let duplicate = json.replacen(
        "\"receipt_id\":",
        "\"receipt_id\": \"attacker-selected\", \"receipt_id\":",
        1,
    );

    let error = BuildReceipt::parse(&duplicate).expect_err("duplicate keys must be refused");
    assert!(error.to_string().contains("duplicate JSON object key"));

    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("receipt.json");
    std::fs::write(&path, duplicate).expect("write duplicate-key receipt");
    assert!(BuildReceipt::load_unvalidated(&path)
        .expect_err("the public file loader must use the same strict parser")
        .to_string()
        .contains("duplicate JSON object key"));
}

#[test]
fn build_receipt_parsing_rejects_unknown_root_and_nested_members() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    let original: serde_json::Value =
        serde_json::from_str(&receipt.to_json()).expect("receipt JSON value");

    for (label, mutate) in [
        (
            "root",
            (|value: &mut serde_json::Value| value["reproducible"] = true.into())
                as fn(&mut serde_json::Value),
        ),
        ("subject", |value| {
            value["subject"]["attacker_note"] = "trusted".into()
        }),
        ("limits", |value| {
            value["evidence"]["limits"]["unbounded"] = true.into()
        }),
        ("output manifest entry", |value| {
            value["subject"]["output_files"][0]["download_url"] = "https://attacker.invalid".into()
        }),
    ] {
        let mut injected = original.clone();
        mutate(&mut injected);
        let encoded = serde_json::to_string(&injected).expect("encode injected receipt");
        let error = BuildReceipt::parse(&encoded)
            .expect_err("unknown receipt members must never be dropped before verification");
        assert!(
            error.to_string().contains("unknown field"),
            "{label} member produced the wrong refusal: {error}"
        );
    }
}

#[test]
fn build_receipt_publication_is_bounded_atomic_and_idempotent() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_fixture, receipt) = clean_receipt();
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("receipt.json");

    receipt.write_to(&path).expect("first publication");
    let first = std::fs::read(&path).expect("published receipt");
    receipt.write_to(&path).expect("idempotent publication");
    let second = std::fs::read(&path).expect("republished receipt");
    assert_eq!(first, second);
    assert_eq!(
        BuildReceipt::load(&path)
            .expect("load retained receipt")
            .receipt_id,
        receipt.receipt_id
    );
    assert!(std::fs::read_dir(directory.path())
        .expect("list publication directory")
        .filter_map(Result::ok)
        .all(|entry| !entry
            .file_name()
            .to_string_lossy()
            .contains("tirith-contained")));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)
                .expect("receipt metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let oversized = directory.path().join("oversized.json");
    let file = std::fs::File::create(&oversized).expect("oversized receipt");
    file.set_len(MAX_BUILD_RECEIPT_BYTES + 1)
        .expect("extend receipt past cap");
    assert!(BuildReceipt::load_unvalidated(&oversized).is_err());
}

#[cfg(unix)]
#[test]
fn build_receipt_leaf_symlinks_and_special_files_are_refused_without_mutation() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    use std::os::unix::fs::FileTypeExt as _;

    let (_fixture, receipt) = clean_receipt();
    let directory = tempfile::tempdir().expect("tempdir");
    let victim = directory.path().join("victim.json");
    let symlink = directory.path().join("symlink.json");
    std::fs::write(&victim, b"victim sentinel").expect("victim");
    std::os::unix::fs::symlink(&victim, &symlink).expect("symlink");

    assert!(receipt.write_to(&symlink).is_err());
    assert!(BuildReceipt::load_unvalidated(&symlink).is_err());
    assert_eq!(
        std::fs::read(&victim).expect("victim remains"),
        b"victim sentinel"
    );

    let outside_parent = tempfile::tempdir().expect("outside parent");
    let linked_parent = directory.path().join("linked-parent");
    std::os::unix::fs::symlink(outside_parent.path(), &linked_parent).expect("parent symlink");
    let redirected = linked_parent.join("receipt.json");
    assert!(receipt.write_to(&redirected).is_err());
    assert!(BuildReceipt::load_unvalidated(&redirected).is_err());
    assert!(!outside_parent.path().join("receipt.json").exists());

    let fifo = directory.path().join("receipt.fifo");
    let encoded = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("cstring");
    // SAFETY: the path is NUL-terminated and owned by this temporary directory.
    assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
    assert!(receipt.write_to(&fifo).is_err());
    assert!(BuildReceipt::load_unvalidated(&fifo).is_err());
    assert!(std::fs::symlink_metadata(&fifo)
        .expect("fifo remains")
        .file_type()
        .is_fifo());

    let directory_leaf = directory.path().join("receipt.directory");
    std::fs::create_dir(&directory_leaf).expect("directory leaf");
    assert!(receipt.write_to(&directory_leaf).is_err());
    assert!(BuildReceipt::load_unvalidated(&directory_leaf).is_err());
    assert!(directory_leaf.is_dir());
}

#[cfg(unix)]
#[test]
fn build_receipt_read_and_write_stay_under_the_retained_parent() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_fixture, receipt) = clean_receipt();
    let holder = tempfile::tempdir().expect("tempdir");
    let parent = holder.path().join("parent");
    let displaced = holder.path().join("held-parent");
    std::fs::create_dir(&parent).expect("parent");
    let destination = parent.join("receipt.json");
    let capability = prepare_build_receipt_file(&destination).expect("retain destination parent");

    let outside = tempfile::tempdir().expect("outside");
    let outside_receipt = outside.path().join("receipt.json");
    std::fs::write(&outside_receipt, b"outside sentinel").expect("outside sentinel");
    std::fs::rename(&parent, &displaced).expect("displace parent");
    std::os::unix::fs::symlink(outside.path(), &parent).expect("redirect visible parent");

    write_build_receipt_to_capability(&receipt, &capability)
        .expect("publish through retained parent");
    assert_eq!(
        load_build_receipt_from_capability(&capability)
            .expect("read through retained parent")
            .receipt_id,
        receipt.receipt_id
    );
    assert!(displaced.join("receipt.json").is_file());
    assert_eq!(
        std::fs::read(&outside_receipt).expect("outside remains"),
        b"outside sentinel"
    );
}

#[test]
fn stripping_the_signature_fails_verification_instead_of_reading_as_unsigned() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, mut receipt) = clean_receipt();
    // Sign the way the audit chain would, then re-stamp the content address so
    // the receipt is internally the same as one produced on a machine with a
    // signing key configured.
    receipt.signature_present = true;
    receipt.receipt_id = receipt.compute_content_hash();
    receipt.signature = Some("not-verified-here".to_string());
    receipt
        .validate()
        .expect("a signed receipt validates before tampering");

    let mut stripped = receipt.clone();
    stripped.signature = None;
    assert!(
        stripped.content_hash_matches(),
        "the content address deliberately blanks the signature field"
    );
    let error = stripped
        .validate()
        .expect_err("a stripped signature must fail verification");
    assert!(error.to_string().contains("signature"));
}

#[test]
fn a_deployment_receipt_does_not_deserialize_as_a_build_receipt() {
    let deployment = crate::deployment_receipt::DeploymentReceipt::new(
        crate::deployment_receipt::DeploymentReceiptFacts {
            policy_projection_hash: "a".repeat(64),
            status: AttestStatus::Partial,
            subject: crate::deployment_receipt::DeploymentSubject {
                build_receipt_id: "b".repeat(64),
                build_receipt_status: AttestStatus::Clean,
                output_tree_digest: None,
                base_url: "https://app.example".to_string(),
                origin: "https://app.example".to_string(),
                route_map_source: "default".to_string(),
                route_count: 0,
            },
            routes: Vec::new(),
            coverage: crate::deployment_receipt::DeploymentCoverage {
                build_receipt_verified: true,
                build_signature: SignatureTrust::Unsigned,
                route_map_refusal: None,
                output_files_total: 0,
                routes_requested: 0,
                routes_matched: 0,
                routes_mismatched: 0,
                routes_partial: 0,
                audit_chain_anchored: false,
            },
        },
    );
    let error = BuildReceipt::parse(&deployment.to_json())
        .expect_err("a deployment receipt is not a build receipt");
    assert!(matches!(error, BuildReceiptError::Malformed(_)));
}

#[test]
fn the_serialized_receipt_carries_no_argv_and_no_host_path() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let json = serde_json::to_string(&receipt).expect("serialize");
    assert!(json.contains("argv_digest"));
    assert!(!json.contains("\"argv\""));
    // The temporary directory's absolute path is the operator's machine layout.
    let host_path = root.path().display().to_string();
    assert!(
        !json.contains(&host_path),
        "no absolute host path may reach a durable receipt"
    );
    assert!(!json.contains("/Users/"));
    assert!(!json.contains("/home/"));
}

#[test]
fn a_clean_status_requires_both_trees_an_untruncated_manifest_and_no_refusal() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    for mutate in [
        (|r: &mut BuildReceipt| r.coverage.source_scanned = false) as fn(&mut _),
        |r: &mut BuildReceipt| r.coverage.output_scanned = false,
        |r: &mut BuildReceipt| r.coverage.scan_refusal = Some("a cap".to_string()),
        |r: &mut BuildReceipt| r.subject.output_files_truncated = true,
        |r: &mut BuildReceipt| r.subject.source_tree = None,
    ] {
        let mut broken = receipt.clone();
        mutate(&mut broken);
        // Re-stamp so the ONLY thing wrong is the honesty rule, not the address.
        broken.receipt_id = broken.compute_content_hash();
        assert!(
            broken.validate().is_err(),
            "a clean receipt must not survive losing its coverage"
        );
    }
}

#[test]
fn an_unreadable_output_tree_produces_a_partial_receipt_not_a_clean_one() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let receipt = assembled(root.path(), &root.path().join("does-not-exist"));
    assert_eq!(receipt.status, AttestStatus::Partial);
    assert!(receipt.coverage.scan_refusal.is_some());
    assert!(!receipt.coverage.output_scanned);
    receipt
        .validate()
        .expect("a partial receipt is still valid");
}

#[test]
fn a_receipt_that_drops_its_caveats_is_refused() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, mut receipt) = clean_receipt();
    receipt.caveats.clear();
    receipt.receipt_id = receipt.compute_content_hash();
    assert!(receipt.validate().is_err());
}

// ---------------------------------------------------------------------------
// Execution link
// ---------------------------------------------------------------------------

fn full_coverage(all: bool) -> crate::capsule::CapsuleCoverage {
    crate::capsule::CapsuleCoverage {
        fs_read_enforced: all,
        fs_write_enforced: all,
        exec_limited: all,
        network_raw_denied: all,
        domain_proxy_enforced: false,
        resource_limits_enforced: all,
        env_isolated: all,
        handles_isolated: all,
    }
}

/// A capsule receipt shaped exactly the way `cli::capsule_run` emits one: the
/// input inventory is the project copy BEFORE the build (equal to the source
/// tree, since the copy is faithful) and the output inventory is the whole copy
/// AFTER it, which is a different tree from any dist directory and is deleted
/// before the run ends.
fn capsule_for(source: &Path, output: &Path) -> CapsuleRunReceipt {
    let tree = |digest: Option<String>| {
        digest.map(|digest| CapsuleTreeDigest {
            digest,
            file_count: 1,
            total_bytes: 1,
            complete: true,
        })
    };
    // The ephemeral copy after the build: the project plus whatever the build
    // wrote into it. Deliberately NOT an inventory of `output`.
    let post_build = {
        let copy = tempfile::tempdir().expect("tempdir");
        write(copy.path(), "src/main.rs", "fn main() {}\n");
        write(copy.path(), "dist/index.html", "<html/>\n");
        capsule_source_inventory(copy.path())
    };
    let _ = output;
    let mut receipt = CapsuleRunReceipt::new(CapsuleRunFacts {
        status: CapsuleRunStatus::Contained,
        policy_projection_hash: "a".repeat(64),
        task_gate_binding: "task_gate:v1:mode=off;denied=".to_string(),
        subject: CapsuleRunSubject {
            preset: "untrusted-project".to_string(),
            argv_digest: "b".repeat(64),
            argv_len: 2,
            project_input: tree(capsule_source_inventory(source)),
            project_output: tree(post_build),
        },
        evidence: CapsuleRunEvidence {
            backend_id: "landlock-seccomp".to_string(),
            platform: "linux/x86_64".to_string(),
            limits: crate::capsule::ResourceLimits::conservative(),
            child_exit_code: Some(0),
            decision: CapsuleRunDecision::TargetCompleted,
            termination_kind: None,
            reason: None,
            project_copy_materialized: true,
            cleanup_confirmed: true,
            diff: crate::capsule_project::ProjectDiff::default(),
        },
        coverage: CapsuleRunCoverage {
            requested: full_coverage(true),
            achieved: full_coverage(true),
            parent_enforced_dimensions: vec!["wall_clock_seconds".to_string()],
        },
    });
    // The signing key is not configured in a test process, so the receipt comes
    // back unsigned. A capsule receipt's content address blanks the signature,
    // so a REAL detached signature attached afterwards leaves the document valid
    // and is what the link's signature requirement is exercised against.
    let key = test_signing_key();
    receipt.signature = Some(detached(&receipt.signing_payload(), &key));
    receipt
}

/// The fixture a real `capsule run` over this source tree would produce, and the
/// inventory the link compares it against.
fn capsule_fixture() -> (tempfile::TempDir, CapsuleRunReceipt, Option<String>) {
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let output = root.path().join("dist");
    std::fs::create_dir(&output).expect("mkdir");
    write(&output, "index.html", "<html/>\n");
    let capsule = capsule_for(root.path(), &output);
    let inventory = capsule_source_inventory(root.path());
    (root, capsule, inventory)
}

#[test]
fn capsule_receipt_loader_rejects_duplicate_members() {
    let (_root, capsule, _inventory) = capsule_fixture();
    let duplicate = serde_json::to_string_pretty(&capsule)
        .expect("serialize capsule receipt")
        .replacen(
            "\"receipt_id\":",
            "\"receipt_id\": \"attacker-selected\", \"receipt_id\":",
            1,
        );
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("capsule.json");
    std::fs::write(&path, duplicate).expect("write duplicate-key capsule receipt");

    assert!(load_capsule_receipt(&path)
        .expect_err("duplicate keys must not reach the execution-link verifier")
        .contains("duplicate JSON object key"));
}

#[test]
fn a_capsule_receipt_whose_signature_verifies_and_binds_this_source_tree_is_verified() {
    let (_root, capsule, inventory) = capsule_fixture();
    let link = evaluate_execution_link(
        &capsule,
        inventory.as_deref(),
        anchor_for(&test_signing_key()),
    );
    assert_eq!(
        link.reasons,
        Vec::<String>::new(),
        "a fully coherent link must name no reason"
    );
    assert_eq!(link.verdict, ExecutionVerdict::Verified);
    assert!(link.linked);
    assert_eq!(link.input_digest_matches, Some(true));
    assert_eq!(link.capsule_signature, Some(SignatureTrust::Verified));
    // Recorded verbatim, never compared: it inventories a directory that no
    // longer exists.
    assert!(link.capsule_output_digest.is_some());
}

#[test]
fn a_capsule_signature_that_does_not_verify_is_never_accepted_on_presence_alone() {
    let (_root, capsule, inventory) = capsule_fixture();
    let anchor = anchor_for(&test_signing_key());

    // Exactly the forgery the reviewer built: a hand-written receipt whose every
    // recomputable field is coherent, carrying a string in the signature slot.
    let mut forged = capsule.clone();
    forged.signature = Some("this-is-not-a-signature".to_string());
    let link = evaluate_execution_link(&forged, inventory.as_deref(), anchor);
    assert_eq!(
        link.verdict,
        ExecutionVerdict::Observed,
        "a signature is a signature only when it verifies"
    );
    assert_eq!(link.capsule_signature, Some(SignatureTrust::Rejected));
    assert!(link
        .reasons
        .iter()
        .any(|reason| reason.contains("does not verify")));

    // A genuine signature checked against a DIFFERENT key is equally rejected.
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let link = evaluate_execution_link(&capsule, inventory.as_deref(), anchor_for(&other));
    assert_eq!(link.verdict, ExecutionVerdict::Observed);

    // And an installation with no key at all cannot check it, which is an
    // absence of evidence rather than a pass.
    let link = evaluate_execution_link(&capsule, inventory.as_deref(), unsigned_anchor());
    assert_eq!(link.verdict, ExecutionVerdict::Observed);
    assert_eq!(link.capsule_signature, Some(SignatureTrust::Uncheckable));
}

#[test]
fn every_missing_execution_requirement_downgrades_the_link_and_names_itself() {
    let (root, _capsule, inventory) = capsule_fixture();
    let output = root.path().join("dist");
    let anchor = anchor_for(&test_signing_key());

    /// One way a capsule receipt can fail to prove a contained build, applied to
    /// an otherwise fully coherent receipt.
    type Defect = fn(&mut CapsuleRunReceipt);

    let cases: Vec<(&str, Defect)> = vec![
        ("unsigned", |receipt| receipt.signature = None),
        ("not contained", |receipt| {
            receipt.status = CapsuleRunStatus::Partial
        }),
        ("degraded", |receipt| {
            receipt.coverage.achieved.network_raw_denied = false
        }),
        ("terminated", |receipt| {
            receipt.evidence.decision = CapsuleRunDecision::TerminatedByTirith
        }),
        ("failed child", |receipt| {
            receipt.evidence.child_exit_code = Some(1)
        }),
        ("no input digest", |receipt| {
            receipt.subject.project_input = None
        }),
        ("incomplete input digest", |receipt| {
            if let Some(tree) = receipt.subject.project_input.as_mut() {
                tree.complete = false;
            }
        }),
        ("wrong input digest", |receipt| {
            if let Some(tree) = receipt.subject.project_input.as_mut() {
                tree.digest = "f".repeat(64);
            }
        }),
        ("no output digest", |receipt| {
            receipt.subject.project_output = None
        }),
    ];

    for (label, mutate) in cases {
        let mut capsule = capsule_for(root.path(), &output);
        mutate(&mut capsule);
        let link = evaluate_execution_link(&capsule, inventory.as_deref(), anchor);
        assert_eq!(
            link.verdict,
            ExecutionVerdict::Observed,
            "{label} must not be recorded as verified"
        );
        assert!(
            !link.reasons.is_empty(),
            "{label} must name why it is not verified"
        );
    }
}

#[test]
fn an_absent_execution_receipt_is_observed_and_says_so() {
    let link = ExecutionLink::default();
    assert_eq!(link.verdict, ExecutionVerdict::Observed);
    assert_eq!(link.reasons.len(), 1);
    assert!(link.reasons[0].contains("no capsule execution receipt"));
}

#[test]
fn an_execution_receipt_that_does_not_prove_containment_makes_the_receipt_partial() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let output = root.path().join("dist");
    std::fs::create_dir(&output).expect("mkdir");
    write(&output, "index.html", "<html/>\n");
    let bogus = root.path().join("not-a-receipt.json");
    std::fs::write(&bogus, "{}").expect("write");

    let receipt = build_receipt(
        &BuildRequest {
            source: root.path().to_path_buf(),
            output: output.clone(),
            extra_exclusions: Vec::new(),
            extra_output_exclusions: Vec::new(),
            execution_receipt: Some(bogus),
            argv: vec!["tirith".to_string()],
            limits: TreeLimits::default(),
        },
        "a".repeat(64),
    );
    assert_eq!(
        receipt.evidence.execution.verdict,
        ExecutionVerdict::Observed
    );
    assert!(receipt.evidence.execution.linked);
    assert!(!receipt.evidence.execution.reasons.is_empty());
    // An operator who asked for a containment link and did not get one must not
    // be handed exit 0, which is what `--execution-receipt` promises in help.
    assert_eq!(
        receipt.status,
        AttestStatus::Partial,
        "a link that was asked for and did not stand up is a partial receipt"
    );
    assert_eq!(receipt.status.exit_code(), 3);
    receipt.validate().expect("the receipt is still valid");

    // And the honesty rule holds at the document level too: re-stamping a clean
    // status over an unverified link must not validate.
    let mut relabelled = receipt.clone();
    relabelled.status = AttestStatus::Clean;
    relabelled.coverage.scan_refusal = None;
    relabelled.receipt_id = relabelled.compute_content_hash();
    assert!(relabelled.validate().is_err());
}

#[test]
fn an_unlinked_build_stays_clean_even_though_the_default_link_is_observed() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, receipt) = clean_receipt();
    assert!(!receipt.evidence.execution.linked);
    assert_eq!(
        receipt.evidence.execution.verdict,
        ExecutionVerdict::Observed
    );
    assert_eq!(
        receipt.status,
        AttestStatus::Clean,
        "not asking for a containment link is not a finding"
    );
}

// ---------------------------------------------------------------------------
// verify-build
// ---------------------------------------------------------------------------

#[test]
fn verify_build_is_clean_on_an_unchanged_tree_and_mismatch_on_a_changed_one() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let output = root.path().join("dist");

    let clean = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(clean.status, AttestStatus::Clean);
    assert!(clean.findings.is_empty());
    assert_eq!(clean.status.exit_code(), 0);

    write(root.path(), "src/main.rs", "fn main() { println!(); }\n");
    let changed = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(changed.status, AttestStatus::Mismatch);
    assert_eq!(changed.status.exit_code(), 1);
    assert!(changed
        .findings
        .iter()
        .any(|finding| finding.contains("source tree no longer matches")));
}

#[test]
fn verify_build_is_partial_when_a_tree_cannot_be_re_read() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let verification = verify_build(
        &receipt,
        root.path(),
        &root.path().join("gone"),
        unsigned_anchor(),
    );
    assert_eq!(verification.status, AttestStatus::Partial);
    assert_eq!(verification.status.exit_code(), 3);
    assert!(verification
        .findings
        .iter()
        .any(|finding| finding.starts_with("output:")));
}

#[test]
fn verify_build_refuses_a_receipt_that_failed_its_own_integrity_rules() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, mut receipt) = clean_receipt();
    let output = root.path().join("dist");
    receipt.subject.argv_digest = "d".repeat(64);
    let verification = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(verification.status, AttestStatus::Mismatch);
    assert_eq!(verification.findings.len(), 1);
}

#[test]
fn verify_build_cannot_be_clean_over_a_receipt_that_was_itself_partial() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let root = tempfile::tempdir().expect("tempdir");
    sample_tree(root.path());
    let output = root.path().join("dist");
    std::fs::create_dir(&output).expect("mkdir");
    write(&output, "index.html", "<html/>\n");

    let mut receipt = assembled(root.path(), &output);
    receipt.status = AttestStatus::Partial;
    receipt.receipt_id = receipt.compute_content_hash();

    let verification = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(verification.status, AttestStatus::Partial);
    assert!(verification
        .findings
        .iter()
        .any(|finding| finding.contains("the receipt itself is partial")));
}

#[test]
fn a_receipt_bound_under_another_permission_model_is_partial_not_mismatch() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, mut receipt) = clean_receipt();
    let output = root.path().join("dist");
    let other = if ModeModel::host() == ModeModel::UnixPermissions {
        ModeModel::WindowsReadonly
    } else {
        ModeModel::UnixPermissions
    };
    if let Some(tree) = receipt.subject.source_tree.as_mut() {
        tree.mode_model = other;
    }
    if let Some(tree) = receipt.subject.output_tree.as_mut() {
        tree.mode_model = other;
    }
    receipt.receipt_id = receipt.compute_content_hash();

    let verification = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(
        verification.status,
        AttestStatus::Partial,
        "a tree that cannot be compared here must not be reported as changed"
    );
}

#[test]
fn verify_build_refuses_a_receipt_whose_signature_does_not_verify() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let key = test_signing_key();
    let (root, mut receipt) = clean_receipt();
    let output = root.path().join("dist");
    let anchor = anchor_for(&key);

    // The honest signed receipt verifies.
    sign_build_receipt(&mut receipt, &key);
    let honest = verify_build(&receipt, root.path(), &output, anchor);
    assert_eq!(honest.status, AttestStatus::Clean);
    assert_eq!(honest.signature, SignatureTrust::Verified);

    // Attaching a fabricated signature and re-stamping the content address is
    // the whole forgery: `receipt_id` is a keyless sha256 anyone who can write
    // the file can recompute. It must not read as the MORE trustworthy document.
    let mut forged = receipt.clone();
    forged.signature = Some("AAAA-not-a-real-ed25519-signature".to_string());
    forged.receipt_id = forged.compute_content_hash();
    let verification = verify_build(
        &forged,
        &root.path().join("missing-source"),
        &root.path().join("missing-output"),
        anchor,
    );
    assert_eq!(verification.status, AttestStatus::Mismatch);
    assert_eq!(verification.status.exit_code(), 1);
    assert_eq!(verification.signature, SignatureTrust::Rejected);
    assert!(verification
        .findings
        .iter()
        .any(|finding| finding.contains("does not verify")));
    assert!(verification.source_digest.is_none());
    assert!(verification.output_digest.is_none());
    assert_eq!(
        verification.findings.len(),
        1,
        "a rejected receipt must not drive either filesystem scan"
    );

    // A genuine signature over DIFFERENT content is equally rejected: this is
    // the spliced-subject forgery, where a stale signature is retained over a
    // receipt whose subject was swapped and whose id was recomputed.
    let mut spliced = receipt.clone();
    spliced.subject.source_exclusions = vec!["src".to_string(), "assets".to_string()];
    spliced.receipt_id = spliced.compute_content_hash();
    let verification = verify_build(
        &spliced,
        &root.path().join("missing-source"),
        &root.path().join("missing-output"),
        anchor,
    );
    assert_eq!(verification.status, AttestStatus::Mismatch);
    assert_eq!(verification.signature, SignatureTrust::Rejected);
}

#[test]
fn verify_build_refuses_an_unsigned_receipt_on_an_installation_that_signs() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let output = root.path().join("dist");
    assert!(receipt.signature.is_none());

    // Deleting the signature is the cheapest forgery there is, so on a signing
    // installation an unsigned document is a stripped one.
    let signing = SignatureAnchor {
        verifying_key: Some(test_signing_key().verifying_key().to_bytes()),
        signing_expected: true,
    };
    let verification = verify_build(&receipt, root.path(), &output, signing);
    assert_eq!(verification.status, AttestStatus::Mismatch);
    assert_eq!(verification.signature, SignatureTrust::Rejected);

    // The same document on an installation that signs nothing is honestly
    // unsigned, and still clean.
    let verification = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    assert_eq!(verification.status, AttestStatus::Clean);
    assert_eq!(verification.signature, SignatureTrust::Unsigned);
}

#[test]
fn verify_build_is_partial_when_a_signature_cannot_be_checked() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let key = test_signing_key();
    let (root, mut receipt) = clean_receipt();
    sign_build_receipt(&mut receipt, &key);

    let no_key = SignatureAnchor {
        verifying_key: None,
        signing_expected: true,
    };
    let verification = verify_build(
        &receipt,
        &root.path().join("missing-source"),
        &root.path().join("missing-output"),
        no_key,
    );
    assert_eq!(verification.status, AttestStatus::Partial);
    assert_eq!(verification.signature, SignatureTrust::Uncheckable);
    assert!(verification
        .findings
        .iter()
        .any(|finding| finding.contains("could not be checked")));
    assert!(verification.source_digest.is_none());
    assert!(verification.output_digest.is_none());
    assert_eq!(
        verification.findings.len(),
        1,
        "an uncheckable receipt must not drive either filesystem scan"
    );
}

#[test]
fn verify_build_reports_the_exclusion_sets_and_the_covered_counts() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (root, receipt) = clean_receipt();
    let output = root.path().join("dist");
    let verification = verify_build(&receipt, root.path(), &output, unsigned_anchor());
    // A forged exclusion set wide enough to swallow every top-level entry makes
    // one receipt verify against two unrelated trees. The answer has to carry
    // the set and the count, or "clean" is unreadable.
    assert!(verification
        .source_exclusions
        .iter()
        .any(|value| value == "dist"));
    assert_eq!(verification.source_files, Some(3));
    assert_eq!(verification.output_files, Some(1));
}

#[test]
fn an_output_manifest_over_the_cap_is_refused_as_a_document() {
    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let (_root, mut receipt) = clean_receipt();
    // A hand-edited receipt carrying more manifest entries than the schema can
    // produce is a request amplifier for `attest deployment`, so the document
    // itself refuses it.
    let file = receipt.subject.output_files[0].clone();
    receipt.subject.output_files = (0..=MAX_RECORDED_OUTPUT_FILES)
        .map(|index| TreeFile {
            path: format!("f{index}.js"),
            ..file.clone()
        })
        .collect();
    receipt.status = AttestStatus::Partial;
    receipt.receipt_id = receipt.compute_content_hash();
    let error = receipt
        .validate()
        .expect_err("an oversized manifest must be refused");
    assert!(error.to_string().contains("over the"));
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

#[test]
fn the_status_exit_codes_are_the_documented_ones() {
    assert_eq!(AttestStatus::Clean.exit_code(), 0);
    assert_eq!(AttestStatus::Mismatch.exit_code(), 1);
    assert_eq!(AttestStatus::Partial.exit_code(), 3);
    assert_eq!(
        AttestStatus::Partial.worst(AttestStatus::Mismatch),
        AttestStatus::Mismatch
    );
    assert_eq!(
        AttestStatus::Clean.worst(AttestStatus::Partial),
        AttestStatus::Partial
    );
}
