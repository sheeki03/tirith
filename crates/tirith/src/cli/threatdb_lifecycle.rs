//! Exact signed ThreatDB candidates, plus the guarded dashboard refresh that
//! runs the same update code as `tirith threatdb update`.
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
use tirith_core::threatdb::{ThreatDb, ThreatDbCache};

use super::{PrimaryError, UpdateOutcome};

use crate::cli::control::identity::DirectoryIdentity;
use crate::cli::setup::fs_helpers;

enum Candidate<'a> {
    Index {
        index: &'a super::IndexV2,
        selected_format: u32,
    },
    Legacy {
        manifest: super::Manifest,
    },
}

struct Asset<'a> {
    sequence: u64,
    format: u32,
    url: &'a str,
    sha256: &'a str,
    size: u64,
}

impl Candidate<'_> {
    fn asset(&self, key: &VerifyingKey) -> Result<Asset<'_>, String> {
        match self {
            Self::Index {
                index,
                selected_format,
            } => {
                index.verify_signature_with_key(key)?;
                let asset = index
                    .select_asset(env!("CARGO_PKG_VERSION"))
                    .ok_or("prepared index no longer has a compatible asset")?;
                if asset.format != *selected_format {
                    return Err("prepared asset differs from signed index selection".into());
                }
                Ok(Asset {
                    sequence: index.sequence,
                    format: asset.format,
                    url: &asset.url,
                    sha256: &asset.sha256,
                    size: asset.size,
                })
            }
            Self::Legacy { manifest } => {
                manifest.verify_signature_with_key(key)?;
                if manifest.size == 0
                    || manifest.size > super::MAX_DB_SIZE
                    || manifest.sha256.len() != 64
                    || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("prepared manifest has invalid asset bounds".into());
                }
                Ok(Asset {
                    sequence: manifest.version,
                    format: 1,
                    url: &manifest.url,
                    sha256: &manifest.sha256,
                    size: manifest.size,
                })
            }
        }
    }
}

/// Shared by the foreground, background and dashboard updaters. Only the
/// foreground CLI can request rollback; discovery never conveys that grant.
pub(super) struct PrimaryUpdate<'a> {
    pub(super) cache: &'a ThreatDbCache,
    pub(super) key: &'a VerifyingKey,
    pub(super) force: bool,
    pub(super) before_publish: &'a dyn Fn(bool) -> Result<(), String>,
}

impl PrimaryUpdate<'_> {
    pub(super) fn run(
        &self,
        fetch_index: impl FnMut(&str) -> Result<Option<super::IndexV2>, String>,
        fetch_legacy: impl FnMut(&str) -> Result<super::Manifest, String>,
        mut download: impl FnMut(&str, u64) -> Result<Vec<u8>, String>,
    ) -> Result<UpdateOutcome, String> {
        let index = match super::fetch_index_v2_with(fetch_index, self.key) {
            Ok(index) => index,
            Err(PrimaryError::Refused(error)) => return Err(error),
            Err(PrimaryError::Unavailable(error)) => {
                eprintln!("tirith: signed index unavailable ({error}); checking independently signed legacy manifest");
                None
            }
        };
        if let Some(index) = &index {
            if let Some(asset) = index.select_asset(env!("CARGO_PKG_VERSION")) {
                let candidate = Candidate::Index {
                    index,
                    selected_format: asset.format,
                };
                match self.apply_primary(&candidate, &mut download) {
                    Ok(outcome) => return Ok(outcome),
                    Err(PrimaryError::Refused(error)) => return Err(error),
                    Err(PrimaryError::Unavailable(error)) => {
                        eprintln!("tirith: selected index asset unavailable ({error}); trying independently signed legacy manifest");
                    }
                }
            }
        }

        let manifest = super::fetch_manifest_with(fetch_legacy, self.key)?;
        // Even when the selected asset failed, an authenticated index still
        // commits to its legacy bytes for that generation.
        if let Some(index) = index.filter(|index| index.sequence == manifest.version) {
            if index.assets.iter().any(|asset| {
                asset.format == 1
                    && (asset.size != manifest.size || asset.sha256 != manifest.sha256)
            }) {
                return Err("threat DB equivocation between index and legacy manifest".into());
            }
        }
        self.apply_primary(&Candidate::Legacy { manifest }, download)
            .map_err(PrimaryError::into_message)
    }

    // Re-read after the guard or durable install. The supplemental overlay may
    // have changed independently, but the selected primary must match exactly.
    fn confirm_installed(&self, asset: &Asset<'_>) -> Result<(), PrimaryError> {
        if !self.cache.accepted_for_update()?.is_some_and(|observed| {
            observed.is_installed() && observed.primary().matches_primary(asset.size, asset.sha256)
        }) {
            return Err(PrimaryError::Refused(
                "installed threat DB does not match the selected signed primary".into(),
            ));
        }
        Ok(())
    }

    fn apply_primary(
        &self,
        candidate: &Candidate<'_>,
        download: impl FnOnce(&str, u64) -> Result<Vec<u8>, String>,
    ) -> Result<UpdateOutcome, PrimaryError> {
        let asset = candidate.asset(self.key)?;
        let accepted = self.cache.accepted_for_update()?;
        let current = accepted.as_ref().map(|observed| observed.primary());
        let generation = current.map(|db| (db.build_sequence(), db.stats().format_version));
        if let Some(db) = current.filter(|db| db.build_sequence() == asset.sequence) {
            let format = db.stats().format_version;
            // The index commits to both formats. A same-sequence transition is
            // legitimate, but must not contradict the already accepted format.
            let conflict = match candidate {
                Candidate::Index { index, .. } => index.assets.iter().any(|entry| {
                    entry.format == format && !db.matches_primary(entry.size, &entry.sha256)
                }),
                Candidate::Legacy { .. } => {
                    format == asset.format && !db.matches_primary(asset.size, asset.sha256)
                }
            };
            if conflict {
                return Err(PrimaryError::Refused(
                    "threat DB equivocation: signed pointer conflicts with accepted primary".into(),
                ));
            }
        }

        let needed =
            super::index_install_needed(asset.sequence, asset.format, generation, self.force)?;
        let outcome = if !needed && accepted.as_ref().is_some_and(|entry| entry.is_installed()) {
            (self.before_publish)(false)?;
            self.confirm_installed(&asset)?;
            UpdateOutcome::AlreadyCurrent
        } else {
            let bytes = download(asset.url, asset.size).map_err(PrimaryError::Unavailable)?;
            if bytes.len() as u64 != asset.size
                || tirith_core::util::sha256_hex(&bytes) != asset.sha256
            {
                return Err(PrimaryError::Unavailable(
                    "downloaded ThreatDB differs from its exact signed size/checksum".into(),
                ));
            }
            let installed = super::install_primary_db_checked(
                bytes,
                asset.format,
                asset.sequence,
                self.force,
                accepted.as_ref(),
                &|| {
                    // A reload during download must not let a stale preflight
                    // publish over a newly accepted generation.
                    if self.cache.accepted_for_update()? != accepted {
                        return Err("accepted threat DB changed before publication".into());
                    }
                    (self.before_publish)(true)
                },
            )?;
            if asset.format == 1 {
                super::retire_primary_v2()?;
            }
            if let Some(previous) = accepted.filter(|observed| {
                self.force && observed.primary().build_sequence() > asset.sequence
            }) {
                self.cache
                    .refresh_installed_rollback(previous, &installed)?;
            } else {
                drop(installed);
                self.confirm_installed(&asset)?;
            }
            UpdateOutcome::Installed
        };
        super::evidence::refresh(asset.url, asset.sequence, asset.format, asset.sha256);
        Ok(outcome)
    }
}

/// The canonical operator data directory and its four database paths. The
/// dashboard writes only there; redirected cache paths are explicit CLI
/// operations owned by the terminal that set them.
fn data_paths() -> Result<(PathBuf, Vec<PathBuf>), String> {
    if ["TIRITH_THREATDB_PATH", "TIRITH_THREATDB_SUPPLEMENTAL_PATH"]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        return Err("ThreatDB paths are redirected; use `tirith threatdb update` in the terminal that owns those paths".into());
    }
    let root = tirith_core::policy::data_dir().ok_or("cannot locate operator data directory")?;
    if !root.is_absolute()
        || root
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("ThreatDB data directory must be absolute without traversal".into());
    }
    let paths = [
        ThreatDb::default_path(),
        ThreatDb::default_path_v2(),
        ThreatDb::supplemental_path(),
        ThreatDb::supplemental_path_v2(),
    ]
    .into_iter()
    .collect::<Option<Vec<_>>>()
    .ok_or("cannot resolve database paths")?;
    if paths
        .iter()
        .any(|path| path.parent() != Some(root.as_path()))
    {
        return Err("database paths are outside the current operator data directory".into());
    }
    Ok((root, paths))
}

/// The account the refresh runs as. Tests substitute it to reach the root and
/// directory-owner refusals.
#[derive(Clone, Copy)]
struct Account {
    #[cfg(unix)]
    euid: u32,
}

impl Account {
    fn current() -> Self {
        Self {
            #[cfg(unix)]
            euid: unsafe { libc::geteuid() },
        }
    }
}

/// Refuse a root service and an administrator-owned data directory, then hold
/// the directory identity so a swap before publication is detected.
fn owned_data_directory(root: &Path, account: Account) -> Result<DirectoryIdentity, String> {
    #[cfg(unix)]
    if account.euid == 0 {
        return Err("the dashboard does not refresh ThreatDB for the root account; run `tirith threatdb update` in the owning terminal".into());
    }
    if !root.exists() {
        fs_helpers::ensure_private_directory(root, root)?;
    }
    let directory = DirectoryIdentity::capture_trusted(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata =
            std::fs::symlink_metadata(root).map_err(|_| "cannot inspect ThreatDB directory")?;
        if metadata.uid() != account.euid {
            return Err(
                "ThreatDB directory is administrator-owned; use the owning terminal or installer"
                    .into(),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = account;
    Ok(directory)
}

/// A configured remote policy authority must still admit local mutation.
fn require_mutable_policy(cwd: &Path) -> Result<(), String> {
    EffectivePolicySnapshot::resolve(cwd.to_str(), ResolutionMode::Runtime)
        .revalidate_for_mutation()
        .map_err(|error| error.to_string())
}

/// Dashboard "Refresh threat DB now". Every refusal (task gate with audit,
/// redirected paths, root, directory owner, remote policy, a concurrent update)
/// happens before any network access. It then runs the same update as
/// `tirith threatdb update` under the same foreground update lock, and
/// rechecks the task lease, data directory and policy before each publication.
pub(crate) fn guarded_refresh(cwd: &Path) -> Result<(), String> {
    guarded_refresh_with(
        cwd,
        crate::cli::selfupdate::authorize_threatdb_refresh,
        Account::current(),
        |before_publish| super::do_update_checked(false, before_publish),
    )
}

/// The task-gate decision a refresh holds; it is rechecked before each
/// publication.
trait RefreshAuthorization {
    fn revalidate(&self) -> Result<(), String>;
}

impl RefreshAuthorization for crate::cli::selfupdate::ThreatDbRefreshAuthorization {
    fn revalidate(&self) -> Result<(), String> {
        crate::cli::selfupdate::ThreatDbRefreshAuthorization::revalidate(self)
    }
}

fn guarded_refresh_with<A: RefreshAuthorization>(
    cwd: &Path,
    authorize: impl FnOnce() -> Result<A, String>,
    account: Account,
    update: impl FnOnce(&dyn Fn(bool) -> Result<(), String>) -> Result<(), String>,
) -> Result<(), String> {
    let auth = authorize()?;
    let (root, _) = data_paths()?;
    let directory = owned_data_directory(&root, account)?;
    require_mutable_policy(cwd)?;
    let _update_lock = super::lock_foreground_update()?;
    let check = |_will_publish: bool| -> Result<(), String> {
        auth.revalidate()?;
        directory.revalidate()?;
        if data_paths()?.0 != root {
            return Err("ThreatDB data scope changed during the refresh".into());
        }
        require_mutable_policy(cwd)
    };
    check(false)?;
    update(&check)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unverifiable_candidate_is_refused_before_any_download() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let cache = ThreatDbCache::isolated();

        let mut manifest: super::super::Manifest =
            serde_json::from_str(include_str!("../../../../threatdb-manifest.json")).unwrap();
        let signed = Candidate::Legacy {
            manifest: manifest.clone(),
        };
        let key = VerifyingKey::from_bytes(super::super::VERIFY_KEY_BYTES).unwrap();
        let asset = signed.asset(&key).unwrap();
        // Change only a signed field, keeping the signature correctly encoded.
        manifest.version ^= 1;
        let invalid = Candidate::Legacy { manifest };

        let calls = std::cell::Cell::new(0);
        let update = PrimaryUpdate {
            cache: &cache,
            key: &key,
            force: false,
            before_publish: &|_| panic!("neither candidate can reach publication"),
        };
        let apply = |candidate: &Candidate<'_>| {
            update
                .apply_primary(candidate, |url, size| {
                    calls.set(calls.get() + 1);
                    assert_eq!((url, size), (asset.url, asset.size));
                    Ok(Vec::new())
                })
                .unwrap_err()
                .into_message()
        };

        let refusal = "manifest signature verification failed";
        assert!(matches!(invalid.asset(&key), Err(reason) if reason == refusal));
        assert_eq!(apply(&invalid), refusal);
        assert_eq!(calls.get(), 0);

        // The pinned manifest must reach the same downloader. Its empty
        // response fails the signed size check without fetching or installing.
        assert_eq!(
            apply(&signed),
            "downloaded ThreatDB differs from its exact signed size/checksum"
        );
        assert_eq!(calls.get(), 1);
    }

    fn canonical_data_state() -> tirith_test_support::GlobalStateGuard {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_THREATDB_PATH");
        state.remove_env("TIRITH_THREATDB_SUPPLEMENTAL_PATH");
        state.remove_env("TIRITH_SERVER_URL");
        state.remove_env("TIRITH_API_KEY");
        state
    }

    /// The dashboard route's own authorization and account.
    fn live_refresh(
        cwd: &Path,
        update: impl FnOnce(&dyn Fn(bool) -> Result<(), String>) -> Result<(), String>,
    ) -> Result<(), String> {
        guarded_refresh_with(
            cwd,
            crate::cli::selfupdate::authorize_threatdb_refresh,
            Account::current(),
            update,
        )
    }

    /// A refusal must come before the update (and so before any network).
    fn refused_before_update(
        refresh: impl FnOnce(
            &mut dyn FnMut(&dyn Fn(bool) -> Result<(), String>) -> Result<(), String>,
        ) -> Result<(), String>,
    ) -> String {
        let mut called = false;
        let error = refresh(&mut |_: &dyn Fn(bool) -> Result<(), String>| {
            called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(!called, "the update ran despite the refusal: {error}");
        error
    }

    #[test]
    fn dashboard_refresh_refuses_redirected_paths_before_any_update() {
        // The shared fixture redirects both ThreatDB paths.
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let called = std::cell::Cell::new(false);
        let error = live_refresh(&state.roots().cwd, |_| {
            called.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(error.contains("redirected"), "{error}");
        assert!(!called.get());
    }

    /// The other updater holds the lock on its own thread: on Windows the
    /// lock is a named mutex, which the thread that owns it may take again,
    /// so exclusion is between threads and processes, as in production.
    #[test]
    fn dashboard_refresh_refuses_while_another_update_holds_the_cli_lock() {
        let state = canonical_data_state();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || match super::super::lock_foreground_update() {
            Ok(lock) => {
                held_tx.send(None).unwrap();
                let _ = release_rx.recv();
                drop(lock);
            }
            Err(error) => held_tx.send(Some(error)).unwrap(),
        });
        let held = held_rx.recv().unwrap();
        assert!(held.is_none(), "take the competing update lock: {held:?}");
        let called = std::cell::Cell::new(false);
        let result = live_refresh(&state.roots().cwd, |_| {
            called.set(true);
            Ok(())
        });
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        let error = result.unwrap_err();
        assert!(
            error.contains("another ThreatDB update is active"),
            "{error}"
        );
        assert!(!called.get());
    }

    #[test]
    fn dashboard_refresh_runs_the_update_under_the_cli_lock_and_rechecks_before_publish() {
        let state = canonical_data_state();
        let calls = std::cell::Cell::new(0);
        live_refresh(&state.roots().cwd, |before_publish| {
            calls.set(calls.get() + 1);
            // The CLI and background updaters (other threads or processes)
            // are excluded while it runs.
            let other_updater =
                std::thread::spawn(|| super::super::lock_foreground_update().is_err());
            assert!(other_updater.join().unwrap());
            before_publish(true)
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert!(super::super::lock_foreground_update().is_ok());
    }

    /// On Unix the held directory identity allows the rename, so the swap is
    /// detected before publication.
    #[cfg(unix)]
    #[test]
    fn dashboard_refresh_refuses_publication_after_the_data_directory_is_swapped() {
        let state = canonical_data_state();
        let error = live_refresh(&state.roots().cwd, |before_publish| {
            let (root, _) = data_paths()?;
            std::fs::rename(&root, root.with_extension("moved")).unwrap();
            std::fs::create_dir(&root).unwrap();
            before_publish(true)
        })
        .unwrap_err();
        assert!(!error.is_empty());
    }

    /// On Windows the held directory identity opens the data directory and
    /// its ancestors without delete sharing, so the swap itself is refused
    /// while the refresh runs, and publication proceeds on the same directory.
    #[cfg(windows)]
    #[test]
    fn dashboard_refresh_holds_the_data_directory_against_a_swap() {
        let state = canonical_data_state();
        let calls = std::cell::Cell::new(0);
        live_refresh(&state.roots().cwd, |before_publish| {
            calls.set(calls.get() + 1);
            let (root, _) = data_paths()?;
            assert!(std::fs::rename(&root, root.with_extension("moved")).is_err());
            before_publish(true)
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
    }

    /// A data-directory scope that changes during the refresh (the platform's
    /// data root now points elsewhere) is refused before publication, on every
    /// platform and without renaming the held directory.
    #[test]
    fn dashboard_refresh_refuses_publication_after_the_data_scope_changes() {
        let mut state = canonical_data_state();
        let cwd = state.roots().cwd.clone();
        let elsewhere = state.roots().root.join("elsewhere-data");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let error = live_refresh(&cwd, |before_publish| {
            let (root, _) = data_paths()?;
            #[cfg(windows)]
            state.set_env("APPDATA", &elsewhere);
            #[cfg(not(windows))]
            state.set_env("XDG_DATA_HOME", &elsewhere);
            assert_ne!(data_paths()?.0, root);
            before_publish(true)
        })
        .unwrap_err();
        assert!(error.contains("data scope changed"), "{error}");
    }

    #[test]
    fn dashboard_refresh_task_gate_refusal_is_audited_before_any_update() {
        let mut state = canonical_data_state();
        state.set_env("TIRITH_LOG", "1");
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("policy.yaml"),
            "task_gate:\n  mode: enforce\n  effects_denied_for_untrusted_sources: [network_egress, filesystem_write]\n",
        )
        .unwrap();
        let cwd = state.roots().cwd.clone();
        let error = refused_before_update(|update| live_refresh(&cwd, update));
        assert!(error.contains("task gate refused"), "{error}");
        let log_path = tirith_core::audit::audit_log_path().unwrap();
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        let audited = log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|entry| {
                entry["entry_type"] == "task_boundary"
                    && entry["event"] == "owned_boundary_assessment"
                    && entry["action"] == "deny"
            });
        assert!(
            audited,
            "the refusal must be audited in {log_path:?}: {log}"
        );
    }

    struct Revocable(std::rc::Rc<std::cell::Cell<bool>>);

    impl RefreshAuthorization for Revocable {
        fn revalidate(&self) -> Result<(), String> {
            if self.0.get() {
                Err("task authorization is no longer valid: revoked".into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn dashboard_refresh_rechecks_the_task_authorization_before_the_update_and_each_publish() {
        let state = canonical_data_state();
        let cwd = state.roots().cwd.clone();
        // Lapsed before the update starts: refused before any download.
        let revoked = std::rc::Rc::new(std::cell::Cell::new(true));
        let auth = Revocable(std::rc::Rc::clone(&revoked));
        let error = refused_before_update(|update| {
            guarded_refresh_with(&cwd, || Ok(auth), Account::current(), update)
        });
        assert!(error.contains("revoked"), "{error}");
        // Lapsed during the update: the publication is refused.
        let revoked = std::rc::Rc::new(std::cell::Cell::new(false));
        let auth = Revocable(std::rc::Rc::clone(&revoked));
        let error = guarded_refresh_with(
            &cwd,
            || Ok(auth),
            Account::current(),
            |before_publish| {
                before_publish(false)?;
                revoked.set(true);
                before_publish(true)
            },
        )
        .unwrap_err();
        assert!(error.contains("revoked"), "{error}");
    }

    #[test]
    fn dashboard_refresh_refuses_a_remote_policy_before_the_lock_and_before_publish() {
        let mut state = canonical_data_state();
        let cwd = state.roots().cwd.clone();
        // A legacy policy server; plain HTTP is refused before any socket opens.
        state.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
        state.set_env("TIRITH_API_KEY", "fixture-key");
        let error = refused_before_update(|update| live_refresh(&cwd, update));
        assert!(error.contains("remote policy authority"), "{error}");
        // Checked before the update lock, so a concurrent update cannot mask it.
        let held = super::super::lock_foreground_update().unwrap();
        let error = refused_before_update(|update| live_refresh(&cwd, update));
        assert!(error.contains("remote policy authority"), "{error}");
        drop(held);

        // Configured while the update runs: the publication is refused.
        state.remove_env("TIRITH_SERVER_URL");
        state.remove_env("TIRITH_API_KEY");
        let error = live_refresh(&cwd, |before_publish| {
            before_publish(false)?;
            state.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
            state.set_env("TIRITH_API_KEY", "fixture-key");
            before_publish(true)
        })
        .unwrap_err();
        assert!(error.contains("remote policy authority"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn dashboard_refresh_refuses_the_root_account_before_touching_the_data_directory() {
        let mut state = canonical_data_state();
        state.set_env("TIRITH_LOG", "0");
        let cwd = state.roots().cwd.clone();
        let (root, _) = data_paths().unwrap();
        assert!(!root.exists());
        let error = refused_before_update(|update| {
            guarded_refresh_with(
                &cwd,
                crate::cli::selfupdate::authorize_threatdb_refresh,
                Account { euid: 0 },
                update,
            )
        });
        assert!(error.contains("root account"), "{error}");
        assert!(!root.exists(), "the root refusal must not create {root:?}");
    }

    #[cfg(unix)]
    #[test]
    fn dashboard_refresh_refuses_a_data_directory_owned_by_another_account() {
        let state = canonical_data_state();
        let cwd = state.roots().cwd.clone();
        // The refresh creates the directory as this test's account but runs
        // as another, non-root one.
        let owner = Account::current().euid;
        let other = Account {
            euid: if owner == 1 { 2 } else { 1 },
        };
        let error = refused_before_update(|update| {
            guarded_refresh_with(
                &cwd,
                crate::cli::selfupdate::authorize_threatdb_refresh,
                other,
                update,
            )
        });
        assert!(error.contains("administrator-owned"), "{error}");
    }
}
