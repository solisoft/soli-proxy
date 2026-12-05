//! Weekly cleanup of soli's interpreter cache.
//!
//! An app whose `soli.toml` pins an exact interpreter (`soli_version =
//! "=3.1.0"`) makes soli download that release into
//! `<cache>/soli/runtimes/v3.1.0/` on its first start. Soli never removes
//! these: every version a machine has ever been pinned to — or built a
//! cross-target binary for — stays there, at 65-80 MB each.
//!
//! Once a week the proxy removes, from the cache of each native app it
//! manages, every version that is not needed:
//!
//! - **kept**: the version any app sharing that cache pins exactly;
//! - **kept**: any version a running process was started from, so an app
//!   still on an old pin is never pulled from under itself;
//! - **kept**: anything downloaded in the last week, which covers a deploy
//!   whose new pin is not yet in the site directory the proxy reads;
//! - **removed**: the rest. If one is needed again, soli downloads it again
//!   at the app's next start.
//!
//! Only `v<version>` directories are touched, never a symlink, and only in
//! caches derived from the apps' own environment.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How often the cache is pruned.
pub const PRUNE_EVERY: Duration = Duration::from_secs(7 * 24 * 3600);
/// A version downloaded more recently than this is kept regardless.
pub const KEEP_DOWNLOADS_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
/// Records when the cache was last pruned, so restarts keep the weekly pace
/// instead of pruning at every start.
pub const STAMP_FILE: &str = "./run/soli_cache_pruned";

/// One version removed from a cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub dir: PathBuf,
    pub version: String,
    pub bytes: u64,
}

/// Soli's rule for a version string it will use as a path component:
/// starts with a digit, ASCII alphanumerics, `.` and `-` only, at most 32
/// characters (`is_valid_version` in soli's `package.rs`). Anything else in
/// the cache is not soli's, and is left alone.
pub fn is_valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// The version a `soli.toml` pins exactly: `soli_version = "=X"` under
/// `[package]`. A plain `"X"` or `">=X"` is a minimum, which soli satisfies
/// with the installed interpreter and never downloads for.
pub fn exact_pin(manifest: &str) -> Option<String> {
    let value: toml::Value = toml::from_str(manifest).ok()?;
    let raw = value.get("package")?.get("soli_version")?.as_str()?;
    let pinned = raw.strip_prefix('=')?.trim();
    is_valid_version(pinned).then(|| pinned.to_string())
}

/// The exact pin in effect for an app in `dir`: like soli, the nearest
/// `soli.toml` walking up decides, even when it pins nothing.
pub fn pin_for(dir: &Path) -> Option<String> {
    for d in dir.ancestors() {
        let manifest = d.join("soli.toml");
        if manifest.is_file() {
            return std::fs::read_to_string(&manifest)
                .ok()
                .and_then(|text| exact_pin(&text));
        }
    }
    None
}

/// Versions in `runtimes` that a running process was started from, read
/// from `/proc/<pid>/exe`. A process the proxy cannot inspect is missed,
/// which the one-week grace on new downloads makes up for.
pub fn versions_in_use(runtimes: &Path) -> HashSet<String> {
    let mut in_use = HashSet::new();
    let Ok(root) = runtimes.canonicalize() else {
        return in_use;
    };
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return in_use;
    };
    for entry in procs.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(exe) = std::fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        if let Some(version) = version_of(&root, &exe) {
            in_use.insert(version);
        }
    }
    in_use
}

/// The cached version `exe` lives in, when it lives in `root`.
fn version_of(root: &Path, exe: &Path) -> Option<String> {
    let rest = exe.strip_prefix(root).ok()?;
    let first = rest.components().next()?.as_os_str().to_str()?;
    let version = first.strip_prefix('v')?;
    is_valid_version(version).then(|| version.to_string())
}

/// Remove from `runtimes` every `v<version>` directory not in `keep` and
/// last written before `keep_newer_than`. Returns what was removed.
pub fn prune_runtimes(
    runtimes: &Path,
    keep: &HashSet<String>,
    keep_newer_than: SystemTime,
) -> Vec<Removed> {
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(runtimes) else {
        return removed;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(version) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_prefix('v'))
            .filter(|v| is_valid_version(v))
            .map(str::to_string)
        else {
            continue;
        };
        // symlink_metadata: a symlink is not followed, and not removed.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || keep.contains(&version) {
            continue;
        }
        if newest_write(&path).is_some_and(|t| t > keep_newer_than) {
            continue;
        }
        let bytes = tree_size(&path);
        match std::fs::remove_dir_all(&path) {
            Ok(()) => removed.push(Removed {
                dir: runtimes.to_path_buf(),
                version,
                bytes,
            }),
            Err(e) => tracing::warn!("Could not remove {}: {}", path.display(), e),
        }
    }
    removed.sort_by(|a, b| a.version.cmp(&b.version));
    removed
}

/// The latest modification time of `dir` and of the entries directly in it:
/// when that version was downloaded (soli renames each file into place).
fn newest_write(dir: &Path) -> Option<SystemTime> {
    let mut newest = std::fs::symlink_metadata(dir).ok()?.modified().ok();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(t) = entry.metadata().and_then(|m| m.modified()) {
                newest = newest.max(Some(t));
            }
        }
    }
    newest
}

/// Bytes under `path`, symlinks not followed.
fn tree_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    std::fs::read_dir(path)
        .map(|entries| entries.flatten().map(|e| tree_size(&e.path())).sum())
        .unwrap_or(0)
}

/// Whether a prune is due: never pruned (no stamp), or pruned at least
/// [`PRUNE_EVERY`] ago.
pub fn prune_due(stamp: &Path, now: SystemTime) -> bool {
    match std::fs::metadata(stamp).and_then(|m| m.modified()) {
        Ok(last) => now.duration_since(last).is_ok_and(|age| age >= PRUNE_EVERY),
        Err(_) => true,
    }
}

/// Record a prune at `now`.
pub fn mark_pruned(stamp: &Path) -> std::io::Result<()> {
    if let Some(dir) = stamp.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(stamp, b"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cached(runtimes: &Path, version: &str, size: usize) -> PathBuf {
        let dir = runtimes.join(format!("v{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("soli-linux-amd64"), vec![0u8; size]).unwrap();
        dir
    }

    fn set_age(path: &Path, age: Duration) {
        let t = SystemTime::now() - age;
        let times = std::fs::FileTimes::new().set_modified(t).set_accessed(t);
        for p in std::iter::once(path.to_path_buf()).chain(
            std::fs::read_dir(path)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path()),
        ) {
            std::fs::File::open(&p).unwrap().set_times(times).unwrap();
        }
    }

    const MONTH: Duration = Duration::from_secs(30 * 24 * 3600);

    #[test]
    fn only_an_exact_pin_is_a_pin() {
        let pin = |v: &str| {
            exact_pin(&format!(
                "[package]\nname = \"a\"\nsoli_version = \"{v}\"\n"
            ))
        };
        assert_eq!(pin("=3.1.0"), Some("3.1.0".into()));
        assert_eq!(pin("= 3.1.0"), Some("3.1.0".into()));
        assert_eq!(pin("=3.1.0-rc1"), Some("3.1.0-rc1".into()));
        assert_eq!(pin("3.1.0"), None, "a minimum");
        assert_eq!(pin(">=2.34.0"), None, "a minimum");
        assert_eq!(pin("=../../etc"), None, "not a version");
        assert_eq!(pin("=v3.1.0"), None, "soli refuses it too");
        assert_eq!(exact_pin("[package]\nname = \"a\"\n"), None);
        assert_eq!(
            exact_pin("soli_version = \"=3.1.0\"\n"),
            None,
            "not in [package]"
        );
        assert_eq!(exact_pin("not toml ["), None);
    }

    /// The nearest `soli.toml` decides, as for soli: a release directory's
    /// own manifest, not its parent's.
    #[test]
    fn the_nearest_manifest_decides() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("sites/a");
        std::fs::create_dir_all(app.join("app/controllers")).unwrap();
        std::fs::write(
            root.path().join("soli.toml"),
            "[package]\nsoli_version = \"=2.0.0\"\n",
        )
        .unwrap();
        assert_eq!(pin_for(&app), Some("2.0.0".into()), "inherited");
        std::fs::write(app.join("soli.toml"), "[package]\nname = \"a\"\n").unwrap();
        assert_eq!(
            pin_for(&app.join("app/controllers")),
            None,
            "own manifest, no pin"
        );
        std::fs::write(
            app.join("soli.toml"),
            "[package]\nsoli_version = \"=3.1.0\"\n",
        )
        .unwrap();
        assert_eq!(pin_for(&app), Some("3.1.0".into()));
    }

    #[test]
    fn a_process_running_from_the_cache_is_found() {
        let root = Path::new("/c/soli/runtimes");
        assert_eq!(
            version_of(root, Path::new("/c/soli/runtimes/v2.35.1/soli-linux-amd64")),
            Some("2.35.1".into())
        );
        assert_eq!(
            version_of(
                root,
                Path::new("/c/soli/runtimes/v2.35.1/soli-linux-amd64 (deleted)")
            ),
            Some("2.35.1".into())
        );
        assert_eq!(version_of(root, Path::new("/usr/local/bin/soli")), None);
        assert_eq!(version_of(root, Path::new("/c/soli/runtimes/tmp/x")), None);
    }

    /// Pinned, recent and foreign entries stay; old unpinned versions go,
    /// with their size reported.
    #[test]
    fn only_old_unpinned_versions_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let runtimes = dir.path();
        for v in ["2.4.1", "2.35.1", "3.1.0"] {
            let p = cached(runtimes, v, 1000);
            set_age(&p, MONTH);
        }
        cached(runtimes, "3.0.0", 10); // downloaded just now
        std::fs::create_dir_all(runtimes.join("notes")).unwrap();
        std::fs::write(runtimes.join("v9.9.9"), b"a file, not a version dir").unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let target = cached(elsewhere.path(), "1.0.0", 10);
        set_age(&target, MONTH);
        std::os::unix::fs::symlink(&target, runtimes.join("v1.0.0")).unwrap();

        let keep: HashSet<String> = ["3.1.0".to_string()].into();
        let removed = prune_runtimes(runtimes, &keep, SystemTime::now() - KEEP_DOWNLOADS_FOR);
        let versions: Vec<_> = removed.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["2.35.1", "2.4.1"]);
        assert!(removed.iter().all(|r| r.bytes == 1000), "{removed:?}");
        assert!(!runtimes.join("v2.4.1").exists());
        assert!(!runtimes.join("v2.35.1").exists());
        assert!(runtimes.join("v3.1.0").exists(), "pinned");
        assert!(runtimes.join("v3.0.0").exists(), "recent");
        assert!(runtimes.join("notes").exists(), "not soli's");
        assert!(runtimes.join("v9.9.9").exists(), "not a directory");
        assert!(target.exists(), "a symlink's target is never touched");
        assert!(runtimes.join("v1.0.0").symlink_metadata().is_ok());

        assert!(prune_runtimes(&runtimes.join("missing"), &keep, SystemTime::now()).is_empty());
    }

    #[test]
    fn a_prune_is_due_weekly() {
        let dir = tempfile::tempdir().unwrap();
        let stamp = dir.path().join("run/soli_cache_pruned");
        let now = SystemTime::now();
        assert!(prune_due(&stamp, now), "never pruned");
        mark_pruned(&stamp).unwrap();
        assert!(!prune_due(&stamp, now));
        assert!(!prune_due(
            &stamp,
            now + PRUNE_EVERY - Duration::from_secs(60)
        ));
        assert!(prune_due(
            &stamp,
            now + PRUNE_EVERY + Duration::from_secs(1)
        ));
    }
}
