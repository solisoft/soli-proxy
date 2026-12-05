//! The weekly prune of soli's interpreter cache, through a real app manager:
//! the versions native apps pin exactly and the ones a process runs from are
//! kept, with the last week's downloads; the rest is removed.
//!
//! In a test binary of its own: it sets `XDG_CACHE_HOME` for the whole
//! process, which is how the apps' cache is located.

use soli_proxy::app::{AppManager, PortManager};
use soli_proxy::config::ConfigManager;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const MONTH: Duration = Duration::from_secs(30 * 24 * 3600);

fn site(sites: &Path, name: &str, infos: &str, manifest: Option<&str>) {
    let dir = sites.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.infos"),
        format!("name = \"{name}\"\ndomain = \"{name}\"\nstart_script = \"true\"\n{infos}"),
    )
    .unwrap();
    if let Some(manifest) = manifest {
        std::fs::write(dir.join("soli.toml"), manifest).unwrap();
    }
}

/// `runtimes/v<version>/soli-linux-amd64`, written `age` ago.
fn cached(runtimes: &Path, version: &str, age: Duration) -> PathBuf {
    let dir = runtimes.join(format!("v{version}"));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("soli-linux-amd64");
    // bash, not sleep: a multicall coreutils (uutils, as on GitHub's
    // runners) picks its command from its own name, and as
    // `soli-linux-amd64` it exits at once.
    std::fs::copy("/bin/bash", &exe).unwrap();
    let t = SystemTime::now() - age;
    let times = std::fs::FileTimes::new().set_modified(t).set_accessed(t);
    std::fs::File::open(&exe).unwrap().set_times(times).unwrap();
    std::fs::File::open(&dir).unwrap().set_times(times).unwrap();
    exe
}

fn pin(version: &str) -> String {
    format!("[package]\nname = \"app\"\nsoli_version = \"={version}\"\n")
}

#[tokio::test]
async fn unneeded_cached_interpreters_are_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    std::env::set_var("XDG_CACHE_HOME", &cache);
    let runtimes = cache.join("soli/runtimes");

    let sites = dir.path().join("sites");
    site(&sites, "pinned.test", "", Some(&pin("3.1.0")));
    site(
        &sites,
        "floor.test",
        "",
        Some("[package]\nsoli_version = \">=2.34.0\"\n"),
    );
    site(&sites, "plain.test", "", None);
    // A container's interpreter lives in its image: its pin keeps nothing.
    site(
        &sites,
        "boxed.test",
        "docker_image = \"example/app:1\"\n",
        Some(&pin("2.35.1")),
    );

    cached(&runtimes, "3.1.0", MONTH); // pinned
    cached(&runtimes, "2.34.0", MONTH); // only a minimum points at it
    cached(&runtimes, "2.35.1", MONTH); // pinned by the container only
    cached(&runtimes, "2.4.1", MONTH); // nobody
    cached(&runtimes, "3.0.0", Duration::from_secs(3600)); // just downloaded
    let running = cached(&runtimes, "2.10.0", MONTH);
    // `; :` keeps bash from exec'ing sleep in its place: the process must
    // stay the cached binary.
    let mut process = std::process::Command::new(&running)
        .args(["-c", "sleep 60; :"])
        .spawn()
        .unwrap();
    assert!(process.try_wait().unwrap().is_none(), "exited at once");

    let config =
        Arc::new(ConfigManager::new(dir.path().join("proxy.conf").to_str().unwrap()).unwrap());
    let ports = Arc::new(PortManager::new(dir.path().join("run").to_str().unwrap()).unwrap());
    let manager = AppManager::new(sites.to_str().unwrap(), ports, config, false).unwrap();
    manager.discover_apps_readonly().await.unwrap();

    let removed = manager.prune_soli_cache().await;
    let _ = process.kill();
    let _ = process.wait();

    let mut versions: Vec<_> = removed.iter().map(|r| r.version.clone()).collect();
    versions.sort();
    assert_eq!(versions, ["2.34.0", "2.35.1", "2.4.1"], "{removed:?}");
    assert!(removed.iter().all(|r| r.dir == runtimes && r.bytes > 0));
    for gone in ["2.34.0", "2.35.1", "2.4.1"] {
        assert!(!runtimes.join(format!("v{gone}")).exists(), "{gone}");
    }
    for kept in ["3.1.0", "3.0.0", "2.10.0"] {
        assert!(runtimes.join(format!("v{kept}")).exists(), "{kept}");
    }

    // Its process gone, the version it ran from goes at the next prune.
    let again: Vec<_> = manager
        .prune_soli_cache()
        .await
        .into_iter()
        .map(|r| r.version)
        .collect();
    assert_eq!(again, ["2.10.0"]);
    assert!(runtimes.join("v3.1.0").exists() && runtimes.join("v3.0.0").exists());
}
