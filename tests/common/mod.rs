//! Helpers shared by the integration test binaries.

use std::collections::HashSet;
use std::sync::Mutex;

/// A free port no other test in this binary has been given.
///
/// `portpicker` only checks that a port is free right now, so two tests
/// running in parallel can draw the same one before either binds it. The
/// proxy's listeners set `SO_REUSEPORT`, so both proxies then bind it
/// without an error and the kernel spreads connections between them: a
/// test gets its answers from another test's proxy. Test binaries run one
/// after another, so a set per binary is enough.
pub fn unique_port() -> u16 {
    for _ in 0..1024 {
        let port = portpicker::pick_unused_port().expect("no free port");
        let mut given = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
        if given.get_or_insert_with(HashSet::new).insert(port) {
            return port;
        }
    }
    panic!("could not allocate a unique test port");
}

static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

/// `width` consecutive free ports, none given to another test, for an app
/// port range (`port_range_start` = the first). Below 20000: the apps of
/// tests that keep the default range are given ports from 20000 up, each
/// test counting from there on its own.
#[allow(dead_code)]
pub fn unique_band(width: u16) -> u16 {
    assert!((1..=5000).contains(&width));
    let candidates = 5000 - width + 1;
    let offset = (std::process::id() % 1000) as u16 * 4;
    for i in 0..candidates {
        let start = 15000 + (offset + i) % candidates;
        let band = start..start + width;
        let mut given = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
        let given = given.get_or_insert_with(HashSet::new);
        if band
            .clone()
            .all(|p| !given.contains(&p) && portpicker::is_free(p))
        {
            given.extend(band);
            return start;
        }
    }
    panic!("no available range of {width} test ports in 15000..20000");
}

#[cfg(feature = "scripting")]
#[allow(dead_code)]
pub const NO_LUA: Option<soli_proxy::LuaEngine> = None;
#[cfg(not(feature = "scripting"))]
#[allow(dead_code)]
pub const NO_LUA: () = ();
