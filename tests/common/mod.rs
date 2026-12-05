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
    static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
    loop {
        let port = portpicker::pick_unused_port().expect("no free port");
        let mut given = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
        if given.get_or_insert_with(HashSet::new).insert(port) {
            return port;
        }
    }
}
