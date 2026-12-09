use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortAssignment {
    pub app_name: String,
    pub slot: String,
    pub port: u16,
    pub timestamp: String,
}

#[derive(Default)]
pub struct PortAllocator {
    used_ports: HashMap<u16, PortAssignment>,
    app_slots: HashMap<(String, String), u16>,
}

const DEFAULT_PORT_RANGE_START: u16 = 30000;
const DEFAULT_PORT_RANGE_END: u16 = 40000;

impl PortAllocator {
    pub fn new() -> Self {
        Self {
            used_ports: HashMap::new(),
            app_slots: HashMap::new(),
        }
    }

    pub fn allocate(&mut self, app_name: &str, slot: &str) -> Result<u16> {
        self.allocate_with_range(
            app_name,
            slot,
            DEFAULT_PORT_RANGE_START,
            DEFAULT_PORT_RANGE_END,
        )
    }

    pub fn allocate_with_range(
        &mut self,
        app_name: &str,
        slot: &str,
        port_range_start: u16,
        port_range_end: u16,
    ) -> Result<u16> {
        let key = (app_name.to_string(), slot.to_string());

        if let Some(&port) = self.app_slots.get(&key) {
            // A remembered port is reused only while it is still inside the
            // range the app is now entitled to. `ports.lock` outlives config
            // changes, and an assignment made from a tenant-chosen range (or
            // before the platform range moved) must not be honoured forever.
            if (port_range_start..=port_range_end).contains(&port) {
                return Ok(port);
            }
            tracing::warn!(
                "{} {} held port {}, outside its range {}-{}; reallocating",
                app_name,
                slot,
                port,
                port_range_start,
                port_range_end
            );
            self.release(app_name, slot);
        }

        let port = self.find_available_port_in_range(port_range_start, port_range_end)?;
        self.used_ports.insert(
            port,
            PortAssignment {
                app_name: app_name.to_string(),
                slot: slot.to_string(),
                port,
                timestamp: jiff::Timestamp::now().to_string(),
            },
        );
        self.app_slots.insert(key, port);

        Ok(port)
    }

    fn find_available_port_in_range(
        &self,
        port_range_start: u16,
        port_range_end: u16,
    ) -> Result<u16> {
        for port in port_range_start..=port_range_end {
            if self.used_ports.contains_key(&port) {
                continue;
            }
            if TcpListener::bind(("127.0.0.1", port)).is_err() {
                continue;
            }
            return Ok(port);
        }
        anyhow::bail!(
            "No available ports found in range {}-{}",
            port_range_start,
            port_range_end
        )
    }

    pub fn release(&mut self, app_name: &str, slot: &str) {
        let key = (app_name.to_string(), slot.to_string());
        if let Some(port) = self.app_slots.remove(&key) {
            self.used_ports.remove(&port);
        }
    }

    pub fn get_port(&self, app_name: &str, slot: &str) -> Option<u16> {
        self.app_slots
            .get(&(app_name.to_string(), slot.to_string()))
            .copied()
    }
}

pub struct PortManager {
    allocator: Arc<Mutex<PortAllocator>>,
    lock_file: PathBuf,
}

impl PortManager {
    /// The directory holding `ports.lock`: the proxy's run directory.
    pub fn run_dir(&self) -> &std::path::Path {
        self.lock_file
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
    }

    pub fn new(lock_dir: &str) -> Result<Self> {
        let lock_dir = PathBuf::from(lock_dir);
        fs::create_dir_all(&lock_dir)?;

        let lock_file = lock_dir.join("ports.lock");

        let allocator = Arc::new(Mutex::new(PortAllocator::new()));

        Ok(Self {
            allocator,
            lock_file,
        })
    }

    pub async fn allocate(&self, app_name: &str, slot: &str) -> Result<u16> {
        self.allocate_with_range(
            app_name,
            slot,
            DEFAULT_PORT_RANGE_START,
            DEFAULT_PORT_RANGE_END,
        )
        .await
    }

    pub async fn allocate_with_range(
        &self,
        app_name: &str,
        slot: &str,
        port_range_start: u16,
        port_range_end: u16,
    ) -> Result<u16> {
        let port = {
            let mut allocator = self.allocator.lock().await;
            if let Some(port) = allocator.get_port(app_name, slot) {
                if (port_range_start..=port_range_end).contains(&port) {
                    return Ok(port);
                }
            }
            allocator.allocate_with_range(app_name, slot, port_range_start, port_range_end)?
        };
        self.persist().await?;
        Ok(port)
    }

    pub async fn release(&self, app_name: &str, slot: &str) {
        {
            let mut allocator = self.allocator.lock().await;
            allocator.release(app_name, slot);
        }
        let _ = self.persist().await;
    }

    async fn persist(&self) -> Result<()> {
        let allocator = self.allocator.lock().await;
        let content = serde_json::to_string_pretty(&allocator.used_ports)?;
        crate::config::write_atomic(&self.lock_file, content.as_bytes())?;
        Ok(())
    }

    pub async fn load(&self) -> Result<()> {
        if !self.lock_file.exists() {
            return Ok(());
        }

        let content = fs::read_to_string(&self.lock_file)?;
        let assignments: HashMap<u16, PortAssignment> = serde_json::from_str(&content)?;

        let mut allocator = self.allocator.lock().await;
        for (port, assignment) in assignments {
            allocator.used_ports.insert(port, assignment.clone());
            allocator
                .app_slots
                .insert((assignment.app_name, assignment.slot), port);
        }

        Ok(())
    }

    pub async fn get_port(&self, app_name: &str, slot: &str) -> Option<u16> {
        self.allocator.lock().await.get_port(app_name, slot)
    }

    pub async fn get_app_name(&self, port: u16) -> Option<String> {
        let allocator = self.allocator.lock().await;
        allocator.used_ports.get(&port).map(|a| a.app_name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Each test uses a disjoint port range. find_available_port_in_range
    // probes real OS ports, so sharing the default range across concurrently
    // running tests makes allocations race on the shared port space and the
    // returned port numbers nondeterministic. Isolated ranges keep each test
    // deterministic regardless of what else in the suite runs at the same time.
    #[tokio::test]
    async fn test_port_allocation() {
        let temp_dir = TempDir::new().unwrap();
        let pm = PortManager::new(temp_dir.path().to_str().unwrap()).unwrap();

        let port1 = pm
            .allocate_with_range("app1", "blue", 31000, 31999)
            .await
            .unwrap();
        let port2 = pm
            .allocate_with_range("app1", "green", 31000, 31999)
            .await
            .unwrap();
        let port3 = pm
            .allocate_with_range("app2", "blue", 31000, 31999)
            .await
            .unwrap();

        assert_ne!(port1, port2);
        assert_ne!(port1, port3);
        assert_ne!(port2, port3);

        // Re-allocating the same (app, slot) returns the cached port.
        assert_eq!(
            pm.allocate_with_range("app1", "blue", 31000, 31999)
                .await
                .unwrap(),
            port1
        );
    }

    #[tokio::test]
    async fn test_port_release() {
        let temp_dir = TempDir::new().unwrap();
        let pm = PortManager::new(temp_dir.path().to_str().unwrap()).unwrap();

        let port = pm
            .allocate_with_range("app1", "blue", 32000, 32999)
            .await
            .unwrap();
        pm.release("app1", "blue").await;

        // After release the same (app, slot) reallocates the first free port
        // in the range — deterministically the one just released.
        let new_port = pm
            .allocate_with_range("app1", "blue", 32000, 32999)
            .await
            .unwrap();
        assert_eq!(port, new_port);
    }

    /// A remembered assignment outside the range the app is entitled to now
    /// (a tenant-chosen range, or a platform range that moved) is replaced,
    /// not honoured forever because `ports.lock` remembers it.
    #[tokio::test]
    async fn a_cached_port_outside_the_range_is_reallocated() {
        let temp_dir = TempDir::new().unwrap();
        let pm = PortManager::new(temp_dir.path().to_str().unwrap()).unwrap();

        let squatted = pm
            .allocate_with_range("app1", "blue", 33000, 33099)
            .await
            .unwrap();
        assert!((33000..=33099).contains(&squatted));
        let moved = pm
            .allocate_with_range("app1", "blue", 33100, 33199)
            .await
            .unwrap();
        assert!((33100..=33199).contains(&moved), "{moved}");
        // ...and the old port is free again for someone else.
        assert_eq!(pm.get_app_name(squatted).await, None);
    }

    /// The default range is 30000-40000; the allocator and the manager both
    /// answer which port an app's slot holds, and the assignment survives a
    /// restart through `ports.lock`.
    #[tokio::test]
    async fn default_range_assignments_are_remembered_and_reloaded() {
        let temp_dir = TempDir::new().unwrap();
        let pm = PortManager::new(temp_dir.path().to_str().unwrap()).unwrap();
        let port = pm.allocate("app1", "blue").await.unwrap();
        assert!((30000..=40000).contains(&port));
        assert_eq!(pm.get_port("app1", "blue").await, Some(port));
        assert_eq!(pm.get_port("app1", "green").await, None);

        let reloaded = PortManager::new(temp_dir.path().to_str().unwrap()).unwrap();
        reloaded.load().await.unwrap();
        assert_eq!(reloaded.get_port("app1", "blue").await, Some(port));
        assert_eq!(reloaded.get_app_name(port).await.as_deref(), Some("app1"));

        let mut allocator = PortAllocator::new();
        let first = allocator.allocate("app2", "green").unwrap();
        assert!((30000..=40000).contains(&first));
        assert_eq!(
            allocator
                .allocate_with_range("app2", "green", 30000, 40000)
                .unwrap(),
            first,
            "an assignment inside the range is kept"
        );
        assert_eq!(allocator.get_port("app2", "green"), Some(first));
    }

    /// A range whose every port is taken — by another app or by a process
    /// outside the proxy — is an error, not a port handed out twice.
    #[test]
    fn an_exhausted_range_is_an_error() {
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let mut allocator = PortAllocator::new();
        let err = allocator
            .allocate_with_range("app1", "blue", port, port)
            .unwrap_err();
        assert!(err.to_string().contains("No available ports"), "{err}");
        drop(busy);

        // Not the port just released: a test running alongside may be
        // handed it by its own bind(:0) at once. portpicker draws outside
        // the range the kernel hands out that way.
        let free = portpicker::pick_unused_port().unwrap();
        assert_eq!(
            allocator
                .allocate_with_range("app1", "blue", free, free)
                .unwrap(),
            free
        );
        assert!(allocator
            .allocate_with_range("app1", "green", free, free)
            .is_err());
    }
}
