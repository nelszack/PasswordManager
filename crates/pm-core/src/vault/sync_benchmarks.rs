//! Opt-in end-to-end sync workload (docs/development.md "Performance
//! benchmarks", suite `sync`): two devices share one vault through a real
//! `pm-sync` server (`PM_SYNC_BIN`) on loopback, behind a proxy that counts
//! wire bytes. A change case times the sender's sync plus the receiver's
//! sync (until the change is applied there); fixtures and edits are outside
//! timings. Uses only engine APIs that predate delta sync, so the same file
//! measures older revisions.
use crate::cloud::{
    CloudClient,
    engine::{self, Bind, Snapshot, SyncHost},
};
use crate::types::{EntryChanges, EntryUpdate, Target, TypedUpdate};
use crate::vault::{Vault, VaultCredentials, VaultError};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

const SESSION: &str = "benchmark";

struct Device {
    url: String,
    token: String,
    directory: std::path::PathBuf,
    vault: Mutex<(Vault, VaultCredentials)>,
}

impl crate::operations::VaultHost for Device {
    fn with_session<T: Send + 'static>(
        &self,
        _: Option<String>,
        apply: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, VaultError> + Send + 'static,
    ) -> impl std::future::Future<Output = Result<Result<T, VaultError>, String>> + Send {
        let mut guard = self.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        let result = apply(vault, credentials);
        async move { Ok(result) }
    }
    fn staleness(&self, _: Option<String>, _: Option<u64>) -> crate::operations::Stale {
        Arc::new(|| false)
    }
    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> crate::operations::Blocking<T> {
        let result = work();
        Box::pin(async move { Some(result) })
    }
}
impl SyncHost for Device {
    fn client(&self) -> impl std::future::Future<Output = Result<CloudClient, String>> + Send {
        let client = CloudClient::with_token(&self.url, Zeroizing::new(self.token.clone()));
        async move { client }
    }
    fn snapshot(&self) -> impl std::future::Future<Output = Result<Snapshot, String>> + Send {
        let guard = self.vault.lock().unwrap();
        let snapshot = Snapshot::of(&guard.0, SESSION.into());
        async move { snapshot }
    }
    fn directory(&self) -> std::path::PathBuf {
        self.directory.clone()
    }
}

/// The core suite's fixture shape (crates/pm-core/src/vault/benchmarks.rs).
fn fixture(size: usize) -> Vault {
    Vault::from_entries(crate::vault::benchmarks::fixture_entries(size), None)
}

/// A `pm-sync` process on a private data directory, stopped on drop.
struct Server {
    child: Child,
    _data: tempfile::TempDir,
    port: u16,
    token: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn start_server(binary: &Path) -> Server {
    let data = tempfile::tempdir().unwrap();
    let token_file = data.path().join("token");
    let status = Command::new(binary)
        .arg("--data")
        .arg(data.path().join("store"))
        .args(["--add-device", "benchmark", "--credential-file"])
        .arg(&token_file)
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    // The benchmark device creates the vault, which needs a creation permit
    // for its credential ID ("Revoke with --revoke-device <ID>").
    let stdout = String::from_utf8_lossy(&status.stdout);
    let device = stdout
        .split_whitespace()
        .last()
        .expect("pm-sync --add-device prints the credential ID");
    let permit = Command::new(binary)
        .arg("--data")
        .arg(data.path().join("store"))
        .args(["--allow-create", device])
        .output()
        .unwrap();
    assert!(permit.status.success(), "{permit:?}");
    let token = std::fs::read_to_string(&token_file)
        .unwrap()
        .trim()
        .to_owned();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new(binary)
        .arg("--data")
        .arg(data.path().join("store"))
        .args(["--listen", &format!("127.0.0.1:{port}")])
        .spawn()
        .unwrap();
    // Owned before waiting, so a failed start still reaps the child.
    let server = Server {
        child,
        _data: data,
        port,
        token,
    };
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return server;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("pm-sync did not start");
}

/// Forwards loopback connections to `port`, counting bytes each way.
fn proxy(port: u16, up: Arc<AtomicUsize>, down: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let Ok(client) = client else { return };
            let server = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client.set_nodelay(true).unwrap();
            server.set_nodelay(true).unwrap();
            for (mut from, mut to, count) in [
                (
                    client.try_clone().unwrap(),
                    server.try_clone().unwrap(),
                    up.clone(),
                ),
                (server, client, down.clone()),
            ] {
                std::thread::spawn(move || {
                    let mut buffer = vec![0; 256 * 1024];
                    while let Ok(n) = from.read(&mut buffer) {
                        if n == 0 || to.write_all(&buffer[..n]).is_err() {
                            break;
                        }
                        count.fetch_add(n, Ordering::Relaxed);
                    }
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
    url
}

fn copy_tree(from: &Path, to: &Path) {
    if from.is_dir() {
        std::fs::create_dir(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        }
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

fn tree_bytes(path: &Path) -> u64 {
    if path.is_dir() {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| tree_bytes(&entry.unwrap().path()))
            .sum()
    } else {
        std::fs::metadata(path).unwrap().len()
    }
}

fn open(directory: &Path, filename: &str, credentials: &VaultCredentials) -> Vault {
    let mut credentials = credentials.clone();
    crate::vault::persistence::lookup_vault_in(directory, &mut credentials, Some(filename))
        .unwrap()
        .unwrap()
        .1
}

fn rename(device: &Device, ids: impl Iterator<Item = usize>, round: usize) {
    let changes: Vec<TypedUpdate> = ids
        .map(|id| {
            TypedUpdate::from(EntryUpdate {
                target: Target::Id(id),
                update: EntryChanges {
                    name: Some(format!("Changed account {id} round {round}")),
                    ..Default::default()
                },
                password: None,
            })
        })
        .collect();
    let mut guard = device.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    assert!(vault.update_many(changes, credentials, 10).unwrap());
}

fn record(name: &str, size: usize, unit: &str, mut values: Vec<f64>) {
    values.sort_by(f64::total_cmp);
    let record = serde_json::json!({
        "schema_version": 1, "suite": "sync", "name": name, "size": size, "unit": unit,
        "samples": values.len(), "median": values[(values.len() - 1) / 2],
        "p95": values[(values.len() * 95).div_ceil(100).saturating_sub(1)],
        "optimized": !cfg!(debug_assertions),
    });
    crate::benchmarks::emit(&record);
}

#[test]
#[ignore = "opt-in sync workload; needs PM_SYNC_BIN (see docs/development.md)"]
fn sync_benchmarks() {
    let binary = std::env::var("PM_SYNC_BIN").expect("PM_SYNC_BIN names a pm-sync binary");
    let config = crate::benchmarks::Config::read();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    for &size in &config.sizes {
        let server = start_server(Path::new(&binary));
        let (up, down) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let url = proxy(server.port, up.clone(), down.clone());
        let (a_dir, mut a_vault, credentials) =
            crate::vault::test::persist_fixture(fixture(size), "a.enc");
        // A distinct identity per size: one server holds every vault.
        a_vault.metadata.filename = "a.enc".into();
        let a = Device {
            url: url.clone(),
            token: server.token.clone(),
            directory: a_dir.path().into(),
            vault: Mutex::new((a_vault, credentials.clone())),
        };
        runtime
            .block_on(engine::sync(&a, None, Bind::Enable))
            .unwrap();
        // The encrypted vault on disk: the manifest and its transaction storage.
        let snapshot_bytes = tree_bytes(&a_dir.path().join("a.enc"))
            + tree_bytes(&a_dir.path().join("a.enc.storage"));
        let b_dir = tempfile::tempdir().unwrap();
        // Device B starts as a byte copy of A: manifest, transaction storage,
        // the cloud snapshot cache and sync state (checkpoint and base), so
        // it is in sync from the start.
        for (from, to) in [
            ("a.enc", "b.enc"),
            ("a.enc.storage", "b.enc.storage"),
            ("a.snapshot", "b.snapshot"),
            ("a.sync.json", "b.sync.json"),
            ("a.sync-base", "b.sync-base"),
        ] {
            copy_tree(&a_dir.path().join(from), &b_dir.path().join(to));
        }
        let b = Device {
            url,
            token: server.token.clone(),
            directory: b_dir.path().into(),
            vault: Mutex::new((
                open(b_dir.path(), "b.enc", &credentials),
                credentials.clone(),
            )),
        };
        // A faithful clone has nothing to upload.
        assert_eq!(
            runtime
                .block_on(engine::sync(&b, None, Bind::Existing))
                .unwrap(),
            "Vault is up to date"
        );
        record("snapshot_bytes", size, "bytes", vec![snapshot_bytes as f64]);

        let reset = || {
            up.store(0, Ordering::Relaxed);
            down.store(0, Ordering::Relaxed);
        };
        let bytes = Mutex::new(Vec::new());
        let sample = || {
            bytes
                .lock()
                .unwrap()
                .push((up.load(Ordering::Relaxed), down.load(Ordering::Relaxed)));
        };
        let report = |name: &str| {
            let samples = std::mem::take(&mut *bytes.lock().unwrap());
            record(
                &format!("{name}_bytes_up"),
                size,
                "bytes",
                samples.iter().map(|s| s.0 as f64).collect(),
            );
            record(
                &format!("{name}_bytes_down"),
                size,
                "bytes",
                samples.iter().map(|s| s.1 as f64).collect(),
            );
        };

        config.measure("sync", "sync_no_change", size, reset, |_| {
            let message = runtime.block_on(engine::sync(&a, None, Bind::Existing));
            assert_eq!(message.unwrap(), "Vault is up to date");
            sample();
        });
        report("sync_no_change");

        for (name, count) in [("sync_one_item", 1), ("sync_100_items", 100)] {
            let round = std::cell::Cell::new(0);
            config.measure(
                "sync",
                name,
                size,
                || {
                    round.set(round.get() + 1);
                    let first = (round.get() * 37) % size;
                    rename(&a, (0..count).map(|i| 1 + (first + i) % size), round.get());
                    reset();
                },
                |_| {
                    runtime
                        .block_on(engine::sync(&a, None, Bind::Existing))
                        .unwrap();
                    runtime
                        .block_on(engine::sync(&b, None, Bind::Existing))
                        .unwrap();
                    sample();
                },
            );
            report(name);
            assert_eq!(
                a.vault.lock().unwrap().0.vault_revision(),
                b.vault.lock().unwrap().0.vault_revision()
            );
        }
        drop(server);
    }
}
