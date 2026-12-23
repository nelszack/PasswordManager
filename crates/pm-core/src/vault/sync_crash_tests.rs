//! What a crash can leave of a device's sync files, and what the next sync
//! makes of it (docs/sync-deltas.md, "Flushes and crashes").
use super::*;
use crate::cloud::test_faults::{Step, fail_binding_saves, observe};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::mpsc,
    time::Duration,
};

/// The files of a sync save, by extension: manifest, base, checkpoint.
type Files = BTreeMap<&'static str, Option<Vec<u8>>>;
const FILES: [&str; 3] = ["enc", "sync-base", "sync.json"];

fn copy_remote(remote: &Remote) -> Remote {
    Remote {
        bytes: remote.bytes.clone(),
        version: remote.version,
        anchor: remote.anchor,
        deltas: remote.deltas.clone(),
        names: remote.names.clone(),
        write_key: remote.write_key.clone(),
        blobs: remote.blobs.clone(),
        ..Remote::default()
    }
}

/// One state a power loss could leave, with the cloud as it was then.
struct Image {
    label: String,
    files: Files,
    /// Which files, and whether the cloud copy, are not what they were when
    /// watching began.
    new_manifest: bool,
    new_checkpoint: bool,
    new_cloud: bool,
    directory: tempfile::TempDir,
    remote: Remote,
}

/// What the crashed device was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Receiving,
    Uploading,
    /// Uploading a state that a later edit has replaced already.
    Overtaken,
}

impl Image {
    /// Whether the next sync must report a conflict that keeps both copies
    /// (never upload over the cloud copy). Only a state holding an edit of
    /// its own can need one:
    ///
    /// - an edit made before the received changes were applied is an ordinary
    ///   concurrent edit, crash or not.
    /// - an edit of applied changes whose checkpoint was not saved: nothing
    ///   left proves which cloud version it follows. The running application
    ///   never commits one (`cloud::saving`), so it needs a crash in between.
    /// - an upload that committed, overtaken by an edit, whose state storage
    ///   did not record as synchronized before the crash. Nothing proves it
    ///   either.
    fn conflicts(&self, role: Role, edited: bool) -> bool {
        match role {
            Role::Receiving => edited && !self.new_checkpoint,
            Role::Uploading => edited && self.new_cloud && !self.new_manifest,
            Role::Overtaken => !self.new_manifest,
        }
    }
}

/// Follows every step of saving a device's sync files and collects each
/// state a power loss could leave: contents are durable once flushed, names
/// once their directory is, and of the renames since the last directory
/// flush any subset may survive, in whatever order the filesystem likes. A
/// file renamed without a flush is torn.
struct Disk {
    vault: PathBuf,
    name: String,
    remote: Arc<Mutex<Remote>>,
    before: (Files, u64),
    durable: Files,
    renamed: Vec<(&'static str, Option<Vec<u8>>)>,
    flushed: usize,
    images: Vec<Image>,
    steps: Vec<Step>,
}

impl Disk {
    fn watch(host: &Host, remote: &Arc<Mutex<Remote>>) -> Arc<Mutex<Self>> {
        let vault = path(host);
        let name = host.vault.lock().unwrap().0.metadata.filename.clone();
        let durable: Files = FILES
            .map(|file| (file, std::fs::read(vault.with_extension(file)).ok()))
            .into();
        let disk = Arc::new(Mutex::new(Self {
            vault: vault.clone(),
            name,
            remote: remote.clone(),
            before: (durable.clone(), remote.lock().unwrap().version),
            durable,
            renamed: Vec::new(),
            flushed: 0,
            images: Vec::new(),
            steps: Vec::new(),
        }));
        let watched = disk.clone();
        observe(
            &vault,
            Some(Arc::new(move |step| watched.lock().unwrap().reached(step))),
        );
        disk
    }
    fn reached(&mut self, step: Step) {
        self.steps.push(step);
        match step {
            Step::Flushed(files) => self.flushed = files,
            Step::Changed(file) => {
                let mut bytes = std::fs::read(self.vault.with_extension(file)).ok();
                if let Some(bytes) = &mut bytes {
                    if self.flushed == 0 {
                        bytes.truncate(bytes.len() / 2);
                    }
                    self.flushed = self.flushed.saturating_sub(1);
                }
                self.renamed.push((file, bytes));
            }
            Step::DirectorySynced => {
                self.durable.extend(self.renamed.drain(..));
            }
        }
        self.crash();
    }
    fn crash(&mut self) {
        for kept in 0..1u32 << self.renamed.len() {
            let mut files = self.durable.clone();
            for (at, (file, bytes)) in self.renamed.iter().enumerate() {
                if kept >> at & 1 == 1 {
                    files.insert(file, bytes.clone());
                }
            }
            let remote = copy_remote(&self.remote.lock().unwrap());
            if self
                .images
                .iter()
                .any(|image| image.files == files && image.remote.version == remote.version)
            {
                continue;
            }
            let directory = tempfile::tempdir().unwrap();
            // The storage directory, except its lock, which this commit holds.
            let storage = format!("{}.storage", self.name);
            let copy = directory.path().join(&storage);
            std::fs::create_dir(&copy).unwrap();
            for entry in std::fs::read_dir(self.vault.with_file_name(&storage)).unwrap() {
                let entry = entry.unwrap();
                if entry.file_name() != "lock" {
                    copy_tree(&entry.path(), &copy.join(entry.file_name()));
                }
            }
            for (file, bytes) in &files {
                if let Some(bytes) = bytes {
                    let path = directory.path().join(self.vault.file_name().unwrap());
                    std::fs::write(path.with_extension(file), bytes).unwrap();
                }
            }
            let new = |file| self.before.0[file] != files[file];
            self.images.push(Image {
                label: format!("{:?}, renames kept {kept:b}", self.steps),
                new_manifest: new("enc"),
                new_checkpoint: new("sync.json"),
                new_cloud: remote.version != self.before.1,
                files,
                directory,
                remote,
            });
        }
    }
}

/// Stops watching `host` and returns the crash states its saves had, with
/// at least the state after every save.
fn images(host: &Host, disk: &Arc<Mutex<Disk>>) -> Vec<Image> {
    observe(&path(host), None);
    let mut disk = disk.lock().unwrap();
    assert!(disk.renamed.is_empty(), "the last save is durable");
    let last = disk.images.last().expect("a save");
    for file in FILES {
        assert_eq!(
            last.files[file],
            std::fs::read(disk.vault.with_extension(file)).ok(),
            "{file} is durable once the sync reports success"
        );
    }
    std::mem::take(&mut disk.images)
}

/// Opens `name` in `directory` with `host`'s credentials (an unlock).
fn open(directory: &Path, name: &str, host: &Host, url: &str) -> Host {
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let (_, vault) = persistence::lookup_vault_in(directory, &mut credentials, Some(name))
        .unwrap()
        .unwrap();
    Host {
        url: url.to_owned(),
        vault: Mutex::new((vault, credentials)),
    }
}

/// Starts the device again from every crash state and synchronizes it, as it
/// is and after an edit made before that sync (in a session of its own).
/// It converges with the cloud without a conflict and without losing the
/// edit, the deleted item 3 stays deleted, and it goes on exchanging deltas.
///
/// The exception is an edit that the device cannot prove to follow the cloud
/// copy ([`Image::conflicts`]): that sync changes neither copy.
async fn recover(host: &Host, images: Vec<Image>, role: Role) {
    let expected = data(host);
    let original_url = host.url.clone();
    let name = host.vault.lock().unwrap().0.metadata.filename.clone();
    let states = images.len();
    let (mut conflicts, mut converged_states) = (0, 0);
    for image in images {
        let label = &image.label;
        for edited in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            copy_tree(image.directory.path(), directory.path());
            let remote = Arc::new(Mutex::new(copy_remote(&image.remote)));
            let url = serve(remote.clone());
            // The same server under its new test address.
            let checkpoint = directory.path().join(&name).with_extension("sync.json");
            let text = std::fs::read_to_string(&checkpoint).unwrap();
            std::fs::write(&checkpoint, text.replace(&original_url, &url)).unwrap();
            let mut device = open(directory.path(), &name, host, &url);
            if edited {
                rename(&device, 5, "Edited after the crash");
                drop(device);
                device = open(directory.path(), &name, host, &url);
            }
            let version = remote.lock().unwrap().version;
            let synced = engine::sync_checked(&device, None, Bind::Existing).await;
            if image.conflicts(role, edited) {
                conflicts += 1;
                let error = synced.expect_err(label);
                assert!(
                    error.message.contains("Sync conflict"),
                    "{label}: {error:?}"
                );
                assert_eq!(remote.lock().unwrap().version, version, "{label}");
                let kept = data(&device);
                if edited {
                    assert_eq!(kept.items[&ItemId(5)].entry.name, "Edited after the crash");
                } else {
                    assert_eq!(kept, expected, "{label}");
                }
                continue;
            }
            converged_states += 1;
            synced.unwrap_or_else(|error| panic!("edited {edited}, {label}: {error:?}"));
            let mut converged = data(&device);
            if edited {
                assert_eq!(
                    converged.items[&ItemId(5)].entry.name,
                    "Edited after the crash",
                    "{label}"
                );
            } else {
                assert_eq!(converged, expected, "{label}");
            }
            assert!(
                !converged.items.contains_key(&ItemId(3)),
                "{label}: a deleted item came back"
            );
            let (_other_dir, other) = fresh_device(&device).await;
            assert_eq!(data(&other), converged, "edited {edited}, {label}");
            assert_eq!(
                engine::sync(&device, None, Bind::Existing).await.unwrap(),
                "Vault is up to date",
                "{label}"
            );
            // Its next edit is a delta again, or at worst the one full
            // snapshot after which deltas resume.
            for id in [6, 7] {
                rename(&device, id, "Going on");
                engine::sync(&device, None, Bind::Existing).await.unwrap();
            }
            assert!(!remote.lock().unwrap().deltas.is_empty(), "{label}");
            engine::sync(&other, None, Bind::Existing).await.unwrap();
            converged = data(&device);
            assert_eq!(data(&other), converged, "{label}");
        }
    }
    assert!(states >= 5, "only {states} crash states");
    assert!(
        conflicts > 0 && converged_states > conflicts,
        "{conflicts}, {converged_states}"
    );
}

fn delete(host: &Host, id: usize) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    assert!(vault.delete_entry(Target::Id(id), credentials).unwrap());
    assert!(vault.purge_trash(Some(id), credentials).unwrap());
}

/// Devices A and B, synchronized, after A renamed item 1 and deleted item 3.
async fn edited_pair() -> (
    (tempfile::TempDir, Host),
    (tempfile::TempDir, Host),
    Arc<Mutex<Remote>>,
) {
    let (a_dir, a, remote) = connected(40).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 2, "Synchronized");
    for host in [&a, &b] {
        engine::sync(host, None, Bind::Existing).await.unwrap();
    }
    rename(&a, 1, "From A");
    delete(&a, 3);
    requests(&remote);
    ((a_dir, a), (b_dir, b), remote)
}

/// The editing device: from the pending record before the upload to the
/// checkpoint after its reply.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_an_upload_recovers() {
    let ((_a_dir, a), _b, remote) = edited_pair().await;
    let disk = Disk::watch(&a, &remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        disk.lock().unwrap().steps,
        [
            // The pending record, before the upload.
            Step::Flushed(1),
            Step::Changed("sync.json"),
            Step::DirectorySynced,
            // Everything after the reply is flushed at once; the marker is
            // durable before anything names it.
            Step::Flushed(3),
            Step::Changed("enc"),
            Step::DirectorySynced,
            Step::Changed("sync-base"),
            Step::Changed("sync.json"),
            Step::DirectorySynced,
        ]
    );
    let images = images(&a, &disk);
    recover(&a, images, Role::Uploading).await;
}

/// The same with an edit committed while the upload was in flight: the
/// vault has moved on from the state that the checkpoint names.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_an_upload_overtaken_by_an_edit_recovers() {
    let ((_a_dir, a), _b, remote) = edited_pair().await;
    let (arrived, arrival) = mpsc::channel();
    let (release, released) = mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    let disk = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        rename(&a, 4, "During the upload");
        let disk = Disk::watch(&a, &remote);
        release.send(()).unwrap();
        disk
    });
    disk.0.unwrap();
    let images = images(&a, &disk.1);
    recover(&a, images, Role::Overtaken).await;
}

/// Received changes carry the synced marker; the base and the checkpoint
/// follow together.
const DOWNLOAD: [Step; 7] = [
    Step::Flushed(1),
    Step::Changed("enc"),
    Step::DirectorySynced,
    Step::Flushed(2),
    Step::Changed("sync-base"),
    Step::Changed("sync.json"),
    Step::DirectorySynced,
];

/// The receiving device: the applied deltas are durable first, then the
/// base and the checkpoint together.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_a_download_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let disk = Disk::watch(&b, &remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(disk.lock().unwrap().steps, DOWNLOAD);
    assert_eq!(data(&b), data(&a));
    let images = images(&b, &disk);
    recover(&b, images, Role::Receiving).await;
}

/// A receiving device whose base is gone applies the full chain.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_a_full_download_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    std::fs::remove_file(crate::cloud::base_path(&path(&b))).unwrap();
    let disk = Disk::watch(&b, &remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(disk.lock().unwrap().steps, DOWNLOAD);
    assert_eq!(data(&b), data(&a));
    let images = images(&b, &disk);
    recover(&b, images, Role::Receiving).await;
}

/// Holds the next checkpoint save of `host` that runs beside the vault
/// owner once its files are flushed; dropping the sender releases it.
fn hold_save(host: &Host) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (arrived, arrival) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    observe(
        &path(host),
        Some(Arc::new(move |step| {
            if step == Step::Flushed(2) && arrived.send(()).is_ok() {
                let _ = released.lock().unwrap().recv();
            }
        })),
    );
    (arrival, release)
}

/// Received changes are visible before their checkpoint is saved. Commits
/// wait for that save, also in a session opened meanwhile, so no edit is on
/// disk without the checkpoint it follows; it then uploads as a delta.
#[tokio::test(flavor = "multi_thread")]
async fn received_changes_are_visible_before_their_checkpoint_and_edits_wait_for_it() {
    for new_session in [false, true] {
        let ((_a_dir, a), (b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        let before = crate::cloud::binding(&path(&b)).unwrap().unwrap();
        let (arrival, release) = hold_save(&b);
        let runtime = tokio::runtime::Handle::current();
        let session = tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let syncing =
                    scope.spawn(|| runtime.block_on(engine::sync(&b, None, Bind::Existing)));
                arrival.recv_timeout(Duration::from_secs(20)).unwrap();
                assert_eq!(data(&b), data(&a), "visible while the save is held");
                assert_eq!(
                    crate::cloud::binding(&path(&b)).unwrap().unwrap(),
                    before,
                    "the checkpoint is not saved yet"
                );
                let session = new_session.then(|| open(b_dir.path(), "device.enc", &b, &b.url));
                let editor = session.as_ref().unwrap_or(&b);
                std::thread::scope(|scope| {
                    let editing = scope.spawn(|| rename(editor, 5, "Right after"));
                    std::thread::sleep(Duration::from_millis(150));
                    assert!(!editing.is_finished(), "the edit waits for the checkpoint");
                    let manifest = open(b_dir.path(), "device.enc", &a, &b.url);
                    assert_eq!(data(&manifest), data(&a), "nothing is on disk before it");
                    drop(release);
                    editing.join().unwrap();
                });
                let after = crate::cloud::binding(&path(&b)).unwrap().unwrap();
                assert_ne!(after, before, "saved before the edit committed");
                syncing.join().unwrap().unwrap();
                session
            })
        });
        observe(&path(&b), None);
        requests(&remote);
        let editor = session.as_ref().unwrap_or(&b);
        engine::sync(editor, None, Bind::Existing).await.unwrap();
        assert_eq!(
            requests(&remote),
            [format!("PUT delta if-match {}", tag(3))]
        );
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        assert_eq!(data(&a), data(editor));
    }
}

/// A sync abandoned while its checkpoint is being saved still saves it, and
/// the next sync and an exit wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn an_abandoned_sync_still_saves_its_checkpoint() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (arrival, release) = hold_save(&b);
    let sync = tokio::time::timeout(
        Duration::from_millis(500),
        engine::sync(&b, None, Bind::Existing),
    );
    assert!(sync.await.is_err(), "the sync was abandoned");
    arrival.recv().unwrap();
    requests(&remote);
    std::thread::scope(|scope| {
        let exiting = scope.spawn(crate::cloud::finish_saves);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!exiting.is_finished(), "an exit waits for the save");
        scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(release);
        });
        let snapshot = tokio::task::block_in_place(|| {
            engine::Snapshot::of(&b.vault.lock().unwrap().0, "session".into()).unwrap()
        });
        assert_eq!(
            snapshot.state.unwrap().version,
            remote.lock().unwrap().head(),
            "read only once saved"
        );
    });
    observe(&path(&b), None);
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(3))]);
}

/// Deleting a vault while its checkpoint is being saved waits for the save,
/// so the checkpoint and the base do not reappear after they were removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_checkpoint_being_saved_does_not_outlive_its_vault() {
    let ((_a_dir, a), (b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    drop(remote);
    let (arrival, release) = hold_save(&b);
    let sync = tokio::time::timeout(
        Duration::from_millis(500),
        engine::sync(&b, None, Bind::Existing),
    );
    assert!(sync.await.is_err(), "the sync was abandoned");
    arrival.recv().unwrap();
    // Deletion names the vault by its file, a sync by its snapshot.
    let vault = b_dir.path().join("device.enc");
    assert_ne!(vault, path(&b));
    std::thread::scope(|scope| {
        let removing = scope.spawn(|| crate::cloud::remove_binding(&vault));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!removing.is_finished(), "the removal waits for the save");
        drop(release);
        removing.join().unwrap().unwrap();
    });
    crate::cloud::finish_saves();
    observe(&path(&b), None);
    for file in ["sync.json", "sync-base"] {
        assert!(!vault.with_extension(file).exists(), "{file} came back");
    }
}

/// A checkpoint that cannot be saved after the changes were applied fails
/// the sync. The changes stay, and the next sync catches up.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_checkpoint_after_received_changes_is_reported_and_repaired() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    fail_binding_saves(&path(&b), 1);
    let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
    assert!(error.contains("injected"), "{error}");
    assert_eq!(data(&b), data(&a));
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    rename(&b, 5, "From B");
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
}
