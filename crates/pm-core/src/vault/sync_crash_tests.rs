//! What a crash can leave of a device's sync files, and what the next sync
//! makes of it (docs/sync-deltas.md, "Flushes and crashes").
use super::*;
use crate::cloud::{
    saving,
    test_faults::{Step, delay_saves, fail_binding_saves, observe},
};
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
    ///   concurrent edit, crash or not. One made after it never conflicts:
    ///   the commit that applied them names their cloud version.
    /// - an upload that committed, overtaken by an edit, whose state storage
    ///   did not record as synchronized before the crash. Nothing proves it
    ///   either.
    fn conflicts(&self, role: Role, edited: bool) -> bool {
        match role {
            Role::Receiving => edited && !self.new_manifest,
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
            Step::Flushed(files) => self.flushed += files,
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
    assert_eq!(disk.flushed, 0, "every flush is accounted for");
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
    let names = |data: &VaultData| -> BTreeMap<ItemId, String> {
        let items = data.items.iter();
        items
            .map(|(id, item)| (*id, item.entry.name.clone()))
            .collect()
    };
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
            // An edit of item 4 that raced the save is lost only with the
            // commit that held it: what the device shows now has to stay.
            let raced = data(&device).items[&ItemId(4)].entry.name.clone();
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
            } else if raced == expected.items[&ItemId(4)].entry.name {
                assert_eq!(converged, expected, "{label}");
            }
            let mut shown = names(&expected);
            shown.insert(ItemId(4), raced);
            if edited {
                shown.insert(ItemId(5), "Edited after the crash".into());
            }
            assert_eq!(names(&converged), shown, "edited {edited}, {label}");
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

/// The pending record, before the upload; then everything after the reply is
/// flushed at once, and the marker is durable before anything names it.
const UPLOAD: [Step; 9] = [
    Step::Flushed(1),
    Step::Changed("sync.json"),
    Step::DirectorySynced,
    Step::Flushed(3),
    Step::Changed("enc"),
    Step::DirectorySynced,
    Step::Changed("sync-base"),
    Step::Changed("sync.json"),
    Step::DirectorySynced,
];

/// The editing device: from the pending record before the upload to the
/// checkpoint after its reply.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_an_upload_recovers() {
    let ((_a_dir, a), _b, remote) = edited_pair().await;
    let disk = Disk::watch(&a, &remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(disk.lock().unwrap().steps, UPLOAD);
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

/// Long enough that a held checkpoint is saved only when a test asks for it.
const HELD: Duration = Duration::from_secs(3600);

/// The receiving device: the applied deltas are durable first, then the
/// base and the checkpoint together.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_a_download_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delay_saves(&path(&b), HELD);
    let disk = Disk::watch(&b, &remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        disk.lock().unwrap().steps,
        DOWNLOAD[..3],
        "all it waits for"
    );
    saving::flush(&path(&b)).unwrap();
    assert_eq!(disk.lock().unwrap().steps, DOWNLOAD);
    let images = images(&b, &disk);
    recover(&b, images, Role::Receiving).await;
}

/// More changes that arrive while the checkpoint of the last ones is held:
/// it is saved before they are applied.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_a_second_download_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delay_saves(&path(&b), HELD);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 8, "Second change");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let disk = Disk::watch(&b, &remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        disk.lock().unwrap().steps,
        [&DOWNLOAD[3..], &DOWNLOAD[..3]].concat()
    );
    saving::flush(&path(&b)).unwrap();
    let images = images(&b, &disk);
    recover(&b, images, Role::Receiving).await;
}

/// A receiving device is edited at once and uploads the edit. The held base
/// never reaches the disk, as the upload replaces it.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_an_upload_right_after_a_download_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delay_saves(&path(&b), HELD);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "Right after");
    requests(&remote);
    let disk = Disk::watch(&b, &remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
    assert_eq!(disk.lock().unwrap().steps, UPLOAD);
    let saved = std::fs::read(path(&b).with_extension("sync.json")).unwrap();
    assert_eq!(
        crate::cloud::binding(&path(&b)).unwrap(),
        serde_json::from_slice(&saved).unwrap(),
        "nothing is held"
    );
    let images = images(&b, &disk);
    recover(&b, images, Role::Uploading).await;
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

/// A receiving device that is edited while its checkpoint is being saved:
/// the edit commits before the base and the checkpoint are installed.
#[tokio::test(flavor = "multi_thread")]
async fn every_crash_point_of_a_download_edited_during_its_save_recovers() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let b = Arc::new(b);
    delay_saves(&path(&b), HELD);
    let disk = Disk::watch(&b, &remote);
    let (watched, editor) = (disk.clone(), b.clone());
    let edited = std::sync::atomic::AtomicBool::new(false);
    observe(
        &path(&b),
        Some(Arc::new(move |step| {
            watched.lock().unwrap().reached(step);
            if step == Step::Flushed(2) && !edited.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                rename(&editor, 4, "During the save");
            }
        })),
    );
    engine::sync(&*b, None, Bind::Existing).await.unwrap();
    saving::flush(&path(&b)).unwrap();
    let images = images(&b, &disk);
    assert_eq!(data(&b).items[&ItemId(4)].entry.name, "During the save");
    recover(&b, images, Role::Receiving).await;
}

/// The checkpoint and the base on disk.
fn on_disk(vault: &Path) -> [Option<Vec<u8>>; 2] {
    ["sync.json", "sync-base"].map(|file| std::fs::read(vault.with_extension(file)).ok())
}

/// Received changes are visible, editable and uploaded as a delta while
/// their checkpoint is held, also in a session opened meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn neither_reads_nor_edits_of_received_changes_wait_for_their_checkpoint() {
    for new_session in [false, true] {
        let ((_a_dir, a), (b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        let before = on_disk(&path(&b));
        delay_saves(&path(&b), HELD);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        let session = new_session.then(|| open(b_dir.path(), "device.enc", &b, &b.url));
        let editor = session.as_ref().unwrap_or(&b);
        assert_eq!(data(editor), data(&a));
        rename(editor, 5, "Right after");
        assert_eq!(on_disk(&path(&b)), before, "not saved yet");
        requests(&remote);
        engine::sync(editor, None, Bind::Existing).await.unwrap();
        assert_eq!(
            requests(&remote),
            [format!("PUT delta if-match {}", tag(3))]
        );
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        assert_eq!(data(&a), data(editor));
    }
}

/// A held checkpoint is saved by itself after its delay, once.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_checkpoint_is_saved_by_itself() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let before = on_disk(&path(&b));
    delay_saves(&path(&b), Duration::from_millis(50));
    let (saved, wait) = mpsc::channel();
    observe(
        &path(&b),
        Some(Arc::new(move |step| {
            let _ = saved.send(step);
        })),
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    tokio::task::block_in_place(|| {
        for step in DOWNLOAD {
            assert_eq!(wait.recv_timeout(Duration::from_secs(20)).unwrap(), step);
        }
    });
    assert_ne!(on_disk(&path(&b)), before);
    saving::flush(&path(&b)).unwrap();
    assert!(wait.try_recv().is_err(), "saved once");
    observe(&path(&b), None);
    requests(&remote);
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(3))]);
}

/// A checkpoint written while one is held supersedes it. The held base is
/// still saved later, beside the newer checkpoint.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_checkpoint_keeps_the_held_base() {
    let ((_a_dir, a), (_b_dir, b), _remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delay_saves(&path(&b), HELD);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let base = on_disk(&path(&b))[1].clone();
    let mut state = crate::cloud::binding(&path(&b)).unwrap().unwrap();
    state.enabled = false;
    crate::cloud::save_binding(&path(&b), &state).unwrap();
    let saved = on_disk(&path(&b));
    assert_eq!(
        saved,
        [Some(serde_json::to_vec(&state).unwrap()), base.clone()]
    );
    saving::flush(&path(&b)).unwrap();
    let flushed = on_disk(&path(&b));
    assert_eq!(flushed[0], saved[0]);
    assert_ne!(flushed[1], base);
}

/// Deleting a vault drops its held checkpoint, or waits for one that is
/// being saved: the checkpoint and the base do not reappear.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_checkpoint_does_not_outlive_its_vault() {
    for saving in [false, true] {
        let ((_a_dir, a), (b_dir, b), _remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        delay_saves(&path(&b), HELD);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        // Deletion names the vault by its file, a sync by its snapshot.
        let (vault, synced) = (b_dir.path().join("device.enc"), path(&b));
        assert_ne!(vault, synced);
        if saving {
            let (arrived, arrival) = mpsc::channel();
            let (release, released) = mpsc::channel::<()>();
            let released = Mutex::new(released);
            observe(
                &synced,
                Some(Arc::new(move |step| {
                    if step == Step::Flushed(2) {
                        arrived.send(()).unwrap();
                        let _ = released.lock().unwrap().recv();
                    }
                })),
            );
            std::thread::scope(|scope| {
                scope.spawn(|| saving::flush(&synced).unwrap());
                arrival.recv_timeout(Duration::from_secs(20)).unwrap();
                let removing = scope.spawn(|| crate::cloud::remove_binding(&vault));
                std::thread::sleep(Duration::from_millis(100));
                assert!(!removing.is_finished(), "the removal waits for the save");
                drop(release);
                removing.join().unwrap().unwrap();
            });
            observe(&synced, None);
        } else {
            crate::cloud::remove_binding(&vault).unwrap();
        }
        saving::flush(&synced).unwrap();
        assert_eq!(on_disk(&vault), [None, None]);
        assert_eq!(crate::cloud::binding(&vault).unwrap(), None);
    }
}

/// What another process does to the checkpoint on disk counts, not the held
/// one: before the save, and while its files are being flushed.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_checkpoint_yields_to_another_process() {
    for (removed, during) in [(false, false), (false, true), (true, false), (true, true)] {
        let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        delay_saves(&path(&b), HELD);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        let [_, base] = on_disk(&path(&b));
        // Disabling sync there reads the checkpoint on disk, not the held one.
        let file = path(&b).with_extension("sync.json");
        let mut other: crate::cloud::Binding =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        other.enabled = false;
        let expected = (!removed).then(|| other.clone());
        let act = move || {
            if removed {
                std::fs::remove_file(&file).unwrap();
            } else {
                std::fs::write(&file, serde_json::to_vec(&other).unwrap()).unwrap();
            }
        };
        if during {
            observe(
                &path(&b),
                Some(Arc::new(move |step| {
                    if step == Step::Flushed(2) {
                        act();
                    }
                })),
            );
        } else {
            act();
            assert_eq!(crate::cloud::binding(&path(&b)).unwrap(), expected);
            rename(&b, 5, "Not to be uploaded");
            requests(&remote);
            let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
            let refusal = if removed { "not connected" } else { "disabled" };
            assert!(error.contains(refusal), "{error}");
            assert_eq!(requests(&remote), [""; 0]);
        }
        saving::flush(&path(&b)).unwrap();
        observe(&path(&b), None);
        let [_, kept] = on_disk(&path(&b));
        assert!(kept == base, "the held base was saved");
        let kept = crate::cloud::binding(&path(&b)).unwrap();
        if during {
            assert_eq!(kept, expected);
        } else {
            // The refused sync may have moved it on to the received version.
            assert_eq!(
                kept.map(|kept| kept.enabled),
                expected.map(|other| other.enabled)
            );
        }
    }
}

/// Another process that writes or removes the checkpoint after the save
/// compared it with the disk waits for the lock, so what it did stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_checkpoint_never_lands_on_another_process_s_change() {
    for removed in [false, true] {
        let ((_a_dir, a), (_b_dir, b), _remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        let vault = path(&b);
        delay_saves(&vault, HELD);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        // The other process has nothing held and writes through its own
        // spelling of the path, which also keeps its steps out of `observe`.
        let other_path = vault.with_extension("enc");
        let mut other: crate::cloud::Binding =
            serde_json::from_slice(&on_disk(&vault)[0].clone().unwrap()).unwrap();
        other.enabled = false;
        let expected = (!removed).then(|| other.clone());
        let (done, finished) = std::sync::mpsc::channel();
        let act = Mutex::new(Some(move || {
            std::thread::spawn(move || {
                if removed {
                    crate::cloud::remove_saved(&other_path).unwrap();
                } else {
                    crate::cloud::write_binding(&other_path, &other).unwrap();
                }
                done.send(()).unwrap();
            })
        }));
        let finished = Arc::new(Mutex::new(finished));
        let waiting = finished.clone();
        observe(
            &vault,
            Some(Arc::new(move |step| {
                // Between the comparison and the checkpoint's rename.
                if step == Step::Changed("sync-base")
                    && let Some(act) = act.lock().unwrap().take()
                {
                    act();
                    // It cannot finish before the save has.
                    let _ = waiting
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_millis(200))
                        .map(|()| panic!("changed the checkpoint during a save"));
                }
            })),
        );
        saving::flush(&vault).unwrap();
        observe(&vault, None);
        finished
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(20))
            .unwrap();
        assert_eq!(crate::cloud::binding(&vault).unwrap(), expected);
    }
}

/// A credential change or a data-key rotation while a checkpoint is held,
/// then a crash that loses it: the new key block and the received step are
/// both kept, so the device goes on synchronizing.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_change_keeps_the_step_of_a_lost_checkpoint() {
    for rotated in [false, true] {
        let ((_a_dir, a), (b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        delay_saves(&path(&b), HELD);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        rekey(&b, &PasswordType::Password(ROTATION_PASSWORD.into()));
        if rotated {
            rotate(&b);
        }
        rename(&b, 5, "After the change");
        // The power goes: what is on disk is all there is.
        let crashed = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(b_dir.path()).unwrap() {
            let entry = entry.unwrap();
            copy_tree(&entry.path(), &crashed.path().join(entry.file_name()));
        }
        let device = open(crashed.path(), "device.enc", &b, &b.url);
        requests(&remote);
        engine::sync(&device, None, Bind::Existing).await.unwrap();
        assert!(
            requests(&remote)
                .iter()
                .all(|sent| sent.starts_with(&format!("PUT if-match {}", tag(3)))),
            "uploaded onto the received version"
        );
        assert_eq!(installed(&remote), Some(own_write_key(&device)));
        let (_other_dir, other) = fresh_device(&device).await;
        assert_eq!(data(&other), data(&device));
        assert_eq!(
            data(&other).items[&ItemId(5)].entry.name,
            "After the change"
        );
    }
}

/// A checkpoint that cannot be saved after the changes were applied is
/// restored from storage by the next sync. Only the base is gone, so one
/// upload is a full snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_checkpoint_after_received_changes_is_restored() {
    let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    fail_binding_saves(&path(&b), 1);
    let before = on_disk(&path(&b))[0].clone();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(on_disk(&path(&b))[0], before, "it was not saved");
    requests(&remote);
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(3))]);
    for (name, request) in [("From B", "PUT"), ("Again", "PUT delta")] {
        rename(&b, 5, name);
        let head = remote.lock().unwrap().version;
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        assert_eq!(
            requests(&remote),
            [format!("{request} if-match {}", tag(head))]
        );
    }
}

/// Another process that turns sync off or removes the checkpoint while a lost
/// one is being restored: that stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_checkpoint_yields_to_another_process() {
    for removed in [false, true] {
        let ((_a_dir, a), (_b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        let vault = path(&b);
        fail_binding_saves(&vault, 1);
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        rename(&b, 5, "Not to be uploaded");
        requests(&remote);
        let received = crate::cloud::binding(&path(&a)).unwrap().unwrap().version;
        let other_path = vault.with_extension("enc");
        let mut other = crate::cloud::binding(&vault).unwrap().unwrap();
        assert_ne!(other.version, received, "it was not saved");
        other.enabled = false;
        let act = Mutex::new(Some(move || {
            if removed {
                crate::cloud::remove_saved(&other_path).unwrap();
            } else {
                crate::cloud::write_binding(&other_path, &other).unwrap();
            }
        }));
        observe(
            &vault,
            Some(Arc::new(move |step| {
                if step == Step::Flushed(1)
                    && let Some(act) = act.lock().unwrap().take()
                {
                    act();
                }
            })),
        );
        let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
        observe(&vault, None);
        let refusal = if removed { "not connected" } else { "disabled" };
        assert!(error.contains(refusal), "{error}");
        assert_eq!(requests(&remote), [""; 0]);
        assert_eq!(
            crate::cloud::binding(&vault)
                .unwrap()
                .map(|kept| (kept.enabled, kept.version)),
            (!removed).then_some((false, received)),
            "off, and restored to the received version"
        );
    }
}

/// A restored older layout also records a step it once received. It proves
/// nothing about the newer checkpoint beside it: edited, it conflicts and
/// uploads nothing; unedited, it takes the cloud copy.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_layout_does_not_move_a_newer_checkpoint() {
    for edited in [false, true] {
        let ((_a_dir, a), (b_dir, b), remote) = edited_pair().await;
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        let saved = tempfile::tempdir().unwrap();
        for part in ["device.enc", "device.enc.storage"] {
            copy_tree(&b_dir.path().join(part), &saved.path().join(part));
        }
        rename(&a, 6, "Later");
        for host in [&a, &b] {
            engine::sync(host, None, Bind::Existing).await.unwrap();
        }
        let checkpoint = crate::cloud::binding(&path(&b)).unwrap();
        let (directory, url) = (b_dir.path(), b.url.clone());
        let credentials = b.vault.lock().unwrap().1.clone();
        let held = Host {
            url: url.clone(),
            vault: Mutex::new((Vault::from_entries(entries(1), None), credentials)),
        };
        drop(b);
        std::fs::remove_dir_all(directory.join("device.enc.storage")).unwrap();
        for part in ["device.enc", "device.enc.storage"] {
            copy_tree(&saved.path().join(part), &directory.join(part));
        }
        let restored = open(directory, "device.enc", &held, &url);
        if edited {
            rename(&restored, 5, "On the restored copy");
        }
        requests(&remote);
        let synced = engine::sync(&restored, None, Bind::Existing).await;
        let sent = requests(&remote);
        assert!(sent.iter().all(|sent| !sent.starts_with("PUT")), "{sent:?}");
        if edited {
            assert!(synced.unwrap_err().contains("Sync conflict"));
            assert_eq!(
                crate::cloud::binding(&path(&restored)).unwrap(),
                checkpoint,
                "the checkpoint stays"
            );
        } else {
            synced.unwrap();
            assert_eq!(data(&restored), data(&a));
        }
    }
}
