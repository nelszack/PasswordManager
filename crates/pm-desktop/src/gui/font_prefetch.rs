//! Read ahead the parts of the system font files that font discovery parses.
//!
//! The font system scans every system font before the first text layout:
//! fontdb memory-maps each file and reads its table directory and its `name`,
//! `OS/2` and `post` tables. With the files not yet in the page cache (the first
//! start after boot) that is a chain of synchronous page faults, one file after
//! another, each of which the kernel may widen into a large read-around. A few
//! threads reading just those byte ranges, in the scan's directory order, turn
//! it into parallel small reads that the scan then finds cached. Nothing here
//! changes which fonts are found; the reads only warm the page cache.

use std::{
    fs::File,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Concurrent readers; more mostly add contention on a busy disk.
const THREADS: usize = 8;
/// Tables fontdb reads to describe a face.
const TABLES: [&[u8; 4]; 3] = [b"name", b"OS/2", b"post"];
/// Bounds for malformed files: faces per collection and bytes per table.
const MAX_FACES: u32 = 256;
const MAX_TABLE: u32 = 1 << 20;

/// Start the prefetch threads and return immediately.
pub(super) fn start() {
    let _ = std::thread::Builder::new()
        .name("pm-font-prefetch".into())
        .stack_size(256 * 1024)
        .spawn(|| prefetch_all(&font_files()));
}

/// The directories fontdb scans on Linux, in its order.
fn font_directories() -> Vec<PathBuf> {
    let mut directories = vec![
        PathBuf::from("/usr/share/fonts"),
        PathBuf::from("/usr/local/share/fonts"),
    ];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        directories.push(home.join(".fonts"));
        directories.push(home.join(".local/share/fonts"));
    }
    directories
}

fn font_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for directory in font_directories() {
        collect_font_files(&directory, &mut files);
    }
    files
}

/// Font files below `directory`, depth first in directory order. Symbolic
/// links are not followed (fontdb resolves them; prefetching them is not
/// worth guarding against cycles).
fn collect_font_files(directory: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            collect_font_files(&path, files);
        } else if kind.is_file()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    ["ttf", "ttc", "otf", "otc"]
                        .iter()
                        .any(|known| extension.eq_ignore_ascii_case(known))
                })
        {
            files.push(path);
        }
    }
}

fn prefetch_all(files: &[PathBuf]) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            let next = &next;
            let _ = std::thread::Builder::new()
                .name("pm-font-prefetch".into())
                .stack_size(256 * 1024)
                .spawn_scoped(scope, move || {
                    while let Some(path) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let _ = prefetch(path);
                    }
                });
        }
    });
}

/// Read the table directory of every face in `path` and the tables fontdb
/// parses. Returns how many such tables were read.
///
/// Reads go through fixed stack buffers: the data itself is not needed, and
/// heap buffers would leave memory behind in each worker thread's allocator
/// arena after the threads exit.
fn prefetch(path: &Path) -> Option<usize> {
    let file = File::open(path).ok()?;
    let mut buffer = [0; 4096];
    file.read_exact_at(&mut buffer[..12], 0).ok()?;
    let mut faces = [0u32; MAX_FACES as usize];
    let faces = if buffer.starts_with(b"ttcf") {
        let count = be32(&buffer, 8)?.min(MAX_FACES) as usize;
        let offsets = &mut buffer[..count * 4];
        file.read_exact_at(offsets, 12).ok()?;
        for (face, offset) in faces.iter_mut().zip(offsets.as_chunks::<4>().0) {
            *face = u32::from_be_bytes(*offset);
        }
        &faces[..count]
    } else {
        &faces[..1]
    };
    let mut tables = 0;
    for &face in faces {
        let face = u64::from(face);
        if file.read_exact_at(&mut buffer[..12], face).is_err() {
            continue;
        }
        let count = usize::from(u16::from_be_bytes([buffer[4], buffer[5]]));
        // Table records, a buffer at a time.
        let per_read = buffer.len() / 16;
        let mut record = 0;
        while record < count {
            let batch = per_read.min(count - record);
            let records = &mut buffer[..batch * 16];
            if file
                .read_exact_at(records, face + 12 + 16 * record as u64)
                .is_err()
            {
                break;
            }
            for entry in records.as_chunks::<16>().0 {
                if TABLES.iter().any(|tag| entry.starts_with(*tag)) {
                    let (Some(offset), Some(length)) = (be32(entry, 8), be32(entry, 12)) else {
                        continue;
                    };
                    if touch(&file, offset.into(), length.min(MAX_TABLE).into()) {
                        tables += 1;
                    }
                }
            }
            record += batch;
        }
    }
    Some(tables)
}

/// Read `length` bytes at `offset`, discarding them.
fn touch(file: &File, offset: u64, length: u64) -> bool {
    let mut buffer = [0; 16 * 1024];
    let mut done = 0;
    while done < length {
        let chunk = (length - done).min(buffer.len() as u64) as usize;
        if file
            .read_exact_at(&mut buffer[..chunk], offset + done)
            .is_err()
        {
            return false;
        }
        done += chunk as u64;
    }
    true
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A font file with one table directory per face, each listing `tags`.
    fn font(faces: usize, tags: &[&[u8; 4]]) -> Vec<u8> {
        let directory = 12 + 16 * tags.len();
        let header = if faces > 1 { 12 + 4 * faces } else { 0 };
        let mut bytes = Vec::new();
        if faces > 1 {
            bytes.extend_from_slice(b"ttcf\0\x01\0\0");
            bytes.extend_from_slice(&(faces as u32).to_be_bytes());
            for face in 0..faces {
                bytes.extend_from_slice(&((header + face * directory) as u32).to_be_bytes());
            }
        }
        let tables = header + faces * directory;
        for _ in 0..faces {
            bytes.extend_from_slice(b"\0\x01\0\0");
            bytes.extend_from_slice(&(tags.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&[0; 6]);
            for (index, tag) in tags.iter().enumerate() {
                bytes.extend_from_slice(*tag);
                bytes.extend_from_slice(&[0; 4]);
                bytes.extend_from_slice(&((tables + 8 * index) as u32).to_be_bytes());
                bytes.extend_from_slice(&8u32.to_be_bytes());
            }
        }
        bytes.extend(std::iter::repeat_n(0xAB, 8 * tags.len()));
        bytes
    }

    fn prefetch_bytes(bytes: &[u8]) -> Option<usize> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), bytes).unwrap();
        prefetch(file.path())
    }

    #[test]
    fn reads_the_tables_font_discovery_parses() {
        let tags: [&[u8; 4]; 5] = [b"cmap", b"name", b"OS/2", b"glyf", b"post"];
        assert_eq!(prefetch_bytes(&font(1, &tags)), Some(3));
        // Collections list a table directory per face.
        assert_eq!(prefetch_bytes(&font(3, &tags)), Some(9));
        // The bundled icon font is a real single-face font.
        let icons = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/material-icons.ttf");
        assert!(prefetch(&icons).is_some_and(|tables| tables >= 2));
    }

    #[test]
    fn tolerates_truncated_and_bogus_files() {
        let tags: [&[u8; 4]; 2] = [b"name", b"post"];
        let whole = font(2, &tags);
        for length in 0..whole.len() {
            assert!(prefetch_bytes(&whole[..length]).unwrap_or(0) <= 4);
        }
        assert_eq!(prefetch_bytes(b"not a font at all"), Some(0));
        assert_eq!(prefetch(Path::new("/nonexistent/font.ttf")), None);
    }

    #[test]
    fn finds_font_files_by_extension() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("a/b")).unwrap();
        for name in [
            "one.ttf",
            "a/two.OTF",
            "a/b/three.ttc",
            "a/readme.txt",
            "a/b/fonts.dir",
        ] {
            std::fs::write(root.path().join(name), b"").unwrap();
        }
        let mut files = Vec::new();
        collect_font_files(root.path(), &mut files);
        files.sort();
        let names: Vec<_> = files
            .iter()
            .map(|file| file.strip_prefix(root.path()).unwrap())
            .collect();
        assert_eq!(
            names,
            [
                Path::new("a/b/three.ttc"),
                Path::new("a/two.OTF"),
                Path::new("one.ttf")
            ]
        );
    }
}
