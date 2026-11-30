//! Non-blocking bounded diagnostics, rotated independently of the live replay ring.
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{sync_channel, SyncSender},
        Arc,
    },
};
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const HISTORY_FILES: usize = 3;
const TAIL_BYTES: u64 = 256 * 1024;
const TAIL_LINES: usize = 200;

fn journal_path(directory: &Path, name: &str, index: usize) -> PathBuf {
    if index == 0 {
        directory.join(format!("{name}.jsonl"))
    } else {
        directory.join(format!("{name}.{index}.jsonl"))
    }
}
pub struct Journal {
    sender: SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
}
impl Journal {
    pub fn new(directory: PathBuf, name: &str) -> std::io::Result<Self> {
        if !matches!(name, "engine" | "desktop") {
            return Err(std::io::Error::other("invalid journal name"));
        }
        crate::managed::private_dir(&directory)?;
        let (tx, rx) = sync_channel::<Vec<u8>>(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let failures = dropped.clone();
        let name = name.to_owned();
        std::thread::Builder::new()
            .name("diagnostic-writer".into())
            .spawn(move || {
                while let Ok(mut bytes) = rx.recv() {
                    bytes.push(b'\n');
                    let path = journal_path(&directory, &name, 0);
                    let result = (|| -> std::io::Result<()> {
                        if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) + bytes.len() as u64
                            > MAX_BYTES
                        {
                            for n in (1..=HISTORY_FILES).rev() {
                                let source = journal_path(&directory, &name, n - 1);
                                let target = journal_path(&directory, &name, n);
                                if target.exists() {
                                    fs::remove_file(&target)?;
                                }
                                if source.exists() {
                                    fs::rename(source, target)?;
                                }
                            }
                        }
                        let mut options = OpenOptions::new();
                        options.create(true).append(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            options.mode(0o600);
                        }
                        options.open(path)?.write_all(&bytes)
                    })();
                    if result.is_err() {
                        failures.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })?;
        Ok(Self {
            sender: tx,
            dropped,
        })
    }
    pub fn append(&self, value: serde_json::Value) {
        let Ok(bytes) = serde_json::to_vec(&value) else {
            return;
        };
        if bytes.len() > 32768 || self.sender.try_send(bytes).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
pub fn tail(directory: &Path, name: &str) -> String {
    if !matches!(name, "engine" | "desktop") {
        return String::new();
    }
    let mut remaining = TAIL_BYTES;
    let mut lines = Vec::new();
    for index in 0..=HISTORY_FILES {
        let Ok(mut file) = fs::File::open(journal_path(directory, name, index)) else { continue };
        let Ok(metadata) = file.metadata() else { continue };
        let length = metadata.len();
        let start = length.saturating_sub(remaining);
        let Ok(_) = file.seek(SeekFrom::Start(start)) else { continue };
        let mut bytes = Vec::new();
        if file.take(length - start).read_to_end(&mut bytes).is_err() {
            continue;
        }
        remaining -= bytes.len() as u64;
        let mut records = bytes.split_inclusive(|byte| *byte == b'\n');
        if start > 0 {
            records.next();
        }
        lines.extend(
            records.rev()
                .filter_map(|line| line.strip_suffix(b"\n"))
                .take(TAIL_LINES - lines.len())
                .map(|line| String::from_utf8_lossy(line).into_owned()),
        );
        if remaining == 0 || lines.len() == TAIL_LINES {
            break;
        }
    }
    lines.reverse();
    lines.join("\n")
}
