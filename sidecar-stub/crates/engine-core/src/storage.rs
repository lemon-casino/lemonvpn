//! Replace a state file only after its complete replacement has been written.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write(path, bytes, true)
}

#[derive(Clone, Copy)]
pub(crate) enum FileTransaction {
    Memberships,
    Geodata,
    NodeDeletion,
}

#[derive(Clone, Copy)]
pub(crate) struct FileChange<'a> {
    pub name: &'a str,
    pub original: Option<&'a [u8]>,
    pub replacement: &'a [u8],
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryEntry {
    name: String,
    existed: bool,
    replacement: String,
}

impl FileTransaction {
    fn directory(self, root: &Path) -> PathBuf {
        root.join(match self {
            Self::Memberships => ".membership-transaction",
            Self::Geodata => ".geodata-transaction",
            Self::NodeDeletion => ".node-deletion-transaction",
        })
    }

    fn valid(self, name: &str) -> bool {
        match self {
            Self::Memberships => crate::config::source_name_valid(name),
            Self::Geodata => matches!(name, "geoip.dat" | "geosite.dat"),
            Self::NodeDeletion => {
                name == crate::providers::STORE_FILE
                    || name == crate::config::routing_handoff::STORE_FILE
                    || name == crate::geodata_updates::SETTINGS_FILE
                    || crate::config::source_name_valid(name)
            }
        }
    }

    pub(crate) fn require_complete(self, root: &Path) -> io::Result<()> {
        if self.directory(root).join("pending.json").try_exists()? {
            return Err(io::Error::other("请先恢复上一次未完成的文件事务"));
        }
        Ok(())
    }

    pub(crate) fn commit(self, root: &Path, changes: &[FileChange<'_>]) -> Result<(), String> {
        self.begin(root, changes)
            .map_err(|error| error.to_string())?;
        let result = (|| {
            for change in changes {
                let path = root.join(change.name);
                let current = match fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error),
                };
                if current.as_deref() != change.original {
                    return Err(io::Error::other(format!(
                        "文件 {} 已被外部修改",
                        change.name
                    )));
                }
                write_atomic(&path, change.replacement)?;
            }
            self.finish(root, changes.len())
        })();
        result.map_err(|error| match self.recover(root) {
            Ok(()) => error.to_string(),
            Err(rollback) => format!("{error}；文件事务恢复失败：{rollback}"),
        })
    }

    pub(crate) fn begin(self, root: &Path, changes: &[FileChange<'_>]) -> io::Result<()> {
        self.require_complete(root)?;
        let directory = self.directory(root);
        let journal = directory.join("pending.json");
        fs::create_dir_all(&directory)?;
        let mut entries = Vec::new();
        for (index, change) in changes.iter().enumerate() {
            if !self.valid(change.name) {
                return Err(io::Error::other("文件事务路径无效"));
            }
            if let Some(bytes) = change.original {
                write_atomic(&directory.join(index.to_string()), bytes)?;
            }
            entries.push(RecoveryEntry {
                name: change.name.to_owned(),
                existed: change.original.is_some(),
                replacement: crate::sha256::hex(change.replacement),
            });
        }
        write_atomic(&journal, &serde_json::to_vec(&entries)?)
    }

    pub(crate) fn finish(self, root: &Path, count: usize) -> io::Result<()> {
        let directory = self.directory(root);
        fs::remove_file(directory.join("pending.json"))?;
        for index in 0..count {
            let _ = fs::remove_file(directory.join(index.to_string()));
        }
        let _ = fs::remove_dir(directory);
        Ok(())
    }

    pub(crate) fn recover(self, root: &Path) -> io::Result<()> {
        let directory = self.directory(root);
        let bytes = match fs::read(directory.join("pending.json")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let entries: Vec<RecoveryEntry> = serde_json::from_slice(&bytes)?;
        if entries.iter().any(|entry| !self.valid(&entry.name)) {
            return Err(io::Error::other("文件事务日志路径无效"));
        }
        for (index, entry) in entries.iter().enumerate() {
            let path = root.join(&entry.name);
            // Keep files from before the interrupted write and edits from outside the engine.
            match fs::read(&path) {
                Ok(bytes) if crate::sha256::hex(&bytes) == entry.replacement => {}
                Ok(_) => continue,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
            if entry.existed {
                write_atomic(&path, &fs::read(directory.join(index.to_string()))?)?;
            } else if let Err(error) = fs::remove_file(path) {
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error);
                }
            }
        }
        self.finish(root, entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::{fs, FileChange, FileTransaction};

    #[test]
    fn regression_recovers_partial_file_transaction_and_retains_external_change() {
        let id = super::NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("lemonvpn-recovery-{}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let geoip = root.join("geoip.dat");
        let geosite = root.join("geosite.dat");
        fs::write(&geoip, b"old ip").unwrap();
        fs::write(&geosite, b"old site").unwrap();
        let transaction = FileTransaction::Geodata;
        transaction
            .begin(
                &root,
                &[
                    FileChange {
                        name: "geoip.dat",
                        original: Some(b"old ip"),
                        replacement: b"new ip",
                    },
                    FileChange {
                        name: "geosite.dat",
                        original: Some(b"old site"),
                        replacement: b"new site",
                    },
                ],
            )
            .unwrap();
        fs::write(&geoip, b"new ip").unwrap();
        fs::write(&geosite, b"external edit").unwrap();

        transaction.recover(&root).unwrap();
        assert_eq!(fs::read(&geoip).unwrap(), b"old ip");
        assert_eq!(fs::read(&geosite).unwrap(), b"external edit");
        assert!(!transaction.directory(&root).exists());
        fs::remove_file(geoip).unwrap();
        fs::remove_file(geosite).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
pub(crate) fn create_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write(path, bytes, false)
}
fn write(path: &Path, bytes: &[u8], replace: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("状态文件缺少父目录"))?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("无效状态文件名"))?
        .to_string_lossy();
    let temporary = parent.join(format!(
        ".{name}.{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        if replace {
            fs::rename(&temporary, path)
        } else {
            fs::hard_link(&temporary, path)?;
            let _ = fs::remove_file(&temporary);
            Ok(())
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
