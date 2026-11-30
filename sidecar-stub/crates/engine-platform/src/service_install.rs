use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

pub(crate) fn lock_installation(product: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(product.join(".service-install.lock"))?;
    lock.try_lock().map_err(io::Error::from)?;
    Ok(lock)
}

struct Replacement {
    target: PathBuf,
    staged: PathBuf,
    backup: PathBuf,
    saved: bool,
    installed: bool,
}

pub(crate) struct StagedFiles {
    directory: PathBuf,
    files: Vec<Replacement>,
    remove_backups: bool,
}

impl StagedFiles {
    pub(crate) fn new(product: &Path) -> io::Result<Self> {
        // Use a new directory each time so a failed rollback's files are kept.
        let mut token = [0; 8];
        getrandom::getrandom(&mut token).map_err(|error| io::Error::other(error.to_string()))?;
        let directory = product.join(format!(
            ".service-install-{:016x}",
            u64::from_ne_bytes(token)
        ));
        fs::create_dir(&directory)?;
        Ok(Self {
            directory,
            files: Vec::new(),
            remove_backups: false,
        })
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn stage(&mut self, target: PathBuf) -> PathBuf {
        let filename = target.file_name().expect("installation file");
        let mut staged_name = std::ffi::OsString::from("new-");
        staged_name.push(filename);
        let staged = self.directory.join(staged_name);
        let mut backup_name = std::ffi::OsString::from("old-");
        backup_name.push(filename);
        let backup = self.directory.join(backup_name);
        self.files.push(Replacement {
            target,
            staged: staged.clone(),
            backup,
            saved: false,
            installed: false,
        });
        staged
    }

    pub(crate) fn replace(&mut self) -> io::Result<()> {
        for file in &mut self.files {
            match fs::symlink_metadata(&file.target) {
                Ok(metadata) if metadata.is_file() => {
                    fs::rename(&file.target, &file.backup)?;
                    file.saved = true;
                }
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "无效安装目标 {}",
                        file.target.display()
                    )))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            fs::rename(&file.staged, &file.target)?;
            file.installed = true;
        }
        Ok(())
    }

    pub(crate) fn rollback(&mut self) -> io::Result<()> {
        let mut failure = None;
        for file in self.files.iter_mut().rev() {
            let restored = if file.saved {
                fs::rename(&file.backup, &file.target)
            } else if file.installed {
                fs::remove_file(&file.target)
            } else {
                continue;
            };
            match restored {
                Ok(()) => {
                    file.saved = false;
                    file.installed = false;
                }
                Err(error) => {
                    failure.get_or_insert_with(|| {
                        io::Error::other(format!("无法恢复 {}：{error}", file.target.display()))
                    });
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub(crate) fn commit(mut self) {
        self.remove_backups = true;
    }
}

impl Drop for StagedFiles {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = fs::remove_file(&file.staged);
            if self.remove_backups {
                let _ = fs::remove_file(&file.backup);
            }
        }
        let _ = fs::remove_dir(&self.directory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_old_files_and_removes_new_files_after_partial_replacement() {
        let mut root = StagedFiles::new(&std::env::temp_dir()).unwrap();
        let old = root.stage(root.directory().join("existing"));
        let added = root.stage(root.directory().join("added"));
        let missing = root.stage(root.directory().join("missing"));
        fs::write(&old, b"original").unwrap();
        fs::write(&missing, b"second original").unwrap();

        let mut update = StagedFiles::new(root.directory()).unwrap();
        fs::write(update.stage(old.clone()), b"upgrade").unwrap();
        fs::write(update.stage(added.clone()), b"new file").unwrap();
        update.stage(missing.clone());
        assert!(update.replace().is_err());
        update.rollback().unwrap();

        assert_eq!(fs::read(old).unwrap(), b"original");
        assert_eq!(fs::read(missing).unwrap(), b"second original");
        assert!(!added.exists());

        let updated = root.stage(root.directory().join("updated"));
        let mut replacement = StagedFiles::new(root.directory()).unwrap();
        fs::write(replacement.stage(updated.clone()), b"upgrade").unwrap();
        replacement.replace().unwrap();
        replacement.commit();
        assert_eq!(fs::read(updated).unwrap(), b"upgrade");
    }
}
