use crate::StorageError;
use fd_lock::RwLock;
use std::fs::{File, OpenOptions};
use std::path::Path;

/// Cross-platform advisory file lock using `fd-lock` (replaces Unix-only `fcntl.flock`).
pub struct AdvisoryFileLock {
    lock: RwLock<File>,
}

impl AdvisoryFileLock {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            jev_core::paths::ensure_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        Ok(Self {
            lock: RwLock::new(file),
        })
    }

    pub fn write_lock(&mut self) -> Result<fd_lock::RwLockWriteGuard<'_, File>, StorageError> {
        Ok(self.lock.write()?)
    }

    pub fn try_write_lock(&mut self) -> Result<fd_lock::RwLockWriteGuard<'_, File>, StorageError> {
        Ok(self.lock.try_write()?)
    }
}
