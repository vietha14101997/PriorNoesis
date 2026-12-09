//! Output-channel qualification for Memory delivery receipts (`MEMORY-06A-R2`).
//!
//! A successful write+flush to the operating system's null device delivers nothing, so it must not be
//! acknowledged as a qualifying Memory emission. On Unix the descriptor is classified by identity:
//! `fstat(fd)` must be a character device whose `st_rdev` equals `stat("/dev/null").st_rdev`. An originally
//! closed standard descriptor is reopened to `/dev/null` by the Rust runtime before `main`, so it is
//! classified the same way. Pipes, regular files and terminals are never classified as null. When
//! classification is unavailable (non-Unix target or a failing `fstat`/`stat`), callers keep the existing
//! write/flush semantics; this does not prove the channel delivers anywhere.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputSinkClass {
    /// Descriptor identity equals the OS null device: not a qualifying Memory emission channel.
    NullDevice,
    /// Descriptor is observed and is not the null device (pipe, file, terminal, other character device).
    NonNull,
    /// Classification not available on this platform or the observation failed.
    Unavailable,
}

impl OutputSinkClass {
    /// Whether a successful write+flush on this channel may authorize Memory receipts.
    pub fn qualifies_memory_emission(self) -> bool {
        !matches!(self, OutputSinkClass::NullDevice)
    }
}

#[cfg(unix)]
pub fn classify_fd(fd: i32) -> OutputSinkClass {
    // SAFETY: `fstat`/`stat` only write into the provided zeroed out-parameters; the path is a valid
    // NUL-terminated C string literal.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            return OutputSinkClass::Unavailable;
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
            return OutputSinkClass::NonNull;
        }
        let mut dn: libc::stat = std::mem::zeroed();
        if libc::stat(c"/dev/null".as_ptr(), &mut dn) != 0 || (dn.st_mode & libc::S_IFMT) != libc::S_IFCHR {
            return OutputSinkClass::Unavailable;
        }
        if st.st_rdev == dn.st_rdev {
            OutputSinkClass::NullDevice
        } else {
            OutputSinkClass::NonNull
        }
    }
}

#[cfg(not(unix))]
pub fn classify_fd(_fd: i32) -> OutputSinkClass {
    OutputSinkClass::Unavailable
}

/// Classify the process's standard output descriptor.
pub fn classify_stdout() -> OutputSinkClass {
    classify_fd(1)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn memory_06a_r2_null_device_pipe_file_classification() {
        let null = std::fs::OpenOptions::new().write(true).open("/dev/null").unwrap();
        assert_eq!(classify_fd(null.as_raw_fd()), OutputSinkClass::NullDevice);
        assert!(!OutputSinkClass::NullDevice.qualifies_memory_emission());
        let tmp = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(classify_fd(tmp.as_file().as_raw_fd()), OutputSinkClass::NonNull);
        let mut fds = [0i32; 2];
        // SAFETY: valid out-array of two descriptors.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert_eq!(classify_fd(fds[1]), OutputSinkClass::NonNull);
        // SAFETY: closing descriptors we own.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let zero = std::fs::OpenOptions::new().write(true).open("/dev/zero").unwrap();
        assert_eq!(classify_fd(zero.as_raw_fd()), OutputSinkClass::NonNull, "other char devices are not null");
        assert_eq!(classify_fd(987_654), OutputSinkClass::Unavailable, "closed/invalid fd is unavailable, not null");
        assert!(OutputSinkClass::Unavailable.qualifies_memory_emission());
        assert!(OutputSinkClass::NonNull.qualifies_memory_emission());
    }
}
