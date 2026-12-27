use crate::{scan::{scan_file, FileFinding}, signatures::SignatureDatabase};
use serde::{Deserialize, Serialize};
use std::{fs, io, path::{Path, PathBuf}};

pub const DEFAULT_MAX_FILES: usize = 10_000;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub files_skipped: usize,
    pub errors: Vec<String>,
    pub findings: Vec<FileFinding>,
    pub limit_reached: bool,
}
#[derive(Debug, Clone, Copy)]
pub struct ScanLimits { pub max_files: usize, pub max_total_bytes: u64 }
impl Default for ScanLimits {
    fn default() -> Self { Self { max_files: DEFAULT_MAX_FILES, max_total_bytes: DEFAULT_MAX_TOTAL_BYTES } }
}

/// Bounded, read-only recursive scan. Symbolic links are never followed.
pub fn scan_directory(root: &Path, database: &SignatureDatabase, limits: ScanLimits) -> io::Result<DirectoryScanReport> {
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "root must be a real directory, not a symlink"));
    }
    let mut report = DirectoryScanReport { root: root.display().to_string(), files_scanned: 0, bytes_scanned: 0, files_skipped: 0, errors: Vec::new(), findings: Vec::new(), limit_reached: false };
    let mut pending = vec![PathBuf::from(root)];
    while let Some(directory) = pending.pop() {
        let entries = match fs::read_dir(&directory) { Ok(v) => v, Err(e) => { report.errors.push(format!("{}: {e}", directory.display())); continue; } };
        for entry in entries {
            let entry = match entry { Ok(v) => v, Err(e) => { report.errors.push(format!("{}: {e}", directory.display())); continue; } };
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) { Ok(v) => v, Err(e) => { report.errors.push(format!("{}: {e}", path.display())); continue; } };
            let kind = metadata.file_type();
            if kind.is_symlink() { report.files_skipped += 1; continue; }
            if kind.is_dir() { pending.push(path); continue; }
            if !kind.is_file() { report.files_skipped += 1; continue; }
            if report.files_scanned >= limits.max_files || metadata.len() > MAX_SINGLE_FILE_BYTES || report.bytes_scanned.saturating_add(metadata.len()) > limits.max_total_bytes {
                report.files_skipped += 1; report.limit_reached = true; continue;
            }
            match scan_file(&path, database) {
                Ok(finding) => { report.bytes_scanned = report.bytes_scanned.saturating_add(metadata.len()); report.files_scanned += 1; if !finding.matched_signatures.is_empty() { report.findings.push(finding); } }
                Err(e) => report.errors.push(format!("{}: {e}", path.display())),
            }
            if report.files_scanned >= limits.max_files || report.bytes_scanned >= limits.max_total_bytes { report.limit_reached = true; }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};
    #[test]
    fn recursively_detects_without_modifying_files() {
        let root = tempfile::tempdir().unwrap(); let nested = root.path().join("nested"); fs::create_dir(&nested).unwrap();
        let target = nested.join("sample.bin"); let mut file = fs::File::create(&target).unwrap();
        file.write_all(b"harmless EICAR-STANDARD-ANTIVIRUS-TEST-FILE marker").unwrap(); drop(file);
        let before = fs::read(&target).unwrap();
        let report = scan_directory(root.path(), &SignatureDatabase::built_in_test_database(), ScanLimits::default()).unwrap();
        assert_eq!(report.files_scanned, 1); assert_eq!(report.findings.len(), 1); assert_eq!(fs::read(&target).unwrap(), before);
    }
    #[test]
    fn enforces_file_count_limit() {
        let root = tempfile::tempdir().unwrap(); fs::write(root.path().join("one"), b"one").unwrap(); fs::write(root.path().join("two"), b"two").unwrap();
        let report = scan_directory(root.path(), &SignatureDatabase::built_in_test_database(), ScanLimits { max_files: 1, max_total_bytes: 1024 }).unwrap();
        assert_eq!(report.files_scanned, 1); assert!(report.limit_reached);
    }
    #[cfg(unix)]
    #[test]
    fn does_not_follow_symbolic_links() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap(); let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("marker"), b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE").unwrap();
        symlink(outside.path(), root.path().join("linked")).unwrap();
        let report = scan_directory(root.path(), &SignatureDatabase::built_in_test_database(), ScanLimits::default()).unwrap();
        assert_eq!(report.files_scanned, 0); assert!(report.findings.is_empty());
    }
}
