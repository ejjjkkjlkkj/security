use crate::{hash, signatures::SignatureDatabase};
use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileFinding {
    pub path: String,
    pub sha256: String,
    pub matched_signatures: Vec<String>,
    pub verdict: String,
}

pub fn scan_file(path: &Path, database: &SignatureDatabase) -> io::Result<FileFinding> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "target is not a regular file"));
    }
    const MAX_SCAN_SIZE: u64 = 64 * 1024 * 1024;
    if metadata.len() > MAX_SCAN_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file exceeds 64 MiB scan limit"));
    }
    let bytes = fs::read(path)?;
    let matches = database.find_matches(&bytes);
    let digest = hash::sha256_file(path)?;
    Ok(FileFinding {
        path: path.display().to_string(),
        sha256: digest,
        verdict: if matches.is_empty() { "NO_MATCH".to_string() } else { "SIGNATURE_MATCH".to_string() },
        matched_signatures: matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn scans_a_test_file_without_modifying_it() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE").unwrap();
        let before = fs::read(f.path()).unwrap();
        let finding = scan_file(f.path(), &SignatureDatabase::built_in_test_database()).unwrap();
        assert_eq!(finding.verdict, "SIGNATURE_MATCH");
        assert_eq!(fs::read(f.path()).unwrap(), before);
    }
}
