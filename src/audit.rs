use serde::Serialize;
use std::{fs::OpenOptions, io::{self, Write}, path::Path};

/// Appends structured JSON Lines records. The caller supplies the event; this module
/// never records secrets or process memory.
pub fn append_jsonl<T: Serialize>(path: &Path, event: &T) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    serde_json::to_writer(&mut file, event).map_err(io::Error::other)?;
    file.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn appends_a_parseable_record() {
        let f = tempfile::NamedTempFile::new().unwrap();
        append_jsonl(f.path(), &serde_json::json!({"event":"test","result":"PASS"})).unwrap();
        let text = std::fs::read_to_string(f.path()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(parsed["result"], "PASS");
    }
}
