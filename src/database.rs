use crate::{directory_scan::DirectoryScanReport, scan::FileFinding};
use rusqlite::{params, Connection, Transaction};
use std::{env, fs, io, path::{Path, PathBuf}, time::Duration};

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, serde::Serialize)]
pub struct DatabaseStatus {
    pub path: String,
    pub schema_version: i64,
    pub scan_runs: i64,
    pub scanned_files: i64,
    pub detections: i64,
    pub integrity: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StoredScan {
    pub scan_id: i64,
    pub stored_files: usize,
}

/// Returns the durable per-user database path. ADM_SECURITY_DB overrides the default.
pub fn default_database_path() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("ADM_SECURITY_DB") {
        if !path.is_empty() { return Ok(PathBuf::from(path)); }
    }
    #[cfg(windows)]
    let base = env::var_os("LOCALAPPDATA").map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LOCALAPPDATA is not defined"))?;
    #[cfg(not(windows))]
    let base = env::var_os("XDG_DATA_HOME").map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "neither XDG_DATA_HOME nor HOME is defined"))?;
    Ok(base.join("ADM Security").join("data").join("security.db"))
}

pub struct SecurityDatabase { connection: Connection, path: PathBuf }

impl SecurityDatabase {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        }
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let current: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if current > SCHEMA_VERSION {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if current < 1 {
            connection.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY,
                    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    scan_type TEXT NOT NULL CHECK(scan_type IN ('file','directory')),
                    target TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL CHECK(files_scanned >= 0),
                    bytes_scanned INTEGER NOT NULL CHECK(bytes_scanned >= 0),
                    files_skipped INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0,
                    limit_reached INTEGER NOT NULL DEFAULT 0 CHECK(limit_reached IN (0,1))
                 );
                 CREATE TABLE scan_files (
                    id INTEGER PRIMARY KEY,
                    scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                    path TEXT NOT NULL,
                    sha256 TEXT NOT NULL CHECK(length(sha256)=64),
                    verdict TEXT NOT NULL,
                    signature_ids_json TEXT NOT NULL,
                    UNIQUE(scan_id,path)
                 );
                 CREATE INDEX idx_scan_files_sha256 ON scan_files(sha256);
                 CREATE INDEX idx_scan_files_verdict ON scan_files(verdict);
                 CREATE TABLE audit_events (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT 'local-user',
                    details_json TEXT NOT NULL
                 );
                 PRAGMA user_version=1;
                 COMMIT;"
            )?;
        }
        Ok(Self { connection, path: path.to_path_buf() })
    }

    pub fn open_default() -> rusqlite::Result<Self> {
        let path = default_database_path().map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        Self::open(&path)
    }

    pub fn record_file_scan(&mut self, finding: &FileFinding) -> rusqlite::Result<StoredScan> {
        let tx = self.connection.transaction()?;
        let file_size = fs::metadata(&finding.path).map(|metadata| metadata.len()).unwrap_or(0);\n        let scan_id = insert_run(&tx, "file", &finding.path, 1, file_size, 0, 0, false)?;
        insert_finding(&tx, scan_id, finding)?;
        tx.commit()?;
        Ok(StoredScan { scan_id, stored_files: 1 })
    }

    pub fn record_directory_scan(&mut self, report: &DirectoryScanReport) -> rusqlite::Result<StoredScan> {
        let tx = self.connection.transaction()?;
        let scan_id = insert_run(&tx, "directory", &report.root, report.files_scanned,
            report.bytes_scanned, report.files_skipped, report.errors.len(), report.limit_reached)?;
        for finding in &report.findings { insert_finding(&tx, scan_id, finding)?; }
        tx.commit()?;
        Ok(StoredScan { scan_id, stored_files: report.findings.len() })
    }

    pub fn status(&self) -> rusqlite::Result<DatabaseStatus> {
        let schema_version = self.connection.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let scan_runs = self.connection.query_row("SELECT count(*) FROM scan_runs", [], |r| r.get(0))?;
        let scanned_files = self.connection.query_row("SELECT coalesce(sum(files_scanned),0) FROM scan_runs", [], |r| r.get(0))?;
        let detections = self.connection.query_row("SELECT count(*) FROM scan_files WHERE verdict <> 'NO_MATCH'", [], |r| r.get(0))?;
        let integrity: String = self.connection.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        Ok(DatabaseStatus { path: self.path.display().to_string(), schema_version, scan_runs, scanned_files, detections, integrity })
    }

    pub fn verify_integrity(&self) -> rusqlite::Result<String> {
        self.connection.query_row("PRAGMA integrity_check", [], |r| r.get(0))
    }
}

fn insert_run(tx: &Transaction<'_>, scan_type: &str, target: &str, files: usize,
    bytes: u64, skipped: usize, errors: usize, limit: bool) -> rusqlite::Result<i64> {
    tx.execute("INSERT INTO scan_runs(scan_type,target,files_scanned,bytes_scanned,files_skipped,errors_count,limit_reached)
        VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![scan_type,target,files as i64,bytes as i64,skipped as i64,errors as i64,limit])?;
    Ok(tx.last_insert_rowid())
}

fn insert_finding(tx: &Transaction<'_>, scan_id: i64, finding: &FileFinding) -> rusqlite::Result<()> {
    tx.execute("INSERT INTO scan_files(scan_id,path,sha256,verdict,signature_ids_json) VALUES(?1,?2,?3,?4,?5)",
        params![scan_id,finding.path,finding.sha256,finding.verdict,
            serde_json::to_string(&finding.matched_signatures).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creates_versioned_database_and_persists_scan_results() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("state/security.db");
        let finding = FileFinding { path: "fixture.bin".into(), sha256: "a".repeat(64),
            matched_signatures: vec!["TEST-EICAR".into()], verdict: "SIGNATURE_MATCH".into() };
        {
            let mut db = SecurityDatabase::open(&path).unwrap();
            let stored = db.record_file_scan(&finding).unwrap();
            assert_eq!(stored.stored_files, 1);
            let status = db.status().unwrap();
            assert_eq!(status.schema_version, 1);
            assert_eq!(status.scan_runs, 1);
            assert_eq!(status.scanned_files, 1);
            assert_eq!(status.detections, 1);
            assert_eq!(status.integrity, "ok");
        }
        let reopened = SecurityDatabase::open(&path).unwrap();
        assert_eq!(reopened.status().unwrap().scan_runs, 1);
        assert_eq!(reopened.verify_integrity().unwrap(), "ok");
    }

    #[test]
    fn refuses_a_database_from_a_newer_schema() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("future.db");
        let connection = Connection::open(&path).unwrap();
        connection.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        drop(connection);
        assert!(SecurityDatabase::open(&path).is_err());
    }
}
