use adm_security::{database::SecurityDatabase, directory_scan, hash, ids, lab_probe, scan, signatures::SignatureDatabase, PRODUCT_NAME};
use std::{env, fs::File, net::IpAddr, path::Path};

fn print_json<T: serde::Serialize>(value: &T) {
    println!("{}", serde_json::to_string_pretty(value).expect("serialize output"));
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("ERROR: {message}");
    std::process::exit(2);
}

fn open_database() -> SecurityDatabase {
    SecurityDatabase::open_default().unwrap_or_else(|error| fail(format!("database unavailable: {error}")))
}

fn main() {
    let mut args = env::args().skip(1);
    let command = args.next();
    let first = args.next();
    let database = SignatureDatabase::built_in_test_database();

    match (command.as_deref(), first) {
        (Some("hash"), Some(path)) => match hash::sha256_file(Path::new(&path)) {
            Ok(digest) => println!("{digest}  {path}"),
            Err(error) => fail(error),
        },
        (Some("scan"), Some(path)) => match scan::scan_file(Path::new(&path), &database) {
            Ok(finding) => {
                let matched = !finding.matched_signatures.is_empty();
                let mut db = open_database();
                let stored = db.record_file_scan(&finding).unwrap_or_else(|error| fail(format!("scan result not persisted: {error}")));
                print_json(&serde_json::json!({"finding": finding, "database_scan_id": stored.scan_id, "persisted": true}));
                if matched { std::process::exit(10); }
            }
            Err(error) => fail(error),
        },
        (Some("scan-dir"), Some(path)) => match directory_scan::scan_directory(
            Path::new(&path), &database, directory_scan::ScanLimits::default()
        ) {
            Ok(report) => {
                let matched = !report.findings.is_empty();
                let mut db = open_database();
                let stored = db.record_directory_scan(&report).unwrap_or_else(|error| fail(format!("scan result not persisted: {error}")));
                print_json(&serde_json::json!({"report": report, "database_scan_id": stored.scan_id, "persisted": true}));
                if matched { std::process::exit(10); }
            }
            Err(error) => fail(error),
        },
        (Some("db"), Some(action)) if action == "status" || action == "integrity" => {
            let db = open_database();
            if action == "status" {
                let status = db.status().unwrap_or_else(|error| fail(error));
                print_json(&status);
                if status.integrity != "ok" { std::process::exit(3); }
            } else {
                let result = db.verify_integrity().unwrap_or_else(|error| fail(error));
                println!("{result}");
                if result != "ok" { std::process::exit(3); }
            }
        }
        (Some("ids"), Some(path)) => match File::open(&path) {
            Ok(file) => match serde_json::from_reader::<_, Vec<ids::NetworkEvent>>(file) {
                Ok(events) => {
                    let alerts = ids::analyze_window(&events);
                    let detected = !alerts.is_empty();
                    print_json(&alerts);
                    if detected { std::process::exit(10); }
                }
                Err(error) => fail(format!("invalid event JSON: {error}")),
            },
            Err(error) => fail(error),
        },
        (Some("probe"), Some(target)) => {
            let ports_arg = args.next();
            let auth_flag = args.next();
            let auth_ip = args.next();
            match (target.parse::<IpAddr>(), ports_arg, auth_flag.as_deref(), auth_ip) {
                (Ok(ip), Some(ports), Some("--authorize"), Some(authorized)) => {
                    let allow = authorized.parse::<IpAddr>();
                    let ports = ports.split(',').map(str::parse::<u16>).collect::<Result<Vec<_>, _>>();
                    match (allow, ports) {
                        (Ok(allow_ip), Ok(ports)) => match lab_probe::probe_authorized_tcp(ip, &ports, &[allow_ip]) {
                            Ok(results) => print_json(&results),
                            Err(error) => fail(error),
                        },
                        _ => fail("invalid authorization IP or port list"),
                    }
                }
                _ => fail("usage: adm-security probe <IP> <ports_csv> --authorize <same_IP>"),
            }
        }
        _ => {
            println!("{PRODUCT_NAME} — defensive endpoint and network security");
            println!("Usage:");
            println!("  adm-security hash <file>");
            println!("  adm-security scan <file>       (results persisted in SQLite)");
            println!("  adm-security scan-dir <directory> (results persisted in SQLite)");
            println!("  adm-security db status");
            println!("  adm-security db integrity");
            println!("  adm-security ids <events.json>");
            println!("  adm-security probe <IP> <ports_csv> --authorize <same_IP>");
            println!("Database: ADM_SECURITY_DB overrides the per-user SQLite database path.");
            println!("NOTICE: built-in signatures are test-only; no real-time protection is included yet.");
        }
    }
}
