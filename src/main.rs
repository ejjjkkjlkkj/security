use adm_security::{hash, ids, scan, signatures::SignatureDatabase, PRODUCT_NAME};
use std::{env, fs::File, path::Path};

fn main() {
    let mut args = env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("hash"), Some(path)) => match hash::sha256_file(Path::new(&path)) {
            Ok(digest) => println!("{digest}  {path}"),
            Err(error) => { eprintln!("ERROR: {error}"); std::process::exit(2); }
        },
        (Some("scan"), Some(path)) => match scan::scan_file(Path::new(&path), &SignatureDatabase::built_in_test_database()) {
            Ok(finding) => {
                println!("{}", serde_json::to_string_pretty(&finding).expect("serialize finding"));
                if finding.verdict == "SIGNATURE_MATCH" { std::process::exit(10); }
            }
            Err(error) => { eprintln!("ERROR: {error}"); std::process::exit(2); }
        },
        (Some("ids"), Some(path)) => match File::open(&path) {
            Ok(file) => match serde_json::from_reader::<_, Vec<ids::NetworkEvent>>(file) {
                Ok(events) => {
                    let alerts = ids::analyze_window(&events);
                    println!("{}", serde_json::to_string_pretty(&alerts).expect("serialize alerts"));
                    if !alerts.is_empty() { std::process::exit(10); }
                }
                Err(error) => { eprintln!("Invalid event JSON: {error}"); std::process::exit(2); }
            },
            Err(error) => { eprintln!("ERROR: {error}"); std::process::exit(2); }
        },
        _ => {
            println!("{PRODUCT_NAME} — defensive security foundation");
            println!("Usage:");
            println!("  adm-security hash <file>");
            println!("  adm-security scan <file>");
            println!("  adm-security ids <events.json>");
            println!("Scan is read-only and uses a harmless built-in test marker.");
            println!("IDS analyzes imported JSON telemetry; it does not capture or block traffic.");
        }
    }
}
