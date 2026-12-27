use adm_security::{hash, scan, signatures::SignatureDatabase, PRODUCT_NAME};
use std::{env, path::Path};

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
        _ => {
            println!("{PRODUCT_NAME} — defensive security foundation");
            println!("Usage:");
            println!("  adm-security hash <file>");
            println!("  adm-security scan <file>");
            println!("Scan is read-only and uses only the built-in harmless test marker.");
            println!("No automatic deletion, quarantine, or network blocking is performed.");
        }
    }
}
