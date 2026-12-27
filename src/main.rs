use adm_security::{directory_scan, hash, ids, lab_probe, scan, signatures::SignatureDatabase, PRODUCT_NAME};
use std::{env, fs::File, net::IpAddr, path::Path};

fn print_json<T: serde::Serialize>(value: &T) {
    println!("{}", serde_json::to_string_pretty(value).expect("serialize output"));
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("ERROR: {message}");
    std::process::exit(2);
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
                print_json(&finding);
                if matched { std::process::exit(10); }
            }
            Err(error) => fail(error),
        },
        (Some("scan-dir"), Some(path)) => match directory_scan::scan_directory(
            Path::new(&path), &database, directory_scan::ScanLimits::default()
        ) {
            Ok(report) => {
                let matched = !report.findings.is_empty();
                print_json(&report);
                if matched { std::process::exit(10); }
            }
            Err(error) => fail(error),
        },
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
            println!("{PRODUCT_NAME} — defensive security foundation");
            println!("Usage:");
            println!("  adm-security hash <file>");
            println!("  adm-security scan <file>");
            println!("  adm-security scan-dir <directory>");
            println!("  adm-security ids <events.json>");
            println!("  adm-security probe <IP> <ports_csv> --authorize <same_IP>");
            println!("Directory scan: read-only, no symlink traversal, 10,000 files / 1 GiB total / 64 MiB per file.");
            println!("The built-in signature is a harmless test marker, not a production malware database.");
        }
    }
}
