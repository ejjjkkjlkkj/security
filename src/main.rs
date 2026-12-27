use adm_security::{hash, ids, lab_probe, scan, signatures::SignatureDatabase, PRODUCT_NAME};
use std::{env, fs::File, net::IpAddr, path::Path};

fn main() {
    let mut args = env::args().skip(1);
    let command = args.next();
    let first = args.next();
    match (command.as_deref(), first) {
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
        (Some("probe"), Some(target)) => {
            let ports_arg = args.next();
            let auth_flag = args.next();
            let auth_ip = args.next();
            let parsed = target.parse::<IpAddr>();
            match (parsed, ports_arg, auth_flag.as_deref(), auth_ip) {
                (Ok(ip), Some(ports), Some("--authorize"), Some(authorized)) => {
                    let allow = authorized.parse::<IpAddr>();
                    let ports = ports.split(',').map(str::parse::<u16>).collect::<Result<Vec<_>, _>>();
                    match (allow, ports) {
                        (Ok(allow_ip), Ok(ports)) => match lab_probe::probe_authorized_tcp(ip, &ports, &[allow_ip]) {
                            Ok(results) => println!("{}", serde_json::to_string_pretty(&results).expect("serialize probe results")),
                            Err(error) => { eprintln!("Probe refused/failed: {error}"); std::process::exit(2); }
                        },
                        _ => { eprintln!("Invalid authorization IP or port list"); std::process::exit(2); }
                    }
                }
                _ => { eprintln!("Usage: adm-security probe <IP> <ports_csv> --authorize <same_IP>"); std::process::exit(2); }
            }
        }
        _ => {
            println!("{PRODUCT_NAME} — defensive security foundation");
            println!("Usage:");
            println!("  adm-security hash <file>");
            println!("  adm-security scan <file>");
            println!("  adm-security ids <events.json>");
            println!("  adm-security probe <IP> <ports_csv> --authorize <same_IP>");
            println!("Probe is a bounded TCP connect inventory: exact allowlist, max 32 ports, 250 ms timeout, no payloads.");
        }
    }
}
