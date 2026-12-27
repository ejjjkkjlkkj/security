use adm_security::{hash, PRODUCT_NAME};
use std::{env, path::Path};
fn main() {
    let mut args = env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("hash"), Some(path)) => match hash::sha256_file(Path::new(&path)) {
            Ok(digest) => println!("{digest}  {path}"),
            Err(error) => { eprintln!("ERROR: {error}"); std::process::exit(2); }
        },
        _ => {
            println!("{PRODUCT_NAME} — defensive security foundation");
            println!("Usage: adm-security hash <file>");
            println!("Default mode: read-only; no automatic deletion or network blocking.");
        }
    }
}
