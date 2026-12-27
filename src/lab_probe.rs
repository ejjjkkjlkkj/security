use crate::scope::is_authorized;
use serde::{Deserialize, Serialize};
use std::{io, net::{IpAddr, SocketAddr, TcpStream}, time::Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub state: PortState,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PortState { Open, ClosedOrFiltered }

/// Bounded TCP connect inventory for an exact, explicitly authorized IP.
/// Maximum 32 ports, sequential probes, 250 ms timeout; no payloads or exploits.
pub fn probe_authorized_tcp(
    target: IpAddr,
    ports: &[u16],
    authorized_targets: &[IpAddr],
) -> io::Result<Vec<PortResult>> {
    if !is_authorized(target, authorized_targets) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "target IP is not explicitly authorized"));
    }
    if ports.is_empty() || ports.len() > 32 || ports.iter().any(|p| *p == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "provide 1 to 32 valid TCP ports"));
    }
    let mut results = Vec::new();
    for port in ports {
        let address = SocketAddr::new(target, *port);
        let state = match TcpStream::connect_timeout(&address, Duration::from_millis(250)) {
            Ok(stream) => { drop(stream); PortState::Open }
            Err(_) => PortState::ClosedOrFiltered,
        };
        results.push(PortResult { port: *port, state });
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_any_target_not_in_exact_allowlist() {
        let target = IpAddr::from([203, 0, 113, 9]);
        let allow = [IpAddr::from([127, 0, 0, 1])];
        let result = probe_authorized_tcp(target, &[80], &allow);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
    #[test]
    fn rejects_unbounded_port_lists() {
        let target = IpAddr::from([127, 0, 0, 1]);
        let allow = [target];
        let ports = (1..=33).collect::<Vec<u16>>();
        assert_eq!(probe_authorized_tcp(target, &ports, &allow).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
