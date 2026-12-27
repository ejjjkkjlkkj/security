use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkEventKind {
    ConnectionAttempt { destination_port: u16 },
    AuthenticationFailure,
    DnsQuery { query: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub source: IpAddr,
    pub kind: NetworkEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertKind { PortSweepPattern, RepeatedAuthenticationFailures, SuspiciousDnsName }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdsAlert {
    pub source: IpAddr,
    pub kind: AlertKind,
    pub observed_count: usize,
    pub detail: String,
}

/// Correlates caller-supplied telemetry. It does not capture packets or block traffic.
pub fn analyze_window(events: &[NetworkEvent]) -> Vec<IdsAlert> {
    use std::collections::{HashMap, HashSet};
    let mut ports: HashMap<IpAddr, HashSet<u16>> = HashMap::new();
    let mut auth: HashMap<IpAddr, usize> = HashMap::new();
    let mut alerts = Vec::new();

    for event in events {
        match &event.kind {
            NetworkEventKind::ConnectionAttempt { destination_port } => {
                ports.entry(event.source).or_default().insert(*destination_port);
            }
            NetworkEventKind::AuthenticationFailure => {
                *auth.entry(event.source).or_default() += 1;
            }
            NetworkEventKind::DnsQuery { query } => {
                let q = query.to_ascii_lowercase();
                if q.ends_with(".invalid") || q.contains("malware-test") {
                    alerts.push(IdsAlert { source: event.source, kind: AlertKind::SuspiciousDnsName,
                        observed_count: 1, detail: "matches built-in test indicator".into() });
                }
            }
        }
    }

    for (source, seen) in ports {
        if seen.len() >= 10 {
            alerts.push(IdsAlert { source, kind: AlertKind::PortSweepPattern,
                observed_count: seen.len(), detail: "10 or more distinct destination ports in supplied event window".into() });
        }
    }
    for (source, count) in auth {
        if count >= 5 {
            alerts.push(IdsAlert { source, kind: AlertKind::RepeatedAuthenticationFailures,
                observed_count: count, detail: "5 or more authentication failures in supplied event window".into() });
        }
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_repeated_auth_failures() {
        let ip = IpAddr::from([192, 0, 2, 10]);
        let events = (0..5).map(|_| NetworkEvent { source: ip, kind: NetworkEventKind::AuthenticationFailure }).collect::<Vec<_>>();
        assert!(analyze_window(&events).iter().any(|a| a.kind == AlertKind::RepeatedAuthenticationFailures));
    }
}
