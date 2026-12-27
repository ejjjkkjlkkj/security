use std::net::IpAddr;
/// Exact-IP allowlist validation. This module performs no network activity.
pub fn is_authorized(target: IpAddr, authorized_targets: &[IpAddr]) -> bool {
    authorized_targets.contains(&target)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_targets_outside_explicit_scope() {
        let allowed = [IpAddr::from([127, 0, 0, 1])];
        assert!(is_authorized(IpAddr::from([127, 0, 0, 1]), &allowed));
        assert!(!is_authorized(IpAddr::from([8, 8, 8, 8]), &allowed));
    }
}
