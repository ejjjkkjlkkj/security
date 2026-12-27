use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict { Unknown, Suspicious, ConfirmedMalware }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Remediation { NoAction, Alert, Isolate, Delete }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationRequest {
    pub verdict: Verdict, pub confidence_percent: u8,
    pub protected_system_path: bool, pub operator_approved: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationPlan { pub action: Remediation, pub reason: &'static str }
pub fn plan(request: &RemediationRequest) -> RemediationPlan {
    if request.protected_system_path {
        return RemediationPlan { action: Remediation::Alert, reason: "protected path: manual review required" };
    }
    if request.verdict != Verdict::ConfirmedMalware || request.confidence_percent < 99 {
        return RemediationPlan { action: Remediation::Alert, reason: "insufficient certainty: no destructive action" };
    }
    if !request.operator_approved {
        return RemediationPlan { action: Remediation::Isolate, reason: "confirmed threat: isolation proposed, approval required for deletion" };
    }
    RemediationPlan { action: Remediation::Delete, reason: "confirmed threat and explicit operator approval" }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> RemediationRequest {
        RemediationRequest { verdict: Verdict::ConfirmedMalware, confidence_percent: 100,
            protected_system_path: false, operator_approved: false }
    }
    #[test]
    fn uncertain_detection_is_never_deleted() {
        let mut r = request(); r.confidence_percent = 70;
        assert_eq!(plan(&r).action, Remediation::Alert);
    }
    #[test]
    fn protected_path_is_never_deleted() {
        let mut r = request(); r.protected_system_path = true; r.operator_approved = true;
        assert_eq!(plan(&r).action, Remediation::Alert);
    }
    #[test]
    fn deletion_requires_explicit_approval() {
        let mut r = request(); r.operator_approved = true;
        assert_eq!(plan(&r).action, Remediation::Delete);
    }
}
