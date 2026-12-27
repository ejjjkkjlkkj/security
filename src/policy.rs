use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode { Audit, Enforce }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence { Low, Medium, High, Confirmed }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action { Observe, Alert, Block }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy { pub mode: Mode, pub minimum_block_confidence: Confidence }
impl Default for Policy {
    fn default() -> Self { Self { mode: Mode::Audit, minimum_block_confidence: Confidence::Confirmed } }
}
impl Policy {
    pub fn decide(&self, confidence: Confidence, requested: Action) -> Action {
        if requested != Action::Block { return requested; }
        if self.mode != Mode::Enforce { return Action::Alert; }
        let eligible = confidence == Confidence::Confirmed
            || (self.minimum_block_confidence == Confidence::High && confidence == Confidence::High);
        if eligible { Action::Block } else { Action::Alert }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_never_blocks() {
        assert_eq!(Policy::default().decide(Confidence::Confirmed, Action::Block), Action::Alert);
    }
    #[test]
    fn enforce_requires_confidence() {
        let p = Policy { mode: Mode::Enforce, minimum_block_confidence: Confidence::Confirmed };
        assert_eq!(p.decide(Confidence::Low, Action::Block), Action::Alert);
        assert_eq!(p.decide(Confidence::Confirmed, Action::Block), Action::Block);
    }
}
