use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    pub description: String,
    pub pattern: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDatabase {
    pub version: String,
    pub signatures: Vec<Signature>,
}

impl SignatureDatabase {
    pub fn built_in_test_database() -> Self {
        Self {
            version: "builtin-test-1".into(),
            signatures: vec![Signature {
                id: "TEST-EICAR".into(),
                description: "EICAR antivirus test string; harmless validation marker".into(),
                pattern: b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE".to_vec(),
            }],
        }
    }

    pub fn find_matches(&self, bytes: &[u8]) -> Vec<String> {
        self.signatures.iter()
            .filter(|sig| !sig.pattern.is_empty() && bytes.windows(sig.pattern.len()).any(|w| w == sig.pattern))
            .map(|sig| sig.id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_only_the_embedded_test_marker() {
        let db = SignatureDatabase::built_in_test_database();
        assert_eq!(db.find_matches(b"safe EICAR-STANDARD-ANTIVIRUS-TEST-FILE sample"), vec!["TEST-EICAR"]);
        assert!(db.find_matches(b"ordinary document").is_empty());
    }
}
