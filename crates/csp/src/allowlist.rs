//! Allowlist condition with per-identifier weights.
use std::collections::HashMap;

use wardens_protocol::ElectionId;
use wardens_protocol::params::MAX_CENSUS_WEIGHT;

use crate::condition::{Condition, Denied, Grant, Identity};

/// Longest accepted identifier, in bytes.
const MAX_IDENTIFIER_LEN: usize = 320;

/// The shared identifier rule: trims ASCII whitespace, then requires 1..=320 bytes with no ASCII
/// control character or whitespace inside; optionally ASCII-lowercases. `None` if it breaks the rule.
pub(crate) fn normalize_identifier(s: &str, lowercase: bool) -> Option<String> {
    let t = s.trim_ascii();
    if t.is_empty()
        || t.len() > MAX_IDENTIFIER_LEN
        || t.chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
    {
        return None;
    }
    Some(if lowercase {
        t.to_ascii_lowercase()
    } else {
        t.to_owned()
    })
}

/// A malformed CSV line (1-based).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {reason}")]
pub struct CsvError {
    pub line: usize,
    pub reason: String,
}

/// Identifiers eligible for one election, each with a weight.
///
/// The proof is an identifier the consumer already authenticated (for example through SSO); the
/// allowlist does not authenticate by itself.
#[derive(Clone, Debug)]
pub struct Allowlist {
    eid: ElectionId,
    weights: HashMap<String, u64>,
}

impl Allowlist {
    /// Parses `identifier[,weight]` lines. A leading BOM is skipped; lines end at `\n` with a
    /// trailing `\r` dropped; blank lines and lines starting with `#` are skipped; the weight is
    /// 1..=10 digits in `1..=MAX_CENSUS_WEIGHT` and defaults to 1 when there is no comma; duplicates are
    /// rejected. Identifiers are normalized (trimmed, ASCII-lowercased).
    pub fn from_csv(eid: ElectionId, csv: &str) -> Result<Allowlist, CsvError> {
        let csv = csv.strip_prefix('\u{feff}').unwrap_or(csv);
        let mut weights = HashMap::new();
        for (i, raw) in csv.split('\n').enumerate() {
            let line = i + 1;
            let err = |reason: &str| CsvError {
                line,
                reason: reason.to_owned(),
            };
            let text = raw.strip_suffix('\r').unwrap_or(raw);
            let trimmed = text.trim_ascii();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (id_field, weight) = match text.split_once(',') {
                None => (text, 1),
                Some((id, w)) => {
                    if w.contains(',') {
                        return Err(err("more than one comma"));
                    }
                    (id, parse_weight(w).ok_or_else(|| err("invalid weight"))?)
                }
            };
            let id =
                normalize_identifier(id_field, true).ok_or_else(|| err("invalid identifier"))?;
            if weights.insert(id, weight).is_some() {
                return Err(err("duplicate identifier"));
            }
        }
        Ok(Allowlist { eid, weights })
    }

    /// The weight of an identifier (normalized first), if listed.
    pub fn weight_of(&self, identifier: &str) -> Option<u64> {
        let id = normalize_identifier(identifier, true)?;
        self.weights.get(&id).copied()
    }

    pub fn len(&self) -> usize {
        self.weights.len()
    }

    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }
}

fn parse_weight(field: &str) -> Option<u64> {
    let t = field.trim_ascii();
    if t.is_empty() || t.len() > 10 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<u64>()
        .ok()
        .filter(|w| (1..=MAX_CENSUS_WEIGHT).contains(w))
}

impl Condition for Allowlist {
    type Proof = String;

    fn check(&self, eid: &ElectionId, proof: &String) -> Result<Grant, Denied> {
        if *eid != self.eid {
            return Err(Denied::NotEligible);
        }
        let id = normalize_identifier(proof, true).ok_or(Denied::NotEligible)?;
        let weight = *self.weights.get(&id).ok_or(Denied::NotEligible)?;
        Ok(Grant {
            identity: Identity::new(id.into_bytes()),
            weight,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EID: ElectionId = [0x11; 32];

    fn bad(csv: &str) -> CsvError {
        Allowlist::from_csv(EID, csv).unwrap_err()
    }

    #[test]
    fn parses_defaults_comments_blanks_bom_crlf_and_normalizes() {
        let csv = "\u{feff}# voters\r\n\r\n  Alice@Example.ORG \r\nbob@example.org, 42 \r\n   \n#c\ncarol,4294967295";
        let list = Allowlist::from_csv(EID, csv).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list.weight_of("alice@example.org"), Some(1));
        assert_eq!(list.weight_of(" ALICE@example.org\t"), Some(1));
        assert_eq!(list.weight_of("bob@example.org"), Some(42));
        assert_eq!(list.weight_of("carol"), Some(MAX_CENSUS_WEIGHT));
        assert_eq!(list.weight_of("dave"), None);
        assert_eq!(list.weight_of("a b"), None);
    }

    #[test]
    fn rejections_name_the_line() {
        let long = "x".repeat(321);
        let cases: Vec<(String, usize)> = vec![
            ("a\nb\nA\n".into(), 3),       // duplicate (case-insensitive)
            ("a\n\n# c\nb,0\n".into(), 4), // zero
            ("a,4294967296\n".into(), 1),  // over max
            ("a,12345678901\n".into(), 1), // 11 digits
            ("a\nb,x1\n".into(), 2),       // non-digit
            ("a\nb,-1\n".into(), 2),       // sign
            ("a\nb,+1\n".into(), 2),       // sign
            ("a\nb,\n".into(), 2),         // empty weight
            ("a\nb,1,2\n".into(), 2),      // two commas
            ("a\nb\u{1}c\n".into(), 2),    // control char
            ("a\nb c\n".into(), 2),        // inner whitespace
            (",5\n".into(), 1),            // empty identifier
            (format!("a\n{long}\n"), 2),   // over-long
        ];
        for (csv, line) in cases {
            assert_eq!(bad(&csv).line, line, "csv {csv:?}");
        }
        assert_eq!(bad("a\nb,x\n").to_string(), "line 2: invalid weight");
        assert!(Allowlist::from_csv(EID, &format!("{}\n", "x".repeat(320))).is_ok());
    }

    #[test]
    fn empty_csv_is_an_empty_list() {
        assert!(Allowlist::from_csv(EID, "").unwrap().is_empty());
    }

    #[test]
    fn check_grants_normalized_identity_and_weight() {
        let list = Allowlist::from_csv(EID, "alice@example.org,7\n").unwrap();
        let g = list
            .check(&EID, &" Alice@Example.org ".to_string())
            .unwrap();
        assert_eq!(g.identity.as_bytes(), b"alice@example.org");
        assert_eq!(g.weight, 7);
        assert_eq!(
            list.check(&EID, &"bob".to_string()),
            Err(Denied::NotEligible)
        );
        assert_eq!(
            list.check(&EID, &"a\nb".to_string()),
            Err(Denied::NotEligible)
        );
    }

    #[test]
    fn foreign_election_is_not_eligible() {
        let list = Allowlist::from_csv(EID, "alice\n").unwrap();
        assert_eq!(
            list.check(&[0x99; 32], &"alice".to_string()),
            Err(Denied::NotEligible)
        );
    }

    #[test]
    fn normalize_identifier_rule() {
        assert_eq!(normalize_identifier(" A ", true).as_deref(), Some("a"));
        assert_eq!(normalize_identifier(" A ", false).as_deref(), Some("A"));
        assert_eq!(normalize_identifier("", true), None);
        assert_eq!(normalize_identifier("  ", true), None);
        assert_eq!(normalize_identifier("a\u{7f}", true), None);
        assert_eq!(normalize_identifier(&"x".repeat(321), true), None);
    }
}
