//! Core domain model: normalization, validation and suspicion rules for
//! domain indicators. This module contains no I/O so that all the logic
//! can be unit tested directly.

use std::collections::HashSet;

/// Final classification of a processed domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainStatus {
    Accepted,
    Suspicious,
    Rejected,
}

impl DomainStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainStatus::Accepted => "accepted",
            DomainStatus::Suspicious => "suspicious",
            DomainStatus::Rejected => "rejected",
        }
    }
}

/// One processed line of the input file.
#[derive(Debug, Clone)]
pub struct DomainRecord {
    pub original: String,
    pub normalized: Option<String>,
    pub source: String,
    pub status: DomainStatus,
    pub reason: String,
}

/// Normalize a raw domain value:
/// 1. trim leading/trailing spaces
/// 2. lowercase
/// 3. remove one trailing dot, if present
pub fn normalize_domain(raw: &str) -> String {
    let trimmed_lower = raw.trim().to_lowercase();
    match trimmed_lower.strip_suffix('.') {
        Some(stripped) => stripped.to_string(),
        None => trimmed_lower,
    }
}

/// Validate an already-normalized domain.
/// Returns `Ok(())` if the domain is valid, otherwise `Err(reason)`.
pub fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("empty domain".to_string());
    }

    if !domain.contains('.') {
        return Err("domain has no dot".to_string());
    }

    if domain.len() > 253 {
        return Err("domain longer than 253 characters".to_string());
    }

    if domain.contains("..") {
        return Err("domain contains consecutive dots".to_string());
    }

    let labels: Vec<&str> = domain.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err("domain contains an empty label".to_string());
        }
        if label.len() > 63 {
            return Err("a label is longer than 63 characters".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("a label starts or ends with a hyphen".to_string());
        }
    }

    let has_invalid_char = domain
        .chars()
        .any(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'));
    if has_invalid_char {
        return Err("domain contains invalid characters".to_string());
    }

    Ok(())
}

/// Decide whether a *valid* domain should be flagged as suspicious.
/// Allowlisted domains are never suspicious.
pub fn is_suspicious(domain: &str, allowlist: &HashSet<String>) -> bool {
    if allowlist.contains(domain) {
        return false;
    }

    if domain.contains("xn--") {
        return true;
    }

    if let Some(tld) = domain.rsplit('.').next() {
        if matches!(tld, "zip" | "mov" | "top" | "xyz" | "tk") {
            return true;
        }
    }

    const KEYWORDS: [&str; 5] = ["login", "verify", "secure", "update", "paypa1"];
    if KEYWORDS.iter().any(|kw| domain.contains(kw)) {
        return true;
    }

    if domain.matches('-').count() >= 3 {
        return true;
    }

    false
}
