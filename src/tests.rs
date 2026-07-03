//! Unit tests for the core domain logic. These do not touch the
//! filesystem, so they run instantly and cover normal and abnormal cases
//! as required by the assignment.

use crate::domain::{is_suspicious, normalize_domain, validate_domain};
use std::collections::HashSet;

#[test]
fn normalize_uppercase_and_lowercases_it() {
    assert_eq!(normalize_domain("Example.COM"), "example.com");
}

#[test]
fn normalize_strips_one_trailing_dot() {
    assert_eq!(
        normalize_domain("updates.example.org."),
        "updates.example.org"
    );
}

#[test]
fn reject_consecutive_dots() {
    let normalized = normalize_domain("bad..domain");
    assert!(validate_domain(&normalized).is_err());
}

#[test]
fn reject_label_starting_with_hyphen() {
    let normalized = normalize_domain("-malformed.com");
    assert!(validate_domain(&normalized).is_err());
}

#[test]
fn valid_domain_flagged_suspicious() {
    let normalized = normalize_domain("paypa1-login.xyz");
    let allowlist: HashSet<String> = HashSet::new();

    assert!(validate_domain(&normalized).is_ok());
    assert!(is_suspicious(&normalized, &allowlist));
}

#[test]
fn allowlisted_suspicious_looking_domain_is_not_suspicious() {
    let normalized = normalize_domain("updates.example.org.");
    let mut allowlist: HashSet<String> = HashSet::new();
    allowlist.insert("updates.example.org".to_string());

    assert!(validate_domain(&normalized).is_ok());
    assert!(!is_suspicious(&normalized, &allowlist));
}

#[test]
fn reject_empty_domain() {
    assert!(validate_domain("").is_err());
}

#[test]
fn reject_domain_without_dot() {
    assert!(validate_domain("localhost").is_err());
}

#[test]
fn reject_label_longer_than_63_chars() {
    let long_label = "a".repeat(64);
    let domain = format!("{}.com", long_label);
    assert!(validate_domain(&domain).is_err());
}

#[test]
fn suspicious_when_three_or_more_hyphens() {
    let normalized = normalize_domain("a-b-c-d.com");
    let allowlist: HashSet<String> = HashSet::new();
    assert!(is_suspicious(&normalized, &allowlist));
}

#[test]
fn suspicious_when_xn_double_dash_prefix() {
    let normalized = normalize_domain("xn--phishing-test.com");
    let allowlist: HashSet<String> = HashSet::new();
    assert!(validate_domain(&normalized).is_ok());
    assert!(is_suspicious(&normalized, &allowlist));
}
