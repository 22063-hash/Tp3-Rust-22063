
use crate::domain::{is_suspicious, normalize_domain, validate_domain, DomainRecord, DomainStatus};
use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Aggregated counters printed to the terminal and written to summary.txt.
#[derive(Debug, Default)]
pub struct Counters {
    pub processed: usize,
    pub valid: usize,
    pub invalid: usize,
    pub allowlisted: usize,
    pub suspicious: usize,
}

/// Load the optional allowlist file into a normalized set of domains.
pub fn load_allowlist(path: &Option<String>) -> Result<HashSet<String>, String> {
    let mut set = HashSet::new();
    let Some(path) = path else {
        return Ok(set);
    };

    let content = fs::read_to_string(path)
        .map_err(|e| format!("cannot read allowlist file '{}': {}", path, e))?;

    for line in content.lines() {
        let entry = normalize_domain(line);
        if !entry.is_empty() {
            set.insert(entry);
        }
    }
    Ok(set)
}

/// Read the input CSV file and turn each line into a `DomainRecord`.
pub fn process_file(
    input_path: &str,
    allowlist: &HashSet<String>,
) -> Result<(Vec<DomainRecord>, Counters), String> {
    let content = fs::read_to_string(input_path)
        .map_err(|e| format!("cannot read input file '{}': {}", input_path, e))?;

    let mut lines = content.lines();
    if lines.next().is_none() {
        return Err(format!("input file '{}' is empty (no header)", input_path));
    }

    let mut records = Vec::new();
    let mut counters = Counters::default();

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        counters.processed += 1;

        let parts: Vec<&str> = line.splitn(2, ',').collect();
        if parts.len() != 2 || parts[0].trim().is_empty() {
            counters.invalid += 1;
            records.push(DomainRecord {
                original: line.to_string(),
                normalized: None,
                source: "unknown".to_string(),
                status: DomainStatus::Rejected,
                reason: "malformed CSV line".to_string(),
            });
            continue;
        }

        let raw_domain = parts[0].trim().to_string();
        let source = parts[1].trim().to_string();
        let normalized = normalize_domain(&raw_domain);

        match validate_domain(&normalized) {
            Err(reason) => {
                counters.invalid += 1;
                records.push(DomainRecord {
                    original: raw_domain,
                    normalized: None,
                    source,
                    status: DomainStatus::Rejected,
                    reason,
                });
            }
            Ok(()) => {
                counters.valid += 1;
                let allowlisted = allowlist.contains(&normalized);
                if allowlisted {
                    counters.allowlisted += 1;
                }

                if is_suspicious(&normalized, allowlist) {
                    counters.suspicious += 1;
                    records.push(DomainRecord {
                        original: raw_domain,
                        normalized: Some(normalized),
                        source,
                        status: DomainStatus::Suspicious,
                        reason: "matches a suspicion rule".to_string(),
                    });
                } else {
                    let reason = if allowlisted {
                        "allowlisted".to_string()
                    } else {
                        "valid domain".to_string()
                    };
                    records.push(DomainRecord {
                        original: raw_domain,
                        normalized: Some(normalized),
                        source,
                        status: DomainStatus::Accepted,
                        reason,
                    });
                }
            }
        }
    }

    Ok((records, counters))
}

/// Write accepted.csv, suspicious.csv, rejected.csv and summary.txt.
pub fn write_reports(
    out_dir: &str,
    records: &[DomainRecord],
    counters: &Counters,
) -> Result<(), String> {
    let dir = Path::new(out_dir);
    fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create output directory '{}': {}", out_dir, e))?;

    write_status_csv(
        dir,
        "accepted.csv",
        "normalized_domain,source,status,reason",
        records
            .iter()
            .filter(|r| r.status == DomainStatus::Accepted),
    )?;

    write_status_csv(
        dir,
        "suspicious.csv",
        "normalized_domain,source,status,reason",
        records
            .iter()
            .filter(|r| r.status == DomainStatus::Suspicious),
    )?;

    write_rejected_csv(dir, records)?;
    write_summary(dir, counters)?;

    Ok(())
}

fn write_status_csv<'a, I>(dir: &Path, filename: &str, header: &str, rows: I) -> Result<(), String>
where
    I: Iterator<Item = &'a DomainRecord>,
{
    let path = dir.join(filename);
    let mut file =
        fs::File::create(&path).map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
    writeln!(file, "{}", header).map_err(io_err)?;
    for r in rows {
        writeln!(
            file,
            "{},{},{},{}",
            r.normalized.clone().unwrap_or_default(),
            r.source,
            r.status.as_str(),
            r.reason
        )
        .map_err(io_err)?;
    }
    Ok(())
}

fn write_rejected_csv(dir: &Path, records: &[DomainRecord]) -> Result<(), String> {
    let path = dir.join("rejected.csv");
    let mut file =
        fs::File::create(&path).map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
    writeln!(file, "original_value,source,status,reason").map_err(io_err)?;
    for r in records
        .iter()
        .filter(|r| r.status == DomainStatus::Rejected)
    {
        writeln!(
            file,
            "{},{},{},{}",
            r.original,
            r.source,
            r.status.as_str(),
            r.reason
        )
        .map_err(io_err)?;
    }
    Ok(())
}

fn write_summary(dir: &Path, counters: &Counters) -> Result<(), String> {
    let path = dir.join("summary.txt");
    let mut file =
        fs::File::create(&path).map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
    for line in summary_lines(counters, dir.to_string_lossy().as_ref()) {
        writeln!(file, "{}", line).map_err(io_err)?;
    }
    Ok(())
}

fn io_err(e: io::Error) -> String {
    format!("write error: {}", e)
}

/// Shared formatting for the terminal output and summary.txt.
fn summary_lines(counters: &Counters, out_dir: &str) -> Vec<String> {
    vec![
        "IOCGuard report".to_string(),
        format!("Processed lines     : {}", counters.processed),
        format!("Valid domains       : {}", counters.valid),
        format!("Invalid domains     : {}", counters.invalid),
        format!("Allowlisted domains : {}", counters.allowlisted),
        format!("Suspicious domains  : {}", counters.suspicious),
        format!("Report directory    : {}", out_dir),
    ]
}

pub fn print_summary(counters: &Counters, out_dir: &str) {
    for line in summary_lines(counters, out_dir) {
        println!("{}", line);
    }
}
