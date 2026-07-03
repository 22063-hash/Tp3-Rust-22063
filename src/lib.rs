pub mod cli;
pub mod domain;
pub mod report;

#[cfg(test)]
mod tests;

use report::{load_allowlist, print_summary, process_file, write_reports};

/// Entry point used by main.rs. Kept separate so it can be exercised
/// without going through `std::process::exit`.
pub fn run(args: &[String]) -> Result<(), String> {
    let parsed = cli::parse_args(args)?;
    let allowlist = load_allowlist(&parsed.allowlist)?;
    let (records, counters) = process_file(&parsed.input, &allowlist)?;
    write_reports(&parsed.out, &records, &counters)?;
    print_summary(&counters, &parsed.out);
    Ok(())
}
