//! Minimal command-line argument parsing using only the standard library.
//!
//! Supported usage:
//!   iocguard validate --input <file> --allowlist <file> --out <dir>
//!
//! `--allowlist` is optional; `--input` and `--out` are mandatory.

#[derive(Debug, Clone)]
pub struct Args {
    pub input: String,
    pub allowlist: Option<String>,
    pub out: String,
}

const USAGE: &str = "usage: iocguard validate --input <file> --allowlist <file> --out <dir>";

pub fn parse_args(args: &[String]) -> Result<Args, String> {
    if args.is_empty() {
        return Err(USAGE.to_string());
    }
    if args[0] != "validate" {
        return Err(format!("unknown subcommand '{}'. {}", args[0], USAGE));
    }

    let mut input: Option<String> = None;
    let mut allowlist: Option<String> = None;
    let mut out: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                input = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| "missing value for --input".to_string())?,
                );
                i += 2;
            }
            "--allowlist" => {
                allowlist = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| "missing value for --allowlist".to_string())?,
                );
                i += 2;
            }
            "--out" => {
                out = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| "missing value for --out".to_string())?,
                );
                i += 2;
            }
            other => {
                return Err(format!("unknown argument '{}'. {}", other, USAGE));
            }
        }
    }

    let input = input.ok_or_else(|| format!("missing --input argument. {}", USAGE))?;
    let out = out.ok_or_else(|| format!("missing --out argument. {}", USAGE))?;

    Ok(Args {
        input,
        allowlist,
        out,
    })
}
