//! `oscal-from-tsv` — convert a TSV control catalog to an OSCAL Catalog JSON.
//!
//! For frameworks that don't ship OSCAL natively (ZDR, GDPR, any custom
//! operator-defined catalog), this is the one-time converter. The output
//! is a Catalog JSON the rest of sangsec can read natively.
//!
//! ## Usage
//!
//! ```sh
//! oscal-from-tsv --input policies/zdr-controls.tsv --framework zdr --output zdr-catalog.json
//! oscal-from-tsv --input policies/gdpr-controls.tsv --framework gdpr --output gdpr-catalog.json
//! ```
//!
//! The TSV is two columns: `<id><TAB><title>`. Comment lines start with `#`.

use anyhow::{bail, Context, Result};
use sangsec::oscal::{oscal_from_tsv, OscalError};
use sangsec::tsv_rows;
use std::fs;
use std::path::PathBuf;

fn parse_args() -> Result<(PathBuf, String, PathBuf)> {
    let mut input = None;
    let mut framework = None;
    let mut output = None;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--input" => input = Some(PathBuf::from(iter.next().context("--input needs a value")?)),
            "--framework" => framework = Some(iter.next().context("--framework needs a value")?),
            "--output" => output = Some(PathBuf::from(iter.next().context("--output needs a value")?)),
            "-h" | "--help" => {
                eprintln!("{}", HELP);
                std::process::exit(0);
            }
            other => bail!("unknown arg: {other}"),
        }
    }
    let input = input.context("--input is required")?;
    let framework = framework.context("--framework is required")?;
    let output = output.context("--output is required")?;
    Ok((input, framework, output))
}

const HELP: &str = "oscal-from-tsv — convert a TSV control catalog to an OSCAL Catalog JSON

USAGE:
    oscal-from-tsv --input <TSV> --framework <ID> --output <OSCAL.json>

EXAMPLE:
    oscal-from-tsv --input policies/zdr-controls.tsv --framework zdr --output zdr-catalog.json
";

fn main() -> Result<()> {
    let (input, framework, output) = parse_args()?;
    let s = fs::read_to_string(&input).with_context(|| format!("read {}", input.display()))?;
    let rows: Vec<(String, String)> = tsv_rows(&s)
        .into_iter()
        .filter_map(|r| match r.as_slice() {
            [id, title, ..] if !id.is_empty() && !title.is_empty() => Some((id.clone(), title.clone())),
            _ => None,
        })
        .collect();
    let title = format!("{} controls", framework);
    let json = oscal_from_tsv(&rows, &framework, &title);
    fs::write(&output, &json).with_context(|| format!("write {}", output.display()))?;
    eprintln!("oscal-from-tsv: {} control(s) -> {}", rows.len(), output.display());
    Ok(())
}
