//! `talon-mail-branding render --message <eml> --rules <json> --attributes <json> --out <eml>`
//!
//! A thin CLI over [`talon_mail_branding::render`] until the talon-mail CLI absorbs
//! it as `branding render`.

use std::fs;
use std::process::ExitCode;

use talon_mail_branding::{render, Attributes, AuthVerdict, RenderOptions, RuleSet};

const USAGE: &str = "usage: talon-mail-branding render --message <eml> --rules <json> --attributes <json> --out <eml> [--verdict <json>] [--region <code>] [--direction inbound|submission] [--now <unix-seconds>]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("talon-mail-branding: {reason}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(USAGE.to_string());
    };
    if command != "render" {
        return Err(format!("unknown command {command}\n{USAGE}"));
    }

    let mut message_path = None;
    let mut rules_path = None;
    let mut attributes_path = None;
    let mut verdict_path = None;
    let mut out_path = None;
    let mut region = None;
    let mut now = None;
    let mut direction = None;

    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        match flag.as_str() {
            "--message" => message_path = Some(value),
            "--rules" => rules_path = Some(value),
            "--attributes" => attributes_path = Some(value),
            "--verdict" => verdict_path = Some(value),
            "--out" => out_path = Some(value),
            "--region" => region = Some(value),
            "--direction" => {
                direction = Some(match value.as_str() {
                    "inbound" => talon_mail_branding::Direction::Inbound,
                    "submission" => talon_mail_branding::Direction::Submission,
                    other => {
                        return Err(format!("--direction is inbound or submission, not {other}"))
                    }
                })
            }
            "--now" => {
                now = Some(
                    value
                        .parse::<i64>()
                        .map_err(|_| format!("--now is not a unix timestamp: {value}"))?,
                )
            }
            other => return Err(format!("unknown flag {other}\n{USAGE}")),
        }
    }

    let message_path = message_path.ok_or("--message is required")?;
    let rules_path = rules_path.ok_or("--rules is required")?;
    let attributes_path = attributes_path.ok_or("--attributes is required")?;
    let out_path = out_path.ok_or("--out is required")?;

    let message = fs::read(&message_path).map_err(|err| format!("{message_path}: {err}"))?;
    let rules_raw = fs::read(&rules_path).map_err(|err| format!("{rules_path}: {err}"))?;
    let attributes_raw =
        fs::read(&attributes_path).map_err(|err| format!("{attributes_path}: {err}"))?;

    let rules = RuleSet::from_json(&rules_raw).map_err(|err| err.to_string())?;
    let attributes: Attributes = serde_json::from_slice(&attributes_raw)
        .map_err(|err| format!("{attributes_path}: {err}"))?;
    let verdict: AuthVerdict = match verdict_path {
        Some(path) => {
            let raw = fs::read(&path).map_err(|err| format!("{path}: {err}"))?;
            serde_json::from_slice(&raw).map_err(|err| format!("{path}: {err}"))?
        }
        None => AuthVerdict::default(),
    };

    let options = RenderOptions {
        now: now.unwrap_or_else(|| RenderOptions::default().now),
        region,
        direction: direction.unwrap_or_default(),
    };
    let rendered =
        render(&message, &rules, &attributes, &verdict, &options).map_err(|err| err.to_string())?;
    fs::write(&out_path, &rendered.message).map_err(|err| format!("{out_path}: {err}"))?;

    let summary = serde_json::json!({
        "tenant": rules.tenant,
        "out": out_path,
        "bytes": rendered.message.len(),
        "selection": {
            "signature": rendered.selection.signature,
            "banner": rendered.selection.banner,
            "disclaimer": rendered.selection.disclaimer,
        },
        "notes": rendered.notes.iter().map(|note| note.to_string()).collect::<Vec<_>>(),
    });
    println!("{summary}");
    Ok(())
}
