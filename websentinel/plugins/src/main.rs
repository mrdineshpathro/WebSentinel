//! websentinel-rust-checker — OPTIONAL Rust security-header checker.
//!
//! Build:  cargo build --release
//! Usage:  websentinel-rust-checker headers.txt
//!         (one `Name: value` header per line, e.g. a saved response dump)
//!
//! Output: one JSON object per line: {"header": ..., "present": ..., "value": ...}
//! Std-only (no external crates, no TLS) so it compiles anywhere cargo
//! exists. WebSentinel's Python version works entirely without it; the
//! binary is invoked from Python only when present in PATH / plugins/.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

const CHECKED: [&str; 8] = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
];

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn parse_headers(text: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(
                name.trim().to_lowercase(),
                value.trim().to_string(),
            );
        }
    }
    headers
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let text = if args.len() > 1 {
        match fs::read_to_string(&args[1]) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("cannot read {}: {}", args[1], e);
                return ExitCode::from(2);
            }
        }
    } else {
        let mut buf = String::new();
        if io::stdin().read_to_string(&mut buf).is_err() {
            return ExitCode::from(2);
        }
        buf
    };
    let headers = parse_headers(&text);
    for name in CHECKED {
        let value = headers.get(name);
        println!(
            "{{\"header\":\"{}\",\"present\":{},\"value\":\"{}\"}}",
            name,
            value.is_some(),
            json_escape(value.map(String::as_str).unwrap_or(""))
        );
    }
    ExitCode::SUCCESS
}
