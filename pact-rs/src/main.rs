use std::env;
use std::fs;
use std::process;

use pact_rs::{parse, verify_agents};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args[1] != "check" {
        eprintln!("Usage: pact-rs check <file.pact>");
        process::exit(2);
    }
    let src = match fs::read_to_string(&args[2]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to read '{}': {}", args[2], e);
            process::exit(1);
        }
    };
    let agents = match parse(&src) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ParseError: {}", e);
            process::exit(1);
        }
    };
    let diags = verify_agents(&agents);
    if !diags.is_empty() {
        for d in diags {
            eprintln!("{}", d);
        }
        process::exit(1);
    }
    println!("OK: pact-rs verified all capabilities, scopes, budgets, taint, and types.");
}
