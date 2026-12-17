use std::fs;
use std::path::PathBuf;

use pact_rs::{parse, static_tool_cost_micro, verify_agents};

#[derive(Debug)]
struct Fixture {
    name: String,
    source: String,
    expect_diag_codes: Vec<String>,
    expect_parse_error: bool,
}

fn parse_json_str(chars: &[char], idx: &mut usize) -> String {
    *idx += 1; // skip opening '"'
    let mut out = String::new();
    while *idx < chars.len() && chars[*idx] != '"' {
        if chars[*idx] == '\\' && *idx + 1 < chars.len() {
            let esc = chars[*idx + 1];
            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'u' if *idx + 5 < chars.len() => {
                    let hex: String = chars[*idx + 2..*idx + 6].iter().collect();
                    if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                    *idx += 6;
                    continue;
                }
                other => out.push(other),
            }
            *idx += 2;
            continue;
        }
        out.push(chars[*idx]);
        *idx += 1;
    }
    if *idx < chars.len() && chars[*idx] == '"' {
        *idx += 1;
    }
    out
}

fn skip_ws(chars: &[char], idx: &mut usize) {
    while *idx < chars.len() && chars[*idx].is_whitespace() {
        *idx += 1;
    }
}

fn skip_value(chars: &[char], idx: &mut usize) {
    skip_ws(chars, idx);
    if *idx >= chars.len() {
        return;
    }
    match chars[*idx] {
        '"' => {
            parse_json_str(chars, idx);
        }
        '{' => {
            *idx += 1;
            let mut depth = 1;
            while *idx < chars.len() && depth > 0 {
                if chars[*idx] == '"' {
                    parse_json_str(chars, idx);
                    continue;
                }
                if chars[*idx] == '{' {
                    depth += 1;
                } else if chars[*idx] == '}' {
                    depth -= 1;
                }
                *idx += 1;
            }
        }
        '[' => {
            *idx += 1;
            let mut depth = 1;
            while *idx < chars.len() && depth > 0 {
                if chars[*idx] == '"' {
                    parse_json_str(chars, idx);
                    continue;
                }
                if chars[*idx] == '[' {
                    depth += 1;
                } else if chars[*idx] == ']' {
                    depth -= 1;
                }
                *idx += 1;
            }
        }
        _ => {
            while *idx < chars.len() && !matches!(chars[*idx], ',' | '}' | ']') {
                *idx += 1;
            }
        }
    }
}

fn load_fixtures(raw: &str) -> Vec<Fixture> {
    let chars: Vec<char> = raw.chars().collect();
    let mut idx = 0;
    let mut fixtures = Vec::new();
    skip_ws(&chars, &mut idx);
    assert_eq!(chars[idx], '[');
    idx += 1;

    loop {
        skip_ws(&chars, &mut idx);
        if idx >= chars.len() || chars[idx] == ']' {
            break;
        }
        if chars[idx] == ',' {
            idx += 1;
            continue;
        }
        assert_eq!(chars[idx], '{');
        idx += 1;
        let mut name = String::new();
        let mut source = String::new();
        let mut codes = Vec::new();
        let mut expect_parse_error = false;

        loop {
            skip_ws(&chars, &mut idx);
            if idx >= chars.len() || chars[idx] == '}' {
                idx += 1;
                break;
            }
            if chars[idx] == ',' {
                idx += 1;
                continue;
            }
            let key = parse_json_str(&chars, &mut idx);
            skip_ws(&chars, &mut idx);
            assert_eq!(chars[idx], ':');
            idx += 1;
            skip_ws(&chars, &mut idx);

            match key.as_str() {
                "name" => name = parse_json_str(&chars, &mut idx),
                "source" => source = parse_json_str(&chars, &mut idx),
                "expect_parse_error" => {
                    if chars[idx..].starts_with(&['t', 'r', 'u', 'e']) {
                        expect_parse_error = true;
                        idx += 4;
                    } else {
                        skip_value(&chars, &mut idx);
                    }
                }
                "expect_diag_codes" => {
                    assert_eq!(chars[idx], '[');
                    idx += 1;
                    loop {
                        skip_ws(&chars, &mut idx);
                        if chars[idx] == ']' {
                            idx += 1;
                            break;
                        }
                        if chars[idx] == ',' {
                            idx += 1;
                            continue;
                        }
                        codes.push(parse_json_str(&chars, &mut idx));
                    }
                }
                _ => skip_value(&chars, &mut idx),
            }
        }
        fixtures.push(Fixture {
            name,
            source,
            expect_diag_codes: codes,
            expect_parse_error,
        });
    }
    fixtures
}

#[test]
fn rust_cost_table_matches_policy_and_fails_closed() {
    assert_eq!(static_tool_cost_micro("fs.read").unwrap(), 10_000);
    assert_eq!(static_tool_cost_micro("db.write").unwrap(), 20_000);
    assert_eq!(static_tool_cost_micro("memory.read").unwrap(), 10_000);
    assert_eq!(static_tool_cost_micro("model.reason").unwrap(), 30_000);
    assert_eq!(static_tool_cost_micro("net.get").unwrap(), 50_000);
    assert_eq!(static_tool_cost_micro("pay.transfer").unwrap(), 100_000);
    assert_eq!(static_tool_cost_micro("shell.exec").unwrap(), 100_000);
    assert!(static_tool_cost_micro("unknown.op").is_err());
}

#[test]
fn rust_matches_all_shared_fixtures() {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("tests");
    p.push("shared_fixtures.json");
    let raw = fs::read_to_string(&p).expect("read shared_fixtures.json");
    let fixtures = load_fixtures(&raw);
    assert!(fixtures.len() >= 30, "expected >= 30 shared fixtures, got {}", fixtures.len());

    for fx in fixtures {
        if fx.expect_parse_error {
            assert!(
                parse(&fx.source).is_err(),
                "Expected parse error for fixture '{}'",
                fx.name
            );
            continue;
        }
        let agents = parse(&fx.source).unwrap_or_else(|e| panic!("Parse failed for '{}': {}", fx.name, e));
        let mut got: Vec<String> = verify_agents(&agents).into_iter().map(|d| d.code.to_string()).collect();
        got.sort();
        let mut exp = fx.expect_diag_codes.clone();
        exp.sort();
        assert_eq!(got, exp, "Diagnostic mismatch for fixture '{}'", fx.name);
    }
}
