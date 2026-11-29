#![forbid(unsafe_code)]

use std::env::VarError;
use std::io::{self, Write};
use std::sync::OnceLock;

pub const MAX_WORKSPACE_MUTANT_SITES: u32 = 1_000_000;
pub const MUTANT_ID_ENV: &str = "TURTLES_MUTANT_ID";

static ACTIVE_MUTANT: OnceLock<u32> = OnceLock::new();

pub fn parse_mutant_id(raw: Option<&str>) -> Result<u32, &'static str> {
    let Some(value) = raw else {
        return Ok(0);
    };

    if value.is_empty() {
        return Err("invalid TURTLES_MUTANT_ID: empty value");
    }

    if value == "0" {
        return Ok(0);
    }

    if value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid TURTLES_MUTANT_ID: expected canonical base-10 integer");
    }

    let parsed = value
        .parse::<u32>()
        .map_err(|_| "invalid TURTLES_MUTANT_ID: integer overflow")?;

    if parsed > MAX_WORKSPACE_MUTANT_SITES {
        return Err("invalid TURTLES_MUTANT_ID: exceeds MAX_WORKSPACE_MUTANT_SITES");
    }

    Ok(parsed)
}

pub fn active_mutant() -> u32 {
    *ACTIVE_MUTANT.get_or_init(|| match std::env::var(MUTANT_ID_ENV) {
        Ok(raw) => match parse_mutant_id(Some(&raw)) {
            Ok(id) => id,
            Err(msg) => fail_closed(msg),
        },
        Err(VarError::NotPresent) => 0,
        Err(VarError::NotUnicode(_)) => {
            fail_closed("invalid TURTLES_MUTANT_ID: non-UTF-8 environment value")
        }
    })
}

pub fn record_reach(_id: u32) {}

fn fail_closed(msg: &'static str) -> ! {
    let _ = writeln!(io::stderr(), "turtles-runtime: {msg}");
    panic!("turtles-runtime: {msg}");
}

#[cfg(test)]
mod tests {
    use super::{MAX_WORKSPACE_MUTANT_SITES, parse_mutant_id, record_reach};

    #[test]
    fn valid_wire_values_parse_correctly() {
        assert_eq!(parse_mutant_id(None), Ok(0));
        assert_eq!(parse_mutant_id(Some("0")), Ok(0));
        assert_eq!(parse_mutant_id(Some("1")), Ok(1));
        assert_eq!(parse_mutant_id(Some("42")), Ok(42));
        assert_eq!(
            parse_mutant_id(Some("1000000")),
            Ok(MAX_WORKSPACE_MUTANT_SITES)
        );
    }

    #[test]
    fn malformed_wire_values_fail_closed() {
        let invalid = [
            "",
            "-1",
            "-0",
            "+1",
            "+0",
            " 1",
            "1 ",
            "1\n",
            "\t0",
            "00",
            "01",
            "abc",
            "0x10",
            "1_000",
            "1000001",
            "4294967296",
            "999999999999999999999999999",
        ];

        for raw in invalid {
            assert!(
                parse_mutant_id(Some(raw)).is_err(),
                "expected fail-closed error for {raw:?}"
            );
        }
    }

    #[test]
    fn record_reach_is_silent_noop() {
        record_reach(0);
        record_reach(1);
        record_reach(MAX_WORKSPACE_MUTANT_SITES);
    }
}
