//! RFC 8785 JSON Canonicalization Scheme for the value subset QLP-001 permits.
//! Numbers: only integers in the IEEE-754 safe range (|n| <= 2^53 - 1); anything
//! else is rejected rather than approximated. Strings are escaped exactly as
//! ECMAScript `JSON.stringify` does; object keys are sorted by UTF-16 code units.
use serde_json::Value;

pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JcsError {
    #[error("non-integer or out-of-range number is not permitted in QLP-001")]
    Number,
}

pub fn canonicalize(v: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write(v, &mut out)?;
    Ok(out)
}

fn write(v: &Value, out: &mut String) -> Result<(), JcsError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > MAX_SAFE_INTEGER {
                    return Err(JcsError::Number);
                }
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > MAX_SAFE_INTEGER {
                    return Err(JcsError::Number);
                }
                out.push_str(&i.to_string());
            } else {
                return Err(JcsError::Number);
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write(&m[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0A}' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\u{0D}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn rfc8785_ordering_and_escaping() {
        // Key order by UTF-16 code units: "\u{20ac}" (U+20AC) sorts before "\u{1f600}" (surrogates D83D..)
        let v = json!({"b": 1, "a": [true, null, "x\n\u{1}\"/"], "\u{1f600}": 0, "\u{20ac}": -5});
        assert_eq!(
            canonicalize(&v).unwrap(),
            "{\"a\":[true,null,\"x\\n\\u0001\\\"/\"],\"b\":1,\"\u{20ac}\":-5,\"\u{1f600}\":0}"
        );
    }
    #[test]
    fn rejects_floats_and_unsafe_integers() {
        assert_eq!(canonicalize(&json!(1.5)), Err(JcsError::Number));
        assert_eq!(
            canonicalize(&json!(9007199254740992u64)),
            Err(JcsError::Number)
        );
        assert!(canonicalize(&json!(9007199254740991u64)).is_ok());
    }
}
