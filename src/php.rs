//! PHP's `serialize()` and `unserialize()` for the scalars and arrays the permission cache holds,
//! so a PHP application and a Rust application can share the cached permissions.

use std::fmt::Write as _;

/// A PHP value: `null`, a scalar, or an ordered array.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<(Key, Value)>),
}

/// A PHP array key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Key {
    Int(i64),
    String(String),
}

impl From<&str> for Key {
    /// The key PHP uses for a string: an integer for a decimal integer string, as PHP casts
    /// `"1"` to `1`.
    fn from(key: &str) -> Self {
        let digits = key.strip_prefix('-').unwrap_or(key);
        let canonical = !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
            && key != "-0";

        match key.parse() {
            Ok(int) if canonical => Self::Int(int),
            _ => Self::String(key.to_owned()),
        }
    }
}

impl Value {
    /// A list: an array keyed `0`, `1`, `2`...
    pub(crate) fn list(items: impl IntoIterator<Item = Value>) -> Self {
        Self::Array(
            (0_i64..)
                .zip(items)
                .map(|(index, item)| (Key::Int(index), item))
                .collect(),
        )
    }

    /// The array's entries, or `None` for any other value.
    pub(crate) fn entries(&self) -> Option<&[(Key, Value)]> {
        match self {
            Self::Array(entries) => Some(entries),
            _ => None,
        }
    }

    /// The entry with the string key in an array.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        let key = Key::from(key);

        self.entries()?
            .iter()
            .find(|(entry, _)| *entry == key)
            .map(|(_, value)| value)
    }

    /// The value as an integer, accepting a decimal integer string as PHP's loose comparisons do.
    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(int) => Some(*int),
            Self::String(string) => string.parse().ok(),
            _ => None,
        }
    }

    /// The value as a string.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(string) => Some(string),
            _ => None,
        }
    }
}

/// `serialize($value)`.
pub(crate) fn serialize(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("N;"),
        Value::Bool(bool) => {
            let _ = write!(out, "b:{};", u8::from(*bool));
        }
        Value::Int(int) => {
            let _ = write!(out, "i:{int};");
        }
        Value::Float(float) => {
            let _ = write!(out, "d:{};", float_to_php(*float));
        }
        Value::String(string) => write_string(out, string),
        Value::Array(entries) => {
            let _ = write!(out, "a:{}:{{", entries.len());
            for (key, value) in entries {
                match key {
                    Key::Int(int) => {
                        let _ = write!(out, "i:{int};");
                    }
                    Key::String(string) => write_string(out, string),
                }
                write_value(out, value);
            }
            out.push('}');
        }
    }
}

fn write_string(out: &mut String, string: &str) {
    let _ = write!(out, "s:{}:\"{string}\";", string.len());
}

/// A float as `serialize()` writes it with `serialize_precision = -1`: the shortest digits that
/// read back as the same float, in exponent form below `1.0E-4` and from `1.0E+17`.
fn float_to_php(float: f64) -> String {
    if float.is_nan() {
        return "NAN".to_owned();
    }
    if float.is_infinite() {
        return if float > 0.0 { "INF" } else { "-INF" }.to_owned();
    }
    if float == 0.0 {
        return float.to_string();
    }

    let scientific = format!("{float:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or_default();
    let point = exponent + 1;

    if !(-3..=17).contains(&point) {
        let mantissa = if mantissa.contains('.') {
            mantissa.to_owned()
        } else {
            format!("{mantissa}.0")
        };
        let sign = if exponent < 0 { '-' } else { '+' };

        return format!("{mantissa}E{sign}{}", exponent.unsigned_abs());
    }

    float.to_string()
}

/// `unserialize($data)` for scalars and arrays, or `None` when the data isn't one complete value
/// of those types, such as a serialized object.
pub(crate) fn unserialize(data: &str) -> Option<Value> {
    let mut parser = Parser {
        data: data.as_bytes(),
        position: 0,
    };
    let value = parser.value()?;

    (parser.position == parser.data.len()).then_some(value)
}

struct Parser<'a> {
    data: &'a [u8],
    position: usize,
}

impl Parser<'_> {
    fn value(&mut self) -> Option<Value> {
        let kind = self.byte()?;

        if kind == b'N' {
            self.expect(b';')?;
            return Some(Value::Null);
        }

        self.expect(b':')?;

        match kind {
            b'b' => match self.until(b';')? {
                "0" => Some(Value::Bool(false)),
                "1" => Some(Value::Bool(true)),
                _ => None,
            },
            b'i' => self.until(b';')?.parse().ok().map(Value::Int),
            b'd' => self.float().map(Value::Float),
            b's' => {
                let string = self.string()?;
                self.expect(b';')?;
                Some(Value::String(string))
            }
            b'a' => self.array(),
            _ => None,
        }
    }

    fn float(&mut self) -> Option<f64> {
        match self.until(b';')? {
            "NAN" => Some(f64::NAN),
            "INF" => Some(f64::INFINITY),
            "-INF" => Some(f64::NEG_INFINITY),
            float => float.parse().ok(),
        }
    }

    fn string(&mut self) -> Option<String> {
        let length: usize = self.until(b':')?.parse().ok()?;
        self.expect(b'"')?;
        let end = self.position.checked_add(length)?;
        let bytes = self.data.get(self.position..end)?;
        let string = std::str::from_utf8(bytes).ok()?.to_owned();
        self.position = end;
        self.expect(b'"')?;

        Some(string)
    }

    fn array(&mut self) -> Option<Value> {
        let length: usize = self.until(b':')?.parse().ok()?;
        self.expect(b'{')?;

        let mut entries = Vec::with_capacity(length.min(1024));
        for _ in 0..length {
            let key = match self.byte()? {
                b'i' => {
                    self.expect(b':')?;
                    Key::Int(self.until(b';')?.parse().ok()?)
                }
                b's' => {
                    self.expect(b':')?;
                    let key = self.string()?;
                    self.expect(b';')?;
                    Key::String(key)
                }
                _ => return None,
            };
            entries.push((key, self.value()?));
        }

        self.expect(b'}')?;

        Some(Value::Array(entries))
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.position)?;
        self.position += 1;
        Some(byte)
    }

    fn expect(&mut self, expected: u8) -> Option<()> {
        (self.byte()? == expected).then_some(())
    }

    /// The text up to the delimiter, which it consumes.
    fn until(&mut self, delimiter: u8) -> Option<&str> {
        let start = self.position;
        let length = self.data.get(start..)?.iter().position(|byte| *byte == delimiter)?;
        self.position = start + length + 1;

        std::str::from_utf8(&self.data[start..start + length]).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_floats_as_php_does() {
        let cases = [
            (0.1, "0.1"),
            (1.0, "1"),
            (-2.5, "-2.5"),
            (1e25, "1.0E+25"),
            (1e-5, "1.0E-5"),
            (0.0001, "0.0001"),
            (1e15, "1000000000000000"),
            (1e16, "10000000000000000"),
            (1e17, "1.0E+17"),
            (123_456_789_012_345_678.0, "1.2345678901234568E+17"),
            (-0.0, "-0"),
            (f64::INFINITY, "INF"),
            (f64::NEG_INFINITY, "-INF"),
            (f64::NAN, "NAN"),
            (1.5e-7, "1.5E-7"),
            (0.300_000_000_000_000_04, "0.30000000000000004"),
        ];

        for (float, php) in cases {
            assert_eq!(serialize(&Value::Float(float)), format!("d:{php};"));
        }
    }

    #[test]
    fn serializes_arrays_as_php_does() {
        let array = Value::Array(vec![
            (Key::from("1"), Value::Int(1)),
            (Key::from("01"), Value::Int(2)),
            (Key::from("-5"), Value::Int(3)),
            (Key::from("é"), Value::String("ü".into())),
            (Key::Int(2), Value::Bool(true)),
            (Key::Int(3), Value::Null),
        ]);
        let php = r#"a:6:{i:1;i:1;s:2:"01";i:2;i:-5;i:3;s:2:"é";s:2:"ü";i:2;b:1;i:3;N;}"#;

        assert_eq!(serialize(&array), php);
        assert_eq!(unserialize(php), Some(array));
    }

    #[test]
    fn reads_strings_by_their_length_in_bytes() {
        assert_eq!(
            unserialize(r#"s:7:"a";b:"c";"#),
            Some(Value::String(r#"a";b:"c"#.into()))
        );
    }

    #[test]
    fn rejects_what_it_does_not_read() {
        for data in [
            "",
            r#"O:8:"stdClass":0:{}"#,
            r#"s:5:"abc";"#,
            "a:1:{i:0;i:1;",
            "i:1;i:2;",
            r#"{"permissions":[]}"#,
        ] {
            assert_eq!(unserialize(data), None, "{data}");
        }
    }
}
