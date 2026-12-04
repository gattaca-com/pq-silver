//! Protobuf wire format for the OTLP logs messages the exporter sends, and
//! for the acknowledgement it reads.

const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const DELIMITED: u8 = 2;
const FIXED32: u8 = 5;

// AnyValue
const STRING_VALUE: u32 = 1;
const INT_VALUE: u32 = 3;
const ARRAY_VALUE: u32 = 5;
const KVLIST_VALUE: u32 = 6;

pub(super) fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub(super) fn varint_len(value: u64) -> usize {
    (64 - (value | 1).leading_zeros() as usize).div_ceil(7)
}

fn tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, u64::from(field) << 3 | u64::from(wire));
}

pub(super) fn uint(out: &mut Vec<u8>, field: u32, value: u64) {
    tag(out, field, VARINT);
    varint(out, value);
}

pub(super) fn fixed64(out: &mut Vec<u8>, field: u32, value: u64) {
    tag(out, field, FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    delimiter(out, field, value.len());
    out.extend_from_slice(value);
}

/// The head of a length-delimited field whose `len` bytes the caller writes.
pub(super) fn delimiter(out: &mut Vec<u8>, field: u32, len: usize) {
    tag(out, field, DELIMITED);
    varint(out, len as u64);
}

/// A sub-message of a length unknown until `body` wrote it. The length is
/// inserted after, which moves the body: for records, not for batches.
pub(super) fn message(out: &mut Vec<u8>, field: u32, body: impl FnOnce(&mut Vec<u8>)) {
    tag(out, field, DELIMITED);
    let start = out.len();
    body(out);
    let mut len = Vec::with_capacity(5);
    varint(&mut len, (out.len() - start) as u64);
    out.splice(start..start, len);
}

/// Writes `KeyValue`s as the repeated field `field` of the enclosing message.
pub(super) struct KeyValues<'a> {
    out: &'a mut Vec<u8>,
    field: u32,
}

impl<'a> KeyValues<'a> {
    pub(super) fn new(out: &'a mut Vec<u8>, field: u32) -> Self {
        Self { out, field }
    }

    pub(super) fn str(&mut self, key: &str, value: &str) {
        self.entry(key, |any| bytes(any, STRING_VALUE, value.as_bytes()));
    }

    pub(super) fn int(&mut self, key: &str, value: u64) {
        self.entry(key, |any| uint(any, INT_VALUE, value));
    }

    /// A decimal string: the contract's form for nanosecond counts.
    pub(super) fn decimal(&mut self, key: &str, value: u64) {
        let mut digits = [0; 20];
        let mut at = digits.len();
        let mut rest = value;
        loop {
            at -= 1;
            digits[at] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        self.entry(key, |any| bytes(any, STRING_VALUE, &digits[at..]));
    }

    /// Lowercase hex after `0x`.
    pub(super) fn hex(&mut self, key: &str, value: &[u8]) {
        self.entry(key, |any| {
            delimiter(any, STRING_VALUE, 2 + 2 * value.len());
            any.extend_from_slice(b"0x");
            for byte in value {
                any.extend(
                    [byte >> 4, byte & 0xf].map(|nibble| b"0123456789abcdef"[nibble as usize]),
                );
            }
        });
    }

    pub(super) fn map(&mut self, key: &str, body: impl FnOnce(&mut KeyValues)) {
        self.entry(key, |any| {
            message(any, KVLIST_VALUE, |list| body(&mut KeyValues::new(list, 1)))
        });
    }

    pub(super) fn list(&mut self, key: &str, body: impl FnOnce(&mut Values)) {
        self.entry(key, |any| message(any, ARRAY_VALUE, |array| body(&mut Values(array))));
    }

    fn entry(&mut self, key: &str, value: impl FnOnce(&mut Vec<u8>)) {
        message(self.out, self.field, |pair| {
            bytes(pair, 1, key.as_bytes());
            message(pair, 2, value);
        });
    }
}

/// Writes the `AnyValue`s of an `ArrayValue`.
pub(super) struct Values<'a>(&'a mut Vec<u8>);

impl Values<'_> {
    pub(super) fn int(&mut self, value: u64) {
        message(self.0, 1, |any| uint(any, INT_VALUE, value));
    }

    pub(super) fn str(&mut self, value: &str) {
        message(self.0, 1, |any| bytes(any, STRING_VALUE, value.as_bytes()));
    }

    pub(super) fn map(&mut self, body: impl FnOnce(&mut KeyValues)) {
        message(self.0, 1, |any| {
            message(any, KVLIST_VALUE, |list| body(&mut KeyValues::new(list, 1)))
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Malformed;

/// The count a partial success carries: `rejected_log_records` of an
/// `ExportLogsServiceResponse`, `rejected_data_points` of an
/// `ExportMetricsServiceResponse`. Zero when unset.
pub(super) fn rejected_count(response: &[u8]) -> Result<i64, Malformed> {
    let mut rejected = 0;
    let mut fields = Fields(response);
    while let Some(field) = fields.next()? {
        let (1, Value::Delimited(partial_success)) = field else { continue };
        let mut fields = Fields(partial_success);
        while let Some(field) = fields.next()? {
            if let (1, Value::Varint(count)) = field {
                rejected = count as i64;
            }
        }
    }
    Ok(rejected)
}

enum Value<'a> {
    Varint(u64),
    Delimited(&'a [u8]),
    Fixed,
}

/// The undecoded rest of a message.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next(&mut self) -> Result<Option<(u64, Value<'a>)>, Malformed> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let tag = self.varint()?;
        let value = match (tag & 7) as u8 {
            VARINT => Value::Varint(self.varint()?),
            DELIMITED => {
                let len = usize::try_from(self.varint()?).map_err(|_| Malformed)?;
                Value::Delimited(self.take(len)?)
            }
            FIXED64 => self.take(8).map(|_| Value::Fixed)?,
            FIXED32 => self.take(4).map(|_| Value::Fixed)?,
            _ => return Err(Malformed),
        };
        Ok(Some((tag >> 3, value)))
    }

    fn varint(&mut self) -> Result<u64, Malformed> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.0.split_first().ok_or(Malformed)?;
            self.0 = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Malformed)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Malformed)?;
        self.0 = rest;
        Ok(taken)
    }
}

/// Reads back what this module writes.
#[cfg(test)]
pub(super) mod decoded {
    use std::collections::BTreeMap;

    use super::{Fields, Value};

    #[derive(Debug, PartialEq)]
    pub(in crate::telemetry) enum Any {
        Str(String),
        Int(u64),
        List(Vec<Any>),
        Map(BTreeMap<String, Any>),
    }

    impl Any {
        pub(in crate::telemetry) fn str(&self) -> &str {
            let Self::Str(value) = self else { panic!("{self:?} is no string") };
            value
        }

        pub(in crate::telemetry) fn get(&self, key: &str) -> &Any {
            let Self::Map(map) = self else { panic!("{self:?} is no map") };
            map.get(key).unwrap_or_else(|| panic!("no {key} in {map:?}"))
        }

        pub(in crate::telemetry) fn has(&self, key: &str) -> bool {
            let Self::Map(map) = self else { panic!("{self:?} is no map") };
            map.contains_key(key)
        }
    }

    /// The fields of `message`, with each length-delimited value's bytes.
    pub(in crate::telemetry) fn fields(message: &[u8]) -> Vec<(u64, &[u8])> {
        let mut fields = Fields(message);
        let mut out = Vec::new();
        while let Some((field, value)) = fields.next().expect("well-formed") {
            if let Value::Delimited(bytes) = value {
                out.push((field, bytes));
            }
        }
        out
    }

    /// The `KeyValue`s that are field `field` of `message`.
    pub(in crate::telemetry) fn key_values(message: &[u8], field: u64) -> BTreeMap<String, Any> {
        let mut map = BTreeMap::new();
        for (_, pair) in fields(message).into_iter().filter(|(at, _)| *at == field) {
            let parts = fields(pair);
            let key = String::from_utf8(parts[0].1.to_vec()).expect("utf-8 key");
            assert!(map.insert(key, any(parts[1].1)).is_none(), "duplicate key");
        }
        map
    }

    fn any(value: &[u8]) -> Any {
        let mut fields = Fields(value);
        match fields.next().expect("well-formed").expect("a set value") {
            (1, Value::Delimited(text)) => Any::Str(String::from_utf8(text.to_vec()).unwrap()),
            (3, Value::Varint(int)) => Any::Int(int),
            (5, Value::Delimited(array)) => {
                Any::List(self::fields(array).into_iter().map(|(_, value)| any(value)).collect())
            }
            (6, Value::Delimited(list)) => Any::Map(key_values(list, 1)),
            (field, _) => panic!("AnyValue field {field}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_len_matches_the_encoding() {
        for value in [0, 1, 127, 128, 16_383, 16_384, u64::from(u32::MAX), u64::MAX] {
            let mut out = Vec::new();
            varint(&mut out, value);
            assert_eq!(out.len(), varint_len(value), "{value}");
        }
    }

    #[test]
    fn key_values_encode_typed_any_values() {
        let mut out = Vec::new();
        let mut attributes = KeyValues::new(&mut out, 6);
        attributes.int("n", 300);
        attributes.decimal("t", 1_800_000_000_000_000_000);
        attributes.hex("r", &[0xab, 0x01]);
        attributes.map("m", |map| map.str("k", "v"));
        attributes.list("l", |list| list.int(7));
        let expected = [
            // key: "n" value { int_value: 300 }
            "32080a016e120318ac02",
            // key: "t" value { string_value: "1800000000000000000" }
            "321a0a017412150a1331383030303030303030303030303030303030",
            // key: "r" value { string_value: "0xab01" }
            "320d0a017212080a06307861623031",
            // key: "m" value { kvlist_value { values { key: "k" value { string_value: "v" } } } }
            "32110a016d120c320a0a080a016b12030a0176",
            // key: "l" value { array_value { values { int_value: 7 } } }
            "320b0a016c12062a040a021807",
        ];
        assert_eq!(hex::encode(&out), expected.concat());
    }

    #[test]
    fn acknowledgement_decodes() {
        assert_eq!(rejected_count(&[]), Ok(0));
        // partial_success { rejected_log_records: 3, error_message: "no" }
        assert_eq!(rejected_count(&hex::decode("0a06080312026e6f").unwrap()), Ok(3));
        // rejected_log_records: -1
        let negative = hex::decode("0a0b08ffffffffffffffffff01").unwrap();
        assert_eq!(rejected_count(&negative), Ok(-1));
        assert_eq!(rejected_count(&[0x0a, 0x05, 0x08]), Err(Malformed));
        assert_eq!(rejected_count(&[0x0f]), Err(Malformed));
    }
}
