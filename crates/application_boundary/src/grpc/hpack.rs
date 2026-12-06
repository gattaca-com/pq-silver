use super::huffman;

/// A header block that breaks RFC 7541, or uses the dynamic table this
/// decoder sizes to zero.
#[derive(Debug)]
pub(super) struct Malformed;

/// RFC 7541 Appendix A.
const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

pub(super) const METHOD_POST: usize = 3;
pub(super) const SCHEME_HTTP: usize = 6;
pub(super) const AUTHORITY: usize = 1;
pub(super) const PATH: usize = 4;
pub(super) const CONTENT_TYPE: usize = 31;

fn static_entry(index: usize) -> Result<(&'static [u8], &'static [u8]), Malformed> {
    index.checked_sub(1).and_then(|at| STATIC_TABLE.get(at)).copied().ok_or(Malformed)
}

/// An encoded header block. Strings are written raw, and no field enters the
/// peer's dynamic table.
#[derive(Default)]
pub(super) struct HeaderBlock(Vec<u8>);

impl HeaderBlock {
    pub(super) fn indexed(mut self, index: usize) -> Self {
        self.int(0x80, 7, index);
        self
    }

    pub(super) fn named(mut self, name_index: usize, value: &[u8]) -> Self {
        self.int(0x00, 4, name_index);
        self.string(value);
        self
    }

    /// Never indexed: the value may be a credential.
    pub(super) fn literal(mut self, name: &[u8], value: &[u8]) -> Self {
        self.0.push(0x10);
        self.string(name);
        self.string(value);
        self
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    fn string(&mut self, bytes: &[u8]) {
        self.int(0x00, 7, bytes.len());
        self.0.extend_from_slice(bytes);
    }

    fn int(&mut self, pattern: u8, prefix_bits: u32, mut value: usize) {
        let max = (1usize << prefix_bits) - 1;
        if value < max {
            self.0.push(pattern | value as u8);
            return;
        }
        self.0.push(pattern | max as u8);
        value -= max;
        while value >= 0x80 {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }
}

/// Decodes header blocks against a dynamic table of size zero, which the
/// connection's SETTINGS_HEADER_TABLE_SIZE imposes on the peer.
#[derive(Default)]
pub(super) struct Decoder {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Decoder {
    pub(super) fn decode(
        &mut self,
        block: &[u8],
        mut field: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), Malformed> {
        let mut block = Block(block);
        while let Some(&first) = block.0.first() {
            if first & 0x80 != 0 {
                let (name, value) = static_entry(block.int(7)?)?;
                field(name, value);
            } else if first & 0xe0 == 0x20 {
                // Dynamic table size update.
                if block.int(5)? != 0 {
                    return Err(Malformed);
                }
            } else {
                // With incremental indexing (01) the field would enter the
                // table, which holds nothing at size zero.
                let name_index = block.int(if first & 0x40 != 0 { 6 } else { 4 })?;
                let name = match name_index {
                    0 => {
                        block.string(&mut self.name)?;
                        &self.name
                    }
                    index => static_entry(index)?.0,
                };
                block.string(&mut self.value)?;
                field(name, &self.value);
            }
        }
        Ok(())
    }
}

/// The undecoded rest of a header block.
struct Block<'a>(&'a [u8]);

impl Block<'_> {
    fn byte(&mut self) -> Result<u8, Malformed> {
        let (&byte, rest) = self.0.split_first().ok_or(Malformed)?;
        self.0 = rest;
        Ok(byte)
    }

    fn int(&mut self, prefix_bits: u32) -> Result<usize, Malformed> {
        let max = (1usize << prefix_bits) - 1;
        let mut value = self.byte()? as usize & max;
        if value < max {
            return Ok(value);
        }
        // Four continuation bytes hold 28 bits, past any length or index a
        // frame can carry.
        for shift in [0, 7, 14, 21] {
            let byte = self.byte()?;
            value += ((byte & 0x7f) as usize) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Malformed)
    }

    fn string(&mut self, out: &mut Vec<u8>) -> Result<(), Malformed> {
        let coded = self.0.first().ok_or(Malformed)? & 0x80 != 0;
        let len = self.int(7)?;
        if len > self.0.len() {
            return Err(Malformed);
        }
        let (bytes, rest) = self.0.split_at(len);
        self.0 = rest;
        out.clear();
        if coded {
            huffman::decode(bytes, out)
        } else {
            out.extend_from_slice(bytes);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(block: &[u8]) -> Result<Vec<(String, String)>, Malformed> {
        let mut fields = Vec::new();
        Decoder::default().decode(block, |name, value| {
            let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
            fields.push((text(name), text(value)));
        })?;
        Ok(fields)
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|&(name, value)| (name.to_owned(), value.to_owned())).collect()
    }

    /// RFC 7541 Appendix C.4.1: indexed fields and a Huffman-coded value.
    #[test]
    fn rfc_request_decodes() {
        let block = hex::decode("828684418cf1e3c2e5f23a6ba0ab90f4ff").unwrap();
        assert_eq!(
            fields(&block).unwrap(),
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
    }

    #[test]
    fn encoded_blocks_decode() {
        let long = "v".repeat(300);
        let block = HeaderBlock::default()
            .indexed(METHOD_POST)
            .named(PATH, b"/pkg.Service/Method")
            .named(CONTENT_TYPE, b"application/grpc")
            .literal(b"authorization", long.as_bytes())
            .into_bytes();
        assert_eq!(
            fields(&block).unwrap(),
            pairs(&[
                (":method", "POST"),
                (":path", "/pkg.Service/Method"),
                ("content-type", "application/grpc"),
                ("authorization", &long),
            ])
        );
    }

    #[test]
    fn dynamic_table_use_is_malformed() {
        assert!(fields(&[0x80]).is_err(), "index zero");
        assert!(fields(&[0xbe]).is_err(), "index 62 is the first dynamic entry");
        assert!(fields(&[0x3f, 0xe1, 0x1f]).is_err(), "table resized to 4096");
        assert_eq!(fields(&[0x20, 0x88]).unwrap(), pairs(&[(":status", "200")]));
    }

    #[test]
    fn truncated_blocks_are_malformed() {
        let block = HeaderBlock::default().literal(b"grpc-status", b"14").into_bytes();
        for len in 1..block.len() {
            assert!(fields(&block[..len]).is_err(), "cut at {len}");
        }
        assert!(fields(&[0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err(), "length overflow");
    }
}
