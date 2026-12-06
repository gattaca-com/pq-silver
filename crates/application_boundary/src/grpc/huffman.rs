use super::hpack::Malformed;

const SYMBOLS: usize = 257;
const EOS: u16 = 256;
const MAX_LEN: usize = 30;

/// RFC 7541 Appendix B code length of each byte, then of EOS. The code is
/// canonical: within a length, codes ascend with the symbol.
#[rustfmt::skip]
const LENGTHS: [u8; SYMBOLS] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
     6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
     5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
    13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
     7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
    15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
     6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30,
];

struct Code {
    /// Symbols per code length.
    count: [u16; MAX_LEN + 1],
    /// Symbols in code order.
    ordered: [u16; SYMBOLS],
}

const CODE: Code = Code::canonical(&LENGTHS);

impl Code {
    const fn canonical(lengths: &[u8; SYMBOLS]) -> Self {
        let mut count = [0u16; MAX_LEN + 1];
        let mut symbol = 0;
        while symbol < SYMBOLS {
            count[lengths[symbol] as usize] += 1;
            symbol += 1;
        }
        let mut next = [0usize; MAX_LEN + 1];
        let mut len = 1;
        while len <= MAX_LEN {
            next[len] = next[len - 1] + count[len - 1] as usize;
            len += 1;
        }
        let mut ordered = [0u16; SYMBOLS];
        let mut symbol = 0;
        while symbol < SYMBOLS {
            let len = lengths[symbol] as usize;
            ordered[next[len]] = symbol as u16;
            next[len] += 1;
            symbol += 1;
        }
        Self { count, ordered }
    }
}

/// Appends the bytes `src` codes. One bit a step: a response carries a few
/// dozen coded bytes.
pub(super) fn decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), Malformed> {
    // `code` is the `len` bits read of the current symbol. `first` is the
    // lowest code of that length, held by `CODE.ordered[index]`.
    let (mut code, mut len) = (0u32, 0usize);
    let (mut first, mut index) = (0u32, 0usize);
    for &byte in src {
        for bit in (0..8).rev() {
            code = code << 1 | (byte >> bit & 1) as u32;
            len += 1;
            let count = CODE.count[len] as u32;
            if code - first >= count {
                index += count as usize;
                first = (first + count) << 1;
                continue;
            }
            let symbol = CODE.ordered[index + (code - first) as usize];
            if symbol == EOS {
                return Err(Malformed);
            }
            out.push(symbol as u8);
            (code, len, first, index) = (0, 0, 0, 0);
        }
    }
    // Padding is under a byte of EOS's leading bits, all ones.
    let padded = len < 8 && code == (1 << len) - 1;
    if padded { Ok(()) } else { Err(Malformed) }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::grpc) fn encode(src: &[u8]) -> Vec<u8> {
        let mut codes = [0u32; SYMBOLS];
        let (mut code, mut len) = (0u32, LENGTHS[CODE.ordered[0] as usize]);
        for &symbol in &CODE.ordered {
            let symbol_len = LENGTHS[symbol as usize];
            code <<= symbol_len - len;
            len = symbol_len;
            codes[symbol as usize] = code;
            code += 1;
        }

        let mut out = Vec::new();
        let (mut pending, mut bits) = (0u64, 0u32);
        for &byte in src {
            let len = LENGTHS[byte as usize] as u32;
            pending = pending << len | codes[byte as usize] as u64;
            bits += len;
            while bits >= 8 {
                bits -= 8;
                out.push((pending >> bits) as u8);
            }
        }
        if bits > 0 {
            out.push((pending << (8 - bits)) as u8 | (0xff >> bits));
        }
        out
    }

    fn decoded(src: &[u8]) -> Result<Vec<u8>, Malformed> {
        let mut out = Vec::new();
        decode(src, &mut out).map(|()| out)
    }

    /// RFC 7541 Appendix C.4 and C.6.
    #[test]
    fn rfc_strings_decode() {
        let vectors: [(&str, &[u8]); 5] = [
            ("f1e3c2e5f23a6ba0ab90f4ff", b"www.example.com"),
            ("a8eb10649cbf", b"no-cache"),
            ("25a849e95bb8e8b4bf", b"custom-value"),
            ("6402", b"302"),
            ("aec3771a4b", b"private"),
        ];
        for (coded, plain) in vectors {
            assert_eq!(decoded(&hex::decode(coded).unwrap()).unwrap(), plain);
        }
    }

    #[test]
    fn every_byte_value_round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decoded(&encode(&all)).unwrap(), all);
    }

    #[test]
    fn eos_and_bad_padding_are_malformed() {
        assert!(decoded(&[0xff; 4]).is_err(), "30 ones are EOS");
        assert!(decoded(&[0xff]).is_err(), "a byte of padding");
        // '0' is 00000: its three padding bits must be ones.
        assert!(decoded(&[0b0000_0000]).is_err());
        assert_eq!(decoded(&[0b0000_0111]).unwrap(), b"0");
    }
}
