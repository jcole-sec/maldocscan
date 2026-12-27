//! Decodes the data of a stream: undoes the filters that its dictionary names.
//!
//! The filters that pack text are here: Flate, LZW, ASCII85, ASCIIHex and run-length. Those for
//! pictures (DCT, JPX, JBIG2, CCITT fax) are not, as their result is not text to search in.

/// Undoes the named filters in their order. `limit` is the most bytes that any step may give.
/// The error says which filter could not be undone.
pub fn decode(data: &[u8], filters: &[String], limit: usize) -> Result<Vec<u8>, String> {
    let mut decoded = data.to_vec();
    for filter in filters {
        decoded = match filter.as_str() {
            "/FlateDecode" | "/Fl" => flate(&decoded, limit),
            "/LZWDecode" | "/LZW" => lzw(&decoded, limit),
            "/ASCII85Decode" | "/A85" => ascii85(&decoded),
            "/ASCIIHexDecode" | "/AHx" => Some(ascii_hex(&decoded)),
            "/RunLengthDecode" | "/RL" => Some(run_length(&decoded, limit)),
            _ => return Err(format!("filter {filter} is not read")),
        }
        .ok_or_else(|| format!("the data of filter {filter} is damaged"))?;
        if decoded.len() > limit {
            return Err(format!(
                "the data of filter {filter} is larger than {limit} bytes"
            ));
        }
    }
    Ok(decoded)
}

/// Inflates zlib data. Data that is cut short or damaged gives what could be read before the
/// damage, since a broken end is common in files that were made to mislead.
fn flate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    inflate(data, limit, true)
}

/// Inflates deflated data, with a zlib header before it or without one as in a ZIP file. The
/// data may go on after the end of the deflated part. The result has at most one byte more than
/// the limit, which shows that the limit was passed.
pub fn inflate(data: &[u8], limit: usize, zlib: bool) -> Option<Vec<u8>> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;

    let header = if zlib {
        inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
    } else {
        0
    };
    let flags = header | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut state = Box::<DecompressorOxide>::default();
    // One byte more than the limit can be written, which shows that the limit was passed
    let mut decoded = vec![0u8; data.len().saturating_mul(2).max(1024).min(limit + 1)];
    let (mut read, mut written) = (0, 0);
    let complete = loop {
        let (status, used, given) =
            decompress(&mut state, &data[read..], &mut decoded, written, flags);
        read += used;
        written += given;
        match status {
            TINFLStatus::Done => break true,
            TINFLStatus::HasMoreOutput if decoded.len() <= limit => {
                let larger = decoded.len().saturating_mul(2).min(limit + 1);
                decoded.resize(larger, 0);
            }
            _ => break false,
        }
    };
    decoded.truncate(written);
    (complete || !decoded.is_empty()).then_some(decoded)
}

/// LZW as PDF uses it: codes of 9 to 12 bits with the first bit first, 256 to clear the table,
/// 257 to end, and the code length growing one code early.
/// Unpacks a gzip file: a header, whose length its flags tell, and then packed data.
pub fn gunzip(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    if !data.starts_with(&[0x1f, 0x8b, 8]) {
        return None;
    }
    let flags = *data.get(3)?;
    let mut at = 10;
    if flags & 0x04 != 0 {
        let extra = data.get(at..at + 2)?;
        at += 2 + u16::from_le_bytes([extra[0], extra[1]]) as usize;
    }
    for flag in [0x08, 0x10] {
        if flags & flag != 0 {
            at += data.get(at..)?.iter().position(|&byte| byte == 0)? + 1;
        }
    }
    if flags & 0x02 != 0 {
        at += 2;
    }
    inflate(data.get(at..)?, limit, false)
}

fn lzw(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    const CLEAR: usize = 256;
    const END: usize = 257;
    let mut table: Vec<Vec<u8>> = Vec::new();
    let reset = |table: &mut Vec<Vec<u8>>| {
        table.clear();
        table.extend((0..=255u8).map(|byte| vec![byte]));
        table.push(Vec::new()); // clear
        table.push(Vec::new()); // end
    };
    reset(&mut table);

    let mut decoded = Vec::new();
    let mut previous: Option<Vec<u8>> = None;
    let (mut bits, mut held, mut width) = (0u32, 0u32, 9u32);
    for &byte in data {
        bits = (bits << 8) | byte as u32;
        held += 8;
        while held >= width {
            let code = ((bits >> (held - width)) & ((1 << width) - 1)) as usize;
            held -= width;
            if code == END {
                return Some(decoded);
            }
            if code == CLEAR {
                reset(&mut table);
                width = 9;
                previous = None;
                continue;
            }
            let entry = match (&previous, table.get(code)) {
                (_, Some(entry)) if code != CLEAR && code != END => entry.clone(),
                // The one code that may be used before it is in the table
                (Some(previous), None) if code == table.len() => {
                    let mut entry = previous.clone();
                    entry.push(previous[0]);
                    entry
                }
                _ => {
                    return if decoded.is_empty() {
                        None
                    } else {
                        Some(decoded)
                    }
                }
            };
            decoded.extend_from_slice(&entry);
            if decoded.len() > limit {
                return Some(decoded);
            }
            if let Some(mut longer) = previous.take() {
                if table.len() < 4096 {
                    longer.push(entry[0]);
                    table.push(longer);
                }
            }
            previous = Some(entry);
            width = match table.len() {
                length if length >= 2047 => 12,
                length if length >= 1023 => 11,
                length if length >= 511 => 10,
                _ => 9,
            };
        }
    }
    Some(decoded)
}

/// ASCII85: five characters from `!` to `u` stand for four bytes, `z` for four zero bytes, and
/// `~>` ends the data.
fn ascii85(data: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut group: Vec<u8> = Vec::with_capacity(5);
    let data = data.strip_prefix(b"<~").unwrap_or(data);
    for &byte in data {
        match byte {
            b'~' => break,
            b'z' if group.is_empty() => decoded.extend_from_slice(&[0; 4]),
            b'!'..=b'u' => {
                group.push(byte - b'!');
                if group.len() == 5 {
                    let value = group
                        .iter()
                        .fold(0u64, |value, &digit| value * 85 + digit as u64);
                    decoded.extend_from_slice(&u32::try_from(value).ok()?.to_be_bytes());
                    group.clear();
                }
            }
            byte if byte.is_ascii_whitespace() || byte == 0 => {}
            _ => return None,
        }
    }
    // A last group of two to four characters stands for one to three bytes
    if group.len() == 1 {
        return None;
    }
    if !group.is_empty() {
        let bytes = group.len() - 1;
        group.resize(5, 84);
        let value = group
            .iter()
            .fold(0u64, |value, &digit| value * 85 + digit as u64);
        decoded.extend_from_slice(&u32::try_from(value).ok()?.to_be_bytes()[..bytes]);
    }
    Some(decoded)
}

/// ASCIIHex: two hex digits stand for one byte, `>` ends the data, and other characters are
/// passed over, as readers do.
fn ascii_hex(data: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = data
        .iter()
        .take_while(|&&byte| byte != b'>')
        .filter_map(|&byte| (byte as char).to_digit(16))
        .map(|digit| digit as u8)
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] * 16 + pair.get(1).copied().unwrap_or(0))
        .collect()
}

/// Run-length: a length byte below 128 is followed by that many bytes plus one to copy, one
/// above 128 by one byte to repeat 257 minus that many times, and 128 ends the data.
fn run_length(data: &[u8], limit: usize) -> Vec<u8> {
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < data.len() && decoded.len() <= limit {
        let length = data[at] as usize;
        at += 1;
        if length == 128 {
            break;
        }
        if length < 128 {
            let end = (at + length + 1).min(data.len());
            decoded.extend_from_slice(&data[at..end]);
            at = end;
        } else if let Some(&byte) = data.get(at) {
            decoded.extend(std::iter::repeat_n(byte, 257 - length));
            at += 1;
        }
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 1 << 20;

    fn names(filters: &[&str]) -> Vec<String> {
        filters.iter().map(|filter| filter.to_string()).collect()
    }

    /// "hello hello hello hello" as zlib data.
    const HELLO_FLATE: &[u8] = &[
        0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01, 0x68, 0x03, 0x08,
        0xb1,
    ];

    #[test]
    fn flate_data_is_inflated() {
        assert_eq!(
            decode(HELLO_FLATE, &names(&["/FlateDecode"]), LIMIT).unwrap(),
            b"hello hello hello hello"
        );
        assert_eq!(
            decode(HELLO_FLATE, &names(&["/Fl"]), LIMIT).unwrap(),
            b"hello hello hello hello"
        );
    }

    #[test]
    fn damaged_flate_data_gives_what_could_be_read() {
        let cut = &HELLO_FLATE[..HELLO_FLATE.len() - 6];
        let decoded = decode(cut, &names(&["/FlateDecode"]), LIMIT).unwrap();
        assert!(decoded.starts_with(b"hello"), "{decoded:?}");
        assert!(decode(b"not zlib data", &names(&["/FlateDecode"]), LIMIT).is_err());
    }

    #[test]
    fn a_result_over_the_limit_is_refused() {
        assert!(decode(HELLO_FLATE, &names(&["/FlateDecode"]), 8).is_err());
        assert!(decode(b"68656c6c6f>", &names(&["/ASCIIHexDecode"]), 3).is_err());
    }

    #[test]
    fn ascii_hex_is_decoded() {
        assert_eq!(
            decode(
                b"68 65 6C\n6c 6F>ignored",
                &names(&["/ASCIIHexDecode"]),
                LIMIT
            )
            .unwrap(),
            b"hello"
        );
        // A last single digit stands for that digit and a zero
        assert_eq!(decode(b"414>", &names(&["/AHx"]), LIMIT).unwrap(), b"A@");
    }

    #[test]
    fn ascii85_is_decoded() {
        assert_eq!(
            decode(b"BOu!rD]j7BEbo7~>", &names(&["/ASCII85Decode"]), LIMIT).unwrap(),
            b"hello world"
        );
        assert_eq!(
            decode(b"<~BOu!r\nD]j7B Ebo7~>", &names(&["/A85"]), LIMIT).unwrap(),
            b"hello world"
        );
        assert_eq!(
            decode(b"z!!~>", &names(&["/ASCII85Decode"]), LIMIT).unwrap(),
            [0, 0, 0, 0, 0]
        );
        assert!(decode(b"BOu!r{", &names(&["/ASCII85Decode"]), LIMIT).is_err());
    }

    #[test]
    fn run_length_is_decoded() {
        // Copy 3 bytes, repeat one byte 4 times, end
        assert_eq!(
            decode(
                &[2, b'a', b'b', b'c', 253, b'x', 128, b'y'],
                &names(&["/RunLengthDecode"]),
                LIMIT
            )
            .unwrap(),
            b"abcxxxx"
        );
    }

    #[test]
    fn lzw_is_decoded() {
        // The example of the PDF specification: 45 45 45 45 45 65 45 45 45 66
        let data = [0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01];
        assert_eq!(
            decode(&data, &names(&["/LZWDecode"]), LIMIT).unwrap(),
            [45, 45, 45, 45, 45, 65, 45, 45, 45, 66]
        );
    }

    #[test]
    fn filters_are_undone_in_their_order() {
        let hex: String = HELLO_FLATE
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let decoded = decode(
            hex.as_bytes(),
            &names(&["/ASCIIHexDecode", "/FlateDecode"]),
            LIMIT,
        )
        .unwrap();
        assert_eq!(decoded, b"hello hello hello hello");
    }

    #[test]
    fn a_filter_for_pictures_is_not_read() {
        let error = decode(b"data", &names(&["/DCTDecode"]), LIMIT).unwrap_err();
        assert!(error.contains("/DCTDecode"), "{error}");
        assert_eq!(decode(b"data", &[], LIMIT).unwrap(), b"data");
    }
}
