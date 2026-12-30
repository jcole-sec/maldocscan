//! Looks for the marks of machine code (shellcode) and of content that is hidden with a
//! one-byte XOR key.
//!
//! Whatever it is for, shellcode has to do a few things first: find out where in memory it
//! is (the call followed by a pop that is called GetEIP), and find the libraries of Windows
//! through the process environment block. The bytes of these steps are searched for here, as
//! they are and with every one-byte XOR key. A program that is hidden with such a key is
//! found by the text every Windows program has at its start.
//!
//! Two bytes that are XORed with the same key have the same difference as before. So the
//! differences of neighbouring bytes are compared, which finds a pattern under every key in
//! one pass.

use crate::document::DocumentFeatures;
use std::sync::OnceLock;

/// The most bytes of one piece of data that are searched.
const MOST_SEARCHED: usize = 8 << 20;
/// How long a pattern has to be to count alone when it is found under a key.
const LONG: usize = 8;
/// The text at the start of every Windows program.
const PROGRAM_TEXT: &[u8] = b"This program cannot be run in DOS mode";

/// The patterns: what each is, and its bytes. The byte `0x58` in a pattern with `pop` stands
/// for each of the eight registers.
const PATTERNS: &[(&str, &[u8], bool)] = &[
    // call to the next instruction, then pop
    ("GetEIP (call, pop)", &[0xe8, 0, 0, 0, 0, 0x58], true),
    // jmp, pop, jmp, call back
    (
        "GetEIP (jmp, call, pop)",
        &[0xeb, 0x03, 0x58, 0xeb, 0x05, 0xe8, 0xf8, 0xff, 0xff, 0xff],
        true,
    ),
    // fnstenv [esp-0xc], then pop
    ("GetEIP (fnstenv)", &[0xd9, 0x74, 0x24, 0xf4, 0x58], true),
    // mov eax, fs:[0x30]
    ("find kernel32 (PEB)", &[0x64, 0xa1, 0x30, 0, 0, 0], false),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x1d, 0x30, 0, 0, 0],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x0d, 0x30, 0, 0, 0],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x15, 0x30, 0, 0, 0],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x35, 0x30, 0, 0, 0],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x3d, 0x30, 0, 0, 0],
        false,
    ),
    // mov reg, fs:[reg+0x30]; mov reg, [reg+0xc]
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x40, 0x30, 0x8b, 0x40, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x52, 0x30, 0x8b, 0x52, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x5b, 0x30, 0x8b, 0x5b, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x49, 0x30, 0x8b, 0x49, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x76, 0x30, 0x8b, 0x76, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x71, 0x30, 0x8b, 0x76, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x43, 0x30, 0x8b, 0x40, 0x0c],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x64, 0x8b, 0x50, 0x30, 0x8b, 0x52, 0x0c],
        false,
    ),
    // push 0x30; pop reg; mov reg, fs:[reg]
    (
        "find kernel32 (PEB)",
        &[0x6a, 0x30, 0x58, 0x64, 0x8b, 0x00],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x6a, 0x30, 0x59, 0x64, 0x8b, 0x09],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x6a, 0x30, 0x5b, 0x64, 0x8b, 0x03],
        false,
    ),
    (
        "find kernel32 (PEB)",
        &[0x6a, 0x30, 0x5e, 0x64, 0x8b, 0x06],
        false,
    ),
    // mov rdx, gs:[rdx+0x60]; mov rdx, [rdx+0x18]; mov rdx, [rdx+0x20]
    (
        "find kernel32 (PEB, 64 bit)",
        &[0x65, 0x48, 0x8b, 0x52, 0x60, 0x48, 0x8b, 0x52, 0x18],
        false,
    ),
    (
        "find kernel32 (PEB, 64 bit)",
        &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0],
        false,
    ),
    // cld; and rsp, -16; call
    (
        "start of a common loader (64 bit)",
        &[0xfc, 0x48, 0x83, 0xe4, 0xf0, 0xe8],
        false,
    ),
    // cld; call; pushad; mov ebp, esp
    (
        "start of a common loader",
        &[0xfc, 0xe8, 0x82, 0, 0, 0, 0x60, 0x89, 0xe5],
        false,
    ),
    (
        "start of a common loader",
        &[0xfc, 0xe8, 0x89, 0, 0, 0, 0x60, 0x89, 0xe5],
        false,
    ),
    (
        "start of a common loader",
        &[0xfc, 0xe8, 0x8f, 0, 0, 0, 0x60, 0x89, 0xe5],
        false,
    ),
];

/// One pattern that was found.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub what: &'static str,
    /// Where in the data it is.
    pub at: usize,
    /// The XOR key under which it was found. Zero: as it is.
    pub key: u8,
    length: usize,
}

struct Pattern {
    what: &'static str,
    bytes: Vec<u8>,
    differences: Vec<u8>,
}

fn differences(bytes: &[u8]) -> Vec<u8> {
    bytes.windows(2).map(|pair| pair[0] ^ pair[1]).collect()
}

/// The patterns with each register filled in, listed by the first of their differences.
fn patterns() -> &'static Vec<Vec<Pattern>> {
    static ALL: OnceLock<Vec<Vec<Pattern>>> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut all: Vec<Vec<Pattern>> = (0..256).map(|_| Vec::new()).collect();
        for (what, bytes, with_register) in PATTERNS {
            let registers: &[u8] = match with_register {
                true => &[0, 1, 2, 3, 5, 6, 7],
                false => &[0],
            };
            for register in registers {
                let mut bytes = bytes.to_vec();
                if *with_register {
                    for byte in bytes.iter_mut().filter(|byte| **byte == 0x58) {
                        *byte += register;
                    }
                }
                let differences = differences(&bytes);
                all[differences[0] as usize].push(Pattern {
                    what,
                    bytes,
                    differences,
                });
            }
        }
        all
    })
}

/// The patterns of shellcode in the data, as they are and under a one-byte XOR key. A
/// pattern under a key counts if it is long or if the key has another pattern as well.
pub fn scan(data: &[u8]) -> Vec<Hit> {
    let data = &data[..data.len().min(MOST_SEARCHED)];
    if data.len() < 6 {
        return Vec::new();
    }
    let changes = differences(data);
    let patterns = patterns();
    let mut hits: Vec<Hit> = Vec::new();
    for (at, change) in changes.iter().enumerate() {
        for pattern in &patterns[*change as usize] {
            if changes[at..].starts_with(&pattern.differences) {
                hits.push(Hit {
                    what: pattern.what,
                    at,
                    key: data[at] ^ pattern.bytes[0],
                    length: pattern.bytes.len(),
                });
            }
        }
        if hits.len() >= 64 {
            break;
        }
    }
    let kept: Vec<Hit> = hits
        .iter()
        .filter(|hit| {
            hit.key == 0 && hit.length >= 6
                || hit.length >= LONG
                || hits.iter().any(|other| {
                    other.key == hit.key && other.at != hit.at && other.what != hit.what
                })
        })
        .cloned()
        .collect();
    kept
}

/// Where `needle` is in the data under a one-byte XOR key, and the key. Zero: as it is.
pub fn under_key(data: &[u8], needle: &[u8]) -> Option<(usize, u8)> {
    let data = &data[..data.len().min(MOST_SEARCHED)];
    if needle.len() < 2 || data.len() < needle.len() {
        return None;
    }
    let wanted = differences(needle);
    let changes = differences(data);
    let first = wanted[0];
    let mut at = 0;
    while at + wanted.len() <= changes.len() {
        if changes[at] == first && changes[at..].starts_with(&wanted) {
            return Some((at, data[at] ^ needle[0]));
        }
        at += 1;
    }
    None
}

/// The key with which a Windows program is hidden in the data, if one is.
pub fn hidden_program(data: &[u8]) -> Option<u8> {
    under_key(data, PROGRAM_TEXT)
        .map(|(_, key)| key)
        .filter(|key| *key != 0)
}

/// A program that was found under a key of more than one byte, or under a key that is
/// added to every byte.
pub struct Hidden {
    /// The key, for the report: `XOR key 13 9a 55 c7` or `ADD key 0x37`.
    pub how: String,
    /// The data without the key: from the start of the program on, if that was found.
    pub plain: Vec<u8>,
}

/// The longest XOR key that is looked for.
const LONGEST_KEY: usize = 16;

/// Where the pattern is in the data. `first` is the first byte of the pattern.
fn place_of(data: &[u8], pattern: &[u8]) -> Option<usize> {
    let first = *pattern.first()?;
    (0..data.len().checked_sub(pattern.len())? + 1)
        .find(|&at| data[at] == first && data[at..].starts_with(pattern))
}

/// The data from where its program starts: the `MZ` before the text that every program
/// has, if the header there names a place for the newer header that is inside the data or
/// would be, were the data whole. `None` if there is no such start.
pub fn from_program_start(plain: &[u8]) -> Option<&[u8]> {
    let text = place_of(plain, PROGRAM_TEXT)?;
    (text.saturating_sub(0x400)..text).rev().find_map(|at| {
        let program = &plain[at..];
        let newer = u32::from_le_bytes(program.get(0x3c..0x40)?.try_into().ok()?) as usize;
        let fits = match program.get(newer..newer + 4) {
            Some(mark) => mark == b"PE\0\0",
            None => newer < 0x1000,
        };
        (program.starts_with(b"MZ") && newer > text - at && fits).then_some(program)
    })
}

/// Finds a Windows program that is hidden with a key that is added to every byte, or with
/// an XOR key of 2 to 16 bytes that is used over and over. Two bytes that are as far apart
/// as the key is long are under the same byte of it, so their difference is the same as
/// before: the text that every program has is looked for in those differences.
pub fn hidden_wide(data: &[u8]) -> Option<Hidden> {
    let data = &data[..data.len().min(MOST_SEARCHED)];
    if data.len() < PROGRAM_TEXT.len() {
        return None;
    }
    let carved = |plain: Vec<u8>| match from_program_start(&plain) {
        Some(program) => program.to_vec(),
        None => plain,
    };
    // A key that is added: the differences of neighbours, taken by subtraction
    let steps = |bytes: &[u8]| -> Vec<u8> {
        bytes
            .windows(2)
            .map(|pair| pair[1].wrapping_sub(pair[0]))
            .collect()
    };
    if let Some(at) = place_of(&steps(data), &steps(PROGRAM_TEXT)) {
        let key = data[at].wrapping_sub(PROGRAM_TEXT[0]);
        if key != 0 {
            let plain: Vec<u8> = data.iter().map(|byte| byte.wrapping_sub(key)).collect();
            return Some(Hidden {
                how: format!("ADD key 0x{key:02x}"),
                plain: carved(plain),
            });
        }
    }
    for length in 2..=LONGEST_KEY {
        let apart = |bytes: &[u8]| -> Vec<u8> {
            bytes
                .iter()
                .zip(&bytes[length..])
                .map(|(a, b)| a ^ b)
                .collect()
        };
        let Some(at) = place_of(&apart(data), &apart(PROGRAM_TEXT)) else {
            continue;
        };
        let mut key = vec![0u8; length];
        for (offset, wanted) in PROGRAM_TEXT.iter().take(length).enumerate() {
            key[(at + offset) % length] = data[at + offset] ^ wanted;
        }
        // The same byte all over is a key of one byte, or none: those are found elsewhere
        if key.iter().all(|byte| *byte == key[0]) {
            return None;
        }
        let plain: Vec<u8> = data
            .iter()
            .enumerate()
            .map(|(place, byte)| byte ^ key[place % length])
            .collect();
        // The rest of the text has to come out as well
        if !plain[at..].starts_with(PROGRAM_TEXT) {
            continue;
        }
        let shown: Vec<String> = key.iter().map(|byte| format!("{byte:02x}")).collect();
        return Some(Hidden {
            how: format!("XOR key {}", shown.join(" ")),
            plain: carved(plain),
        });
    }
    None
}

pub fn xored(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|byte| byte ^ key).collect()
}

/// Notes what the bytes show: shellcode, or a program that is hidden with a key. `place`
/// says where the bytes are. `true` if something was noted.
pub fn note(features: &mut DocumentFeatures, place: &str, bytes: &[u8]) -> bool {
    let mut noted = false;
    let hits = scan(bytes);
    if !hits.is_empty() {
        let mut shown: Vec<String> = Vec::new();
        for hit in hits.iter().take(4) {
            shown.push(match hit.key {
                0 => format!("{} at 0x{:x}", hit.what, hit.at),
                key => format!("{} at 0x{:x} under XOR key 0x{key:02x}", hit.what, hit.at),
            });
        }
        // Bytes that do nothing, which are put in front of shellcode
        let sled = bytes
            .chunks(16)
            .take(MOST_SEARCHED / 16)
            .any(|chunk| chunk.len() == 16 && chunk.iter().all(|byte| *byte == 0x90));
        if sled {
            shown.push("a run of NOP bytes".to_string());
        }
        features.found(
            "shellcode",
            "Bytes that are the first steps of machine code (shellcode): finding its own place in memory or the libraries of Windows",
            6,
            &format!("{place}: {}", shown.join(", ")),
        );
        noted = true;
    }
    if let Some(key) = hidden_program(bytes) {
        features.found(
            "hidden_program",
            "A Windows program is hidden under a key",
            6,
            &format!("{place}: XOR key 0x{key:02x}"),
        );
        noted = true;
    } else if let Some(hidden) = hidden_wide(bytes) {
        features.found(
            "hidden_program",
            "A Windows program is hidden under a key",
            6,
            &format!("{place}: {}", hidden.how),
        );
        noted = true;
    }
    noted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(length: usize) -> Vec<u8> {
        let mut state = 0x2545_f491u32;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 8) as u8
            })
            .collect()
    }

    #[test]
    fn the_first_steps_of_shellcode_are_found() {
        let mut data = noise(100);
        data.extend([0x90; 32]);
        data.extend([0xe8, 0, 0, 0, 0, 0x5e]);
        data.extend(noise(50));
        data.extend([0x64, 0xa1, 0x30, 0, 0, 0]);
        let hits = scan(&data);
        assert_eq!(hits.len(), 2);
        assert_eq!(
            (hits[0].what, hits[0].at, hits[0].key),
            ("GetEIP (call, pop)", 132, 0)
        );
        assert_eq!((hits[1].what, hits[1].at), ("find kernel32 (PEB)", 188));

        let mut features = DocumentFeatures::default();
        assert!(note(&mut features, "object 1", &data));
        assert_eq!(features.indicators[0].id, "shellcode");
        assert_eq!(
            features.indicators[0].evidence,
            ["object 1: GetEIP (call, pop) at 0x84, find kernel32 (PEB) at 0xbc, a run of NOP bytes"]
        );
    }

    #[test]
    fn patterns_under_a_key_are_found_when_they_are_long_or_not_alone() {
        // Two different patterns under the same key
        let mut plain = noise(64);
        plain.extend([0xe8, 0, 0, 0, 0, 0x58]);
        plain.extend(noise(20));
        plain.extend([0x64, 0x8b, 0x52, 0x30, 0x8b, 0x52, 0x0c]);
        plain.extend(noise(20));
        let hits = scan(&xored(&plain, 0xf3));
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|hit| hit.key == 0xf3));

        // One short pattern under a key is not enough, one long pattern is
        let mut short = noise(64);
        short.extend([0xe8, 0, 0, 0, 0, 0x58]);
        short.extend(noise(20));
        assert!(scan(&xored(&short, 0x41)).is_empty());
        let mut long = noise(64);
        long.extend([0xfc, 0xe8, 0x82, 0, 0, 0, 0x60, 0x89, 0xe5]);
        long.extend(noise(20));
        assert_eq!(scan(&xored(&long, 0x23))[0].key, 0x23);
    }

    #[test]
    fn noise_and_text_have_no_shellcode() {
        assert!(scan(&noise(1 << 20)).is_empty());
        assert!(scan(
            b"The quick brown fox jumps over the lazy dog. "
                .repeat(200)
                .as_slice()
        )
        .is_empty());
        assert!(scan(&[0u8; 4096]).is_empty());
        assert!(scan(b"").is_empty());
        let mut features = DocumentFeatures::default();
        assert!(!note(&mut features, "x", &noise(4096)));
        assert!(features.indicators.is_empty());
    }

    #[test]
    fn text_and_programs_under_a_key_are_found() {
        let mut data = noise(300);
        data.extend(xored(b"see http://example.test/a for more", 0x5a));
        assert_eq!(under_key(&data, b"http://"), Some((304, 0x5a)));
        assert_eq!(under_key(b"plain http://x", b"http://"), Some((6, 0)));
        assert_eq!(under_key(&noise(5000), b"http://"), None);

        let mut program = b"MZ\x90\x00".to_vec();
        program.extend(noise(60));
        program.extend(b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd!\xb8\x01L\xcd!This program cannot be run in DOS mode.\r\n$");
        assert_eq!(hidden_program(&program), None);
        assert_eq!(hidden_program(&xored(&program, 0x77)), Some(0x77));
        let mut features = DocumentFeatures::default();
        assert!(note(&mut features, "the end", &xored(&program, 0x77)));
        assert_eq!(features.indicators[0].id, "hidden_program");
        assert_eq!(features.indicators[0].evidence, ["the end: XOR key 0x77"]);
    }

    fn program() -> Vec<u8> {
        let mut program =
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8".to_vec();
        program.resize(0x3c, 0);
        program.extend(0x80u32.to_le_bytes());
        program.extend(b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21");
        program.extend(PROGRAM_TEXT);
        program.extend(b".\r\r\n$");
        program.resize(0x80, 0);
        program.extend(b"PE\0\0");
        program.extend((0..400u32).map(|number| (number * 7 + number / 3) as u8));
        program
    }

    #[test]
    fn a_program_under_an_added_key_or_a_key_of_several_bytes_is_found() {
        let program = program();
        for key in 1..=255u8 {
            let mut hidden = b"junk before".to_vec();
            hidden.extend(program.iter().map(|byte| byte.wrapping_add(key)));
            // A key of 0x80 is the same added as XORed, and is found as a key of one byte
            if key != 0x80 {
                let found = hidden_wide(&hidden).unwrap_or_else(|| panic!("key 0x{key:02x}"));
                assert_eq!(found.how, format!("ADD key 0x{key:02x}"));
                assert_eq!(found.plain, program);
            }
        }
        let keys: [&[u8]; 4] = [
            &[0x13, 0x9a],
            &[0x13, 0x9a, 0x55, 0xc7],
            &[1, 2, 3, 4, 5, 6, 7],
            &[
                9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa,
            ],
        ];
        for key in keys {
            let hidden: Vec<u8> = b"\x00\x01\x02"
                .iter()
                .chain(&program)
                .enumerate()
                .map(|(place, byte)| byte ^ key[place % key.len()])
                .collect();
            let found = hidden_wide(&hidden).unwrap_or_else(|| panic!("{key:?}"));
            let shown: Vec<String> = key.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(found.how, format!("XOR key {}", shown.join(" ")));
            assert_eq!(found.plain, program);
        }
        // A program in the open, one under a key of one byte, and other data are not meant
        assert!(hidden_wide(&program).is_none());
        assert!(hidden_wide(&xored(&program, 0x41)).is_none());
        assert!(hidden_wide(&[0x41; 4096]).is_none());
        assert!(hidden_wide(b"short").is_none());
        let other: Vec<u8> = (0..100_000u32)
            .map(|number| (number.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        assert!(hidden_wide(&other).is_none());
    }

    #[test]
    fn a_program_is_taken_from_its_start() {
        let program = program();
        let mut data = b"MZ is not the start, and neither is this MZ".to_vec();
        data.extend(&program);
        assert_eq!(from_program_start(&data), Some(&program[..]));
        // The text alone, without a header before it
        assert_eq!(from_program_start(PROGRAM_TEXT), None);
        assert_eq!(from_program_start(&program[0x40..]), None);
        // A header that is cut off before the newer header counts if that would be in reach
        assert!(from_program_start(&program[..0x7c]).is_some());
    }
}
