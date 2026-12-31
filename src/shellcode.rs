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
/// How many steps the shellcode machine may take from one start.
const MOST_STEPS: u64 = 2_000_000;
/// How many starts are tried, the most telling first.
const MOST_STARTS: usize = 6;
/// How many of the calls of Windows functions are put in the evidence.
const SHOWN_CALLS: usize = 12;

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

/// The most places at which a read of the process block is tried.
const MOST_TRIED: usize = 24;
/// How many bytes before such a place a run is started from at the most.
const BEFORE: usize = 16;
/// The most steps of a run that looks for shellcode.
const STEPS_OF_SEARCH: u64 = 400_000;
const FOUND_BY_RUNNING: &str = "code that looks for the libraries of Windows, found by running it";

/// Whether an instruction that reads from the segment of the thread starts here: `mov` or
/// `push` with the prefix `FS`, from the address 0x30, where the process block is named, or
/// from an address in a register. `add` and `xor` into an empty register read as well.
fn reads_thread_block(bytes: &[u8]) -> bool {
    let from_0x30 = |rest: &[u8]| rest.starts_with(&[0x30, 0, 0, 0]);
    match bytes {
        [0x64, 0xa1, rest @ ..] => from_0x30(rest),
        [0x64, 0x8b | 0x03 | 0x33 | 0xff, modrm, rest @ ..] => {
            let (way, register, base) = (modrm >> 6, (modrm >> 3) & 7, modrm & 7);
            // `FF /6` is `push`; with `mov`, `add` and `xor` every register can take the value
            let reads = bytes[1] != 0xff || register == 6;
            reads
                && match (way, base) {
                    (0, 5) => from_0x30(rest),
                    (0, 4) | (3, _) => false,
                    (0, _) => true,
                    (1, 4) => rest.get(1) == Some(&0x30),
                    (1, _) => rest.first() == Some(&0x30),
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Shellcode that no pattern marks, found by what it does (Polychronakis et al., 2010).
///
/// Shellcode for Windows has to find the libraries of the process, and the way that works
/// everywhere is to read the process block through the segment of the thread. The bytes are
/// run from each place where such a read stands, and from the bytes before it, which set
/// the registers. A run counts if it reads the list of loaded libraries and then the names
/// of the functions of one, or calls a function: bytes that are not code do not do that.
pub fn found_by_running(data: &[u8]) -> Vec<Hit> {
    let data = &data[..data.len().min(MOST_SEARCHED)];
    let mut found: Vec<Hit> = Vec::new();
    let mut tried = 0;
    let mut at = 0;
    while at + 3 <= data.len() && tried < MOST_TRIED && found.len() < 2 {
        if data[at] != 0x64 || !reads_thread_block(&data[at..]) {
            at += 1;
            continue;
        }
        tried += 1;
        for before in 0..=BEFORE.min(at) {
            let start = at - before;
            let run = crate::emulate::run(data, start, STEPS_OF_SEARCH);
            if run.read_libraries && (run.read_names || !run.calls.is_empty()) {
                found.push(Hit {
                    what: FOUND_BY_RUNNING,
                    at: start,
                    key: 0,
                    length: 8,
                });
                break;
            }
        }
        at += 1;
    }
    found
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
/// What running the shellcode showed, if it did anything that is worth reporting: the calls
/// of Windows functions and the texts among their arguments, with the key under which the
/// code was read. `None` if nothing ran far enough to call a function or find the libraries.
pub struct Ran {
    pub key: u8,
    pub calls: Vec<String>,
    pub texts: Vec<String>,
    pub found_libraries: bool,
    pub steps: u64,
    /// How many instructions ran from bytes that the code wrote itself: a decoder stub.
    pub decoded_itself: bool,
    /// The bytes as they are after the run, so that what a decoder stub laid bare is read.
    pub image: Vec<u8>,
}

/// Runs the bytes as shellcode from the places that the patterns mark, under the key of each,
/// and keeps the run that did the most. A run counts only if it called a Windows function or
/// looked for the libraries: that tells shellcode from bytes that merely start like it.
pub fn emulated(data: &[u8], hits: &[Hit]) -> Option<Ran> {
    let mut starts: Vec<(usize, u8)> = Vec::new();
    for hit in hits {
        if !starts
            .iter()
            .any(|(at, key)| *at == hit.at && *key == hit.key)
        {
            starts.push((hit.at, hit.key));
        }
    }
    // The very start under each key that a pattern was found with, in case the marks are
    // inside a decoder that is entered from the top
    let mut keys: Vec<u8> = hits.iter().map(|hit| hit.key).collect();
    keys.sort_unstable();
    keys.dedup();
    for key in keys {
        if !starts.iter().any(|(at, other)| *at == 0 && *other == key) {
            starts.push((0, key));
        }
    }
    starts.truncate(MOST_STARTS);

    let mut best: Option<Ran> = None;
    for (at, key) in starts {
        let plain = match key {
            0 => data.to_vec(),
            key => xored(data, key),
        };
        let run = crate::emulate::run(&plain, at, MOST_STEPS);
        let found =
            run.read_libraries || run.read_names || !run.calls.is_empty() || run.image_writes >= 16;
        if !found {
            continue;
        }
        let ran = Ran {
            key,
            calls: run.calls,
            texts: run.texts,
            found_libraries: run.read_libraries || run.read_names,
            steps: run.steps,
            decoded_itself: run.image_writes >= 16 || run.ran_written > 0,
            image: run.image,
        };
        // The run that called the most functions says the most; among equal ones, the one
        // that read as it is
        let better = match &best {
            None => true,
            Some(best) => {
                (
                    ran.calls.len(),
                    ran.found_libraries,
                    ran.decoded_itself,
                    best.key != 0,
                ) > (
                    best.calls.len(),
                    best.found_libraries,
                    best.decoded_itself,
                    ran.key != 0,
                )
            }
        };
        if better {
            best = Some(ran);
        }
    }
    best
}

pub fn note(features: &mut DocumentFeatures, place: &str, bytes: &[u8]) -> bool {
    let mut noted = false;
    let mut hits = scan(bytes);
    if hits.is_empty() {
        hits = found_by_running(bytes);
    }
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

        // The shellcode is run in a machine of its own to see what it does
        if let Some(ran) = emulated(bytes, &hits) {
            let under = match ran.key {
                0 => String::new(),
                key => format!(" (read under XOR key 0x{key:02x})"),
            };
            if !ran.calls.is_empty() {
                let shown: Vec<String> = ran.calls.iter().take(SHOWN_CALLS).cloned().collect();
                features.found(
                    "shellcode_behavior",
                    "Running the shellcode in a machine of its own showed what it does: it calls these functions of Windows",
                    7,
                    &format!("{place}{under}: {}", shown.join("; ")),
                );
            } else if ran.found_libraries {
                features.found(
                    "shellcode_behavior",
                    "Running the shellcode in a machine of its own showed that it looks for the libraries of Windows to find functions by the sums of their names",
                    4,
                    &format!("{place}{under}: looked for the loaded libraries over {} steps", ran.steps),
                );
            }
            // The texts the code used (addresses, commands, file names) are searched for URLs
            for text in &ran.texts {
                features.search(text.as_bytes());
            }
            // What a decoder stub laid bare in the bytes themselves is searched too
            if ran.decoded_itself {
                features.search(&ran.image);
            }
        }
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
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    /// Shellcode that walks the process environment block to kernel32, reads the export table
    /// and calls WinExec("calc.exe", 1) by the ordinal of WinExec. Assembled with keystone.
    const CALLS_WINEXEC: &str = "648b1d300000008b5b0c8b5b148b1b8b1b8b5b108b433c01d88b407801d88b781c01df8b875c01000001d889c56a00682e6578656863616c6389e16a0151ffd56a00ffd5c3";

    /// A GetEIP (call, pop) stub that decodes a trailing blob in place with a one-byte XOR
    /// key, laying bare the address "http://evil.example.test/x.bin".
    const DECODER: &str = "e8000000005e83c610b91f00000080365546e2fac33d2121256f7a7a30233c397b302d34382539307b213026217a2d7b373c3b55";

    #[test]
    fn running_the_shellcode_shows_the_functions_it_calls() {
        let code = hex(CALLS_WINEXEC);
        let ran = emulated(&code, &scan(&code)).expect("it calls a function");
        assert_eq!(ran.key, 0);
        assert!(ran.found_libraries);
        assert!(
            ran.calls
                .iter()
                .any(|call| call == "WinExec(\"calc.exe\", 1)"),
            "{:?}",
            ran.calls
        );
        assert!(ran.texts.iter().any(|text| text == "calc.exe"));

        let mut features = DocumentFeatures::default();
        assert!(note(&mut features, "object 1", &code));
        let behavior = features
            .indicators
            .iter()
            .find(|indicator| indicator.id == "shellcode_behavior")
            .expect("the behaviour is noted");
        assert_eq!(behavior.weight, 7);
        assert!(
            behavior.evidence[0].contains("WinExec(\"calc.exe\", 1)"),
            "{:?}",
            behavior.evidence
        );
        assert!(features.text.contains("calc.exe"));
    }

    #[test]
    fn a_decoder_stub_is_run_and_what_it_lays_bare_is_read() {
        let code = hex(DECODER);
        let ran = emulated(&code, &scan(&code)).expect("the stub runs");
        assert!(ran.decoded_itself);
        let bare = String::from_utf8_lossy(&ran.image);
        assert!(bare.contains("http://evil.example.test/x.bin"), "{bare:?}");

        let mut features = DocumentFeatures::default();
        assert!(note(&mut features, "the data after the end", &code));
        assert!(features.has("shellcode"));
        // The decoded address is in the text that URLs are searched in
        assert!(features.text.contains("http://evil.example.test/x.bin"));
    }

    #[test]
    fn bytes_that_only_start_like_shellcode_do_not_run_into_a_behavior() {
        // A GetEIP pattern followed by bytes that do nothing of note: it is still flagged as
        // shellcode, but running it finds no function and no library
        let mut code = vec![0xe8, 0, 0, 0, 0, 0x5e];
        code.extend([0x90; 8]);
        code.push(0xc3);
        let ran = emulated(&code, &scan(&code));
        assert!(ran.is_none(), "nothing worth reporting should run");
        let mut features = DocumentFeatures::default();
        note(&mut features, "object 1", &code);
        assert!(features.has("shellcode"));
        assert!(!features.has("shellcode_behavior"));
    }
}

#[cfg(test)]
mod by_running {
    use super::*;

    /// Shellcode that no pattern marks: the address of the process block is put into a
    /// register first, the list of libraries is walked, and the names of the functions of
    /// the third library are read.
    const WALK: &[u8] = &[
        0x6a, 0x30, 0x59, // push 0x30; pop ecx
        0x64, 0x8b, 0x01, // mov eax, fs:[ecx]
        0x8b, 0x40, 0x0c, // mov eax, [eax+0x0c]
        0x8b, 0x40, 0x14, // mov eax, [eax+0x14]
        0x8b, 0x00, 0x8b, 0x00, // mov eax, [eax] (twice)
        0x8b, 0x40, 0x10, // mov eax, [eax+0x10]: the base of the library
        0x8b, 0x58, 0x3c, 0x01, 0xc3, // mov ebx, [eax+0x3c]; add ebx, eax
        0x8b, 0x5b, 0x78, 0x01, 0xc3, // mov ebx, [ebx+0x78]; add ebx, eax
        0x8b, 0x73, 0x20, 0x01, 0xc6, // mov esi, [ebx+0x20]; add esi, eax
        0x8b, 0x0e, 0x01, 0xc1, // mov ecx, [esi]; add ecx, eax
        0x8b, 0x11, // mov edx, [ecx]: the first letters of a name
        0xf4, // hlt
    ];

    /// Bytes that are not code, of a fixed kind.
    fn filler(count: u32, factor: u32) -> Vec<u8> {
        (0..count)
            .map(|at| (at.wrapping_mul(factor) >> 9) as u8)
            .collect()
    }

    #[test]
    fn a_read_of_the_thread_block_is_told() {
        for bytes in [
            &[0x64, 0xa1, 0x30, 0, 0, 0][..],
            &[0x64, 0x8b, 0x01],
            &[0x64, 0x8b, 0x41, 0x30],
            &[0x64, 0x8b, 0x3d, 0x30, 0, 0, 0],
            &[0x64, 0x03, 0x40, 0x30],
            &[0x64, 0xff, 0x35, 0x30, 0, 0, 0],
            &[0x64, 0xff, 0x31],
            &[0x64, 0x8b, 0x44, 0x24, 0x30],
        ] {
            assert!(reads_thread_block(bytes), "{bytes:02x?}");
        }
        for bytes in [
            &[0x64, 0xa1, 0x18, 0, 0, 0][..],
            &[0x64, 0x8b, 0x41, 0x18],
            &[0x64, 0x8b, 0xc1],
            &[0x64, 0xff, 0x11],
            &[0x64, 0x6c, 0x6c, 0x00],
            &[0x64],
        ] {
            assert!(!reads_thread_block(bytes), "{bytes:02x?}");
        }
    }

    #[test]
    fn shellcode_that_no_pattern_marks_is_found_by_running_it() {
        let mut data = filler(3_000, 2_654_435_761);
        data.extend_from_slice(WALK);
        data.extend(filler(3_000, 40_503));
        assert!(scan(&data).is_empty());
        let found = found_by_running(&data);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].at, found[0].what), (3_000, FOUND_BY_RUNNING));

        let mut features = DocumentFeatures::default();
        assert!(note(&mut features, "object 1", &data));
        assert_eq!(features.indicators[0].id, "shellcode");
        assert_eq!(
            features.indicators[0].evidence,
            ["object 1: code that looks for the libraries of Windows, found by running it at 0xbb8"]
        );
        assert_eq!(features.indicators[1].id, "shellcode_behavior");
    }

    #[test]
    fn bytes_that_only_read_the_thread_block_are_not_shellcode() {
        // The read alone, and the walk without the names
        let mut data = filler(3_000, 2_654_435_761);
        data.extend_from_slice(&WALK[..19]);
        data.push(0xf4);
        data.extend(filler(3_000, 40_503));
        assert!(found_by_running(&data).is_empty());
        // Many places that start like such a read, in bytes that are not code
        let mut many = Vec::new();
        for at in 0..2_000u32 {
            many.extend_from_slice(&[0x64, 0x8b, 0x01]);
            many.extend(filler(13, at | 1));
        }
        assert!(found_by_running(&many).is_empty());
        let mut features = DocumentFeatures::default();
        assert!(!note(&mut features, "object 1", &many));
    }
}
