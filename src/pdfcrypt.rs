//! Opens PDFs that are encrypted but ask for no password.
//!
//! A PDF can be encrypted with an empty password for opening it. A reader shows such a file
//! like any other, while a scanner sees only encrypted strings and streams: its links, its
//! JavaScript and its embedded files are out of sight. Here the empty password is tried, and
//! so are the passwords that are given with `--password`. If one fits, a copy of the file is
//! made in which every string and stream is decrypted, and that copy is examined.
//!
//! Read is the standard security handler in all its forms: RC4 with 40 to 128 bits, AES
//! with 128 bits and AES with 256 bits (revisions 2 to 6).

use crate::crypt::{Aes, Hash, Rc4};
use crate::objects::{Document, Encryption};
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};

/// The bytes that fill a password up to 32 bytes.
const PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

/// A copy of a file in which everything is decrypted, and the password that opened it.
pub struct Opened {
    pub data: Vec<u8>,
    pub password: String,
}

/// How strings and streams are encrypted.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cipher {
    Rc4,
    Aes128,
    Aes256,
}

/// Reads the string that starts at `at`, written `(...)` or `<...>`: its bytes, and where
/// it ends.
pub fn raw_string(bytes: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
    let mut raw = Vec::new();
    match bytes.get(at)? {
        b'(' => {
            let mut depth = 1;
            let mut at = at + 1;
            loop {
                let byte = *bytes.get(at)?;
                at += 1;
                match byte {
                    b'\\' => {
                        let next = *bytes.get(at)?;
                        at += 1;
                        match next {
                            b'n' => raw.push(b'\n'),
                            b'r' => raw.push(b'\r'),
                            b't' => raw.push(b'\t'),
                            b'b' => raw.push(8),
                            b'f' => raw.push(12),
                            b'0'..=b'7' => {
                                let mut value = (next - b'0') as u32;
                                for _ in 0..2 {
                                    match bytes.get(at) {
                                        Some(&digit @ b'0'..=b'7') => {
                                            value = value * 8 + (digit - b'0') as u32;
                                            at += 1;
                                        }
                                        _ => break,
                                    }
                                }
                                raw.push(value as u8);
                            }
                            b'\r' => {
                                if bytes.get(at) == Some(&b'\n') {
                                    at += 1;
                                }
                            }
                            b'\n' => {}
                            other => raw.push(other),
                        }
                    }
                    b'(' => {
                        depth += 1;
                        raw.push(byte);
                    }
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some((raw, at));
                        }
                        raw.push(byte);
                    }
                    // A line end of two bytes counts as one
                    b'\r' => {
                        if bytes.get(at) == Some(&b'\n') {
                            at += 1;
                        }
                        raw.push(b'\n');
                    }
                    _ => raw.push(byte),
                }
            }
        }
        b'<' if bytes.get(at + 1) != Some(&b'<') => {
            let length = bytes[at + 1..].iter().position(|&byte| byte == b'>')?;
            let digits: Vec<u8> = bytes[at + 1..at + 1 + length]
                .iter()
                .copied()
                .filter(u8::is_ascii_hexdigit)
                .collect();
            for pair in digits.chunks(2) {
                let value = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
                raw.push(if pair.len() == 2 { value } else { value << 4 });
            }
            Some((raw, at + 2 + length))
        }
        _ => None,
    }
}

fn find(bytes: &[u8], from: usize, what: &[u8]) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(what.len())
        .position(|window| window == what)
        .map(|at| from + at)
}

/// The string that is the value of the key in a dictionary.
fn string_after(bytes: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut from = 0;
    while let Some(at) = find(bytes, from, key) {
        from = at + key.len();
        let value = from
            + bytes[from..]
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
        if matches!(bytes.get(value), Some(b'(' | b'<')) && bytes.get(value + 1) != Some(&b'<') {
            if let Some((raw, _)) = raw_string(bytes, value) {
                return Some(raw);
            }
        }
    }
    None
}

/// The first of the two strings of `/ID` in a trailer.
pub fn first_id(trailer: &[u8]) -> Option<Vec<u8>> {
    let at = find(trailer, 0, b"/ID")?;
    let open = find(trailer, at, b"[")?;
    let value = open
        + 1
        + trailer[open + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_whitespace())
            .count();
    raw_string(trailer, value).map(|(raw, _)| raw)
}

fn md5(parts: &[&[u8]]) -> Vec<u8> {
    Hash::Md5.of(parts)
}

/// AES with a key of 16 bytes on whole blocks that are chained, for the hash below.
fn encrypt_chained(key: &[u8], start: &[u8], data: &mut [u8]) -> Option<()> {
    let cipher = aes::Aes128::new_from_slice(key).ok()?;
    let mut before = [0u8; 16];
    before.copy_from_slice(start.get(..16)?);
    for block in data.chunks_exact_mut(16) {
        for (byte, mask) in block.iter_mut().zip(before) {
            *byte ^= mask;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
        before.copy_from_slice(block);
    }
    Some(())
}

/// The hash of revision 6: rounds of AES and of three hashes in turn, as many as the data
/// itself asks for.
fn hash_6(password: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    let mut key = Hash::Sha256.of(&[password, salt]);
    let mut round = 0usize;
    loop {
        let mut once = password.to_vec();
        once.extend(&key);
        let mut data = Vec::with_capacity(once.len() * 64);
        for _ in 0..64 {
            data.extend(&once);
        }
        encrypt_chained(&key[..16], &key[16..32], &mut data)?;
        let sum: u32 = data[..16].iter().map(|byte| *byte as u32).sum();
        key = match sum % 3 {
            0 => Hash::Sha256.of(&[&data]),
            1 => Hash::Sha384.of(&[&data]),
            _ => Hash::Sha512.of(&[&data]),
        };
        round += 1;
        let last = *data.last()? as usize;
        if round >= 64 && last + 32 <= round {
            break;
        }
        if round > 2048 {
            return None;
        }
    }
    key.truncate(32);
    Some(key)
}

/// What is needed to decrypt a file.
struct Handler {
    key: Vec<u8>,
    strings: Option<Cipher>,
    streams: Option<Cipher>,
    metadata: bool,
}

/// The key of the file, if the password opens it.
fn file_key(
    dictionary: &[u8],
    stated: &Encryption,
    id: &[u8],
    password: &str,
    cipher: Cipher,
    plain_metadata: bool,
) -> Option<Vec<u8>> {
    let revision = stated.revision?;
    let owner = string_after(dictionary, b"/O")?;
    let user = string_after(dictionary, b"/U")?;
    if revision >= 5 {
        // The password as UTF-8, at most 127 bytes
        let password = &password.as_bytes()[..password.len().min(127)];
        let (stored, validation, salt) = (user.get(..32)?, user.get(32..40)?, user.get(40..48)?);
        let (checked, between) = match revision {
            5 => (
                Hash::Sha256.of(&[password, validation]),
                Hash::Sha256.of(&[password, salt]),
            ),
            _ => (hash_6(password, validation)?, hash_6(password, salt)?),
        };
        if checked != stored {
            return None;
        }
        let mut key = string_after(dictionary, b"/UE")?;
        key.truncate(32);
        if key.len() != 32 {
            return None;
        }
        Aes::new(&between)?.decrypt_chained(&mut key, &[0u8; 16]);
        return Some(key);
    }

    let length = match (revision, stated.key_length) {
        (2, _) => 5,
        (_, Some(bits)) if (40..=128).contains(&bits) => bits as usize / 8,
        (_, Some(bytes)) if (5..=16).contains(&bytes) => bytes as usize,
        _ if cipher == Cipher::Aes128 || stated.version == Some(4) => 16,
        _ => 5,
    };
    let mut padded = password.as_bytes()[..password.len().min(32)].to_vec();
    padded.extend(&PADDING[..32 - padded.len()]);
    let permissions = (stated.permissions.unwrap_or(0) as i32).to_le_bytes();
    let mut parts: Vec<&[u8]> = vec![&padded, owner.get(..32)?, &permissions, id];
    if revision >= 4 && plain_metadata {
        parts.push(&[0xff, 0xff, 0xff, 0xff]);
    }
    let mut key = md5(&parts);
    if revision >= 3 {
        for _ in 0..50 {
            key = md5(&[&key[..length]]);
        }
    }
    key.truncate(length);

    // The check: what the key makes of the padding is what the file has under /U
    if revision == 2 {
        if Rc4::new(&key).apply(&PADDING) != user.get(..32)? {
            return None;
        }
    } else {
        let mut check = Rc4::new(&key).apply(&md5(&[&PADDING, id]));
        for round in 1..=19u8 {
            let turned: Vec<u8> = key.iter().map(|byte| byte ^ round).collect();
            check = Rc4::new(&turned).apply(&check);
        }
        if check.get(..16)? != user.get(..16)? {
            return None;
        }
    }
    Some(key)
}

/// Reads how the file is encrypted, and tries the passwords.
fn handler(dictionary: &[u8], stated: &Encryption, id: &[u8]) -> Option<(Handler, String)> {
    if stated.filter.as_deref() != Some("/Standard") {
        return None;
    }
    let names = String::from_utf8_lossy(dictionary).into_owned();
    let has = |name: &str| names.contains(name);
    let cipher = match stated.version? {
        1 | 2 => Cipher::Rc4,
        4 if has("/AESV2") => Cipher::Aes128,
        4 => Cipher::Rc4,
        5 => Cipher::Aes256,
        _ => return None,
    };
    let squeezed: String = names.split_whitespace().collect();
    let of = |filter: &str| match squeezed.contains(&format!("{filter}/Identity")) {
        true => None,
        false => Some(cipher),
    };
    let plain_metadata = squeezed.contains("/EncryptMetadatafalse");
    let mut passwords = vec![String::new()];
    passwords.extend(crate::crypt::given());
    for password in passwords {
        let key = file_key(dictionary, stated, id, &password, cipher, plain_metadata);
        if let Some(key) = key {
            return Some((
                Handler {
                    key,
                    strings: of("/StrF"),
                    streams: of("/StmF"),
                    metadata: !plain_metadata,
                },
                password,
            ));
        }
    }
    None
}

/// Decrypts one string or stream of the object with this number and generation.
fn decrypted(key: &[u8], cipher: Cipher, number: u64, generation: u64, data: &[u8]) -> Vec<u8> {
    let own = |salted: bool| {
        let mut parts: Vec<&[u8]> = vec![key];
        let number = (number as u32).to_le_bytes();
        let generation = (generation as u32).to_le_bytes();
        parts.push(&number[..3]);
        parts.push(&generation[..2]);
        if salted {
            parts.push(b"sAlT");
        }
        let mut own = md5(&parts);
        own.truncate((key.len() + 5).min(16));
        own
    };
    let chained = |key: &[u8]| {
        // The first block is where the chain starts, and the last block is filled up
        let Some(cipher) = Aes::new(key) else {
            return Vec::new();
        };
        if data.len() < 32 {
            return Vec::new();
        }
        let (start, rest) = data.split_at(16);
        let mut plain = rest[..rest.len() / 16 * 16].to_vec();
        cipher.decrypt_chained(&mut plain, start);
        let filled = plain.last().copied().unwrap_or(0) as usize;
        if (1..=16).contains(&filled) && filled <= plain.len() {
            plain.truncate(plain.len() - filled);
        }
        plain
    };
    match cipher {
        Cipher::Rc4 => Rc4::new(&own(false)).apply(data),
        Cipher::Aes128 => chained(&own(true)),
        Cipher::Aes256 => chained(key),
    }
}

/// A string as it is written in a file: as text if it is text, so that it can be read and
/// searched, and otherwise as hex digits.
fn written(bytes: &[u8]) -> Vec<u8> {
    if !bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return hex(bytes);
    }
    let mut written = vec![b'('];
    for &byte in bytes {
        if matches!(byte, b'(' | b')' | b'\\') {
            written.push(b'\\');
        }
        written.push(byte);
    }
    written.push(b')');
    written
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(bytes.len() * 2 + 2);
    written.push(b'<');
    for byte in bytes {
        written.extend(format!("{byte:02x}").bytes());
    }
    written.push(b'>');
    written
}

/// Opens an encrypted file if the empty password or a given one fits. `dictionary` is the
/// encryption dictionary, `own` the number of the object it is, and `id` the first string of
/// `/ID`.
pub fn open(
    data: &[u8],
    document: &Document,
    dictionary: &[u8],
    stated: &Encryption,
    own: Option<u64>,
    id: &[u8],
) -> Option<Opened> {
    let (handler, password) = handler(dictionary, stated, id)?;
    let mut plain = Vec::with_capacity(data.len());
    let mut copied = 0;
    // Each object once, in the order of the file
    let mut objects: Vec<&crate::objects::Object> = document.objects.iter().collect();
    objects.sort_by_key(|object| object.start);
    for object in objects {
        let kind = object.kind.as_deref();
        // The encryption dictionary and the cross-reference streams are never encrypted
        if object.start < copied || Some(object.number) == own || kind == Some("/XRef") {
            continue;
        }
        let end = object
            .stream
            .as_ref()
            .map_or(object.end, |stream| stream.start);
        if let Some(cipher) = handler.strings {
            let mut at = object.start;
            while at < end {
                match data[at] {
                    b'<' if data.get(at + 1) == Some(&b'<') => at += 2,
                    b'(' | b'<' => match raw_string(&data[..end], at) {
                        Some((raw, after)) => {
                            plain.extend(&data[copied..at]);
                            plain.extend(written(&decrypted(
                                &handler.key,
                                cipher,
                                object.number,
                                object.generation,
                                &raw,
                            )));
                            copied = after;
                            at = after;
                        }
                        None => at += 1,
                    },
                    b'%' => {
                        while at < end && !matches!(data[at], b'\r' | b'\n') {
                            at += 1;
                        }
                    }
                    _ => at += 1,
                }
            }
        }
        let (Some(stream), Some(cipher)) = (&object.stream, handler.streams) else {
            continue;
        };
        if kind == Some("/Metadata") && !handler.metadata {
            continue;
        }
        plain.extend(&data[copied..stream.start]);
        plain.extend(decrypted(
            &handler.key,
            cipher,
            object.number,
            object.generation,
            &data[stream.start..stream.end],
        ));
        // A line end, so that the word after the data stands alone
        plain.push(b'\n');
        copied = stream.end;
    }
    plain.extend(&data[copied..]);
    Some(Opened {
        data: plain,
        password,
    })
}

#[cfg(test)]
mod tests {
    //! The files that are read here were encrypted with another program, pypdf, so that a
    //! mistake made here in both directions would not go unseen. Each has one page with a
    //! link over a picture, and a script in a stream.

    use crate::objects::examine;

    const WITHOUT_PASSWORD: [(&str, &[u8], i64, i64); 5] = [
        (
            "RC4, 40 bits",
            include_bytes!("../tests/data/encrypted_rc4_40.pdf"),
            1,
            2,
        ),
        (
            "RC4, 128 bits",
            include_bytes!("../tests/data/encrypted_rc4_128.pdf"),
            2,
            3,
        ),
        (
            "AES, 128 bits",
            include_bytes!("../tests/data/encrypted_aes_128.pdf"),
            4,
            4,
        ),
        (
            "AES, 256 bits, revision 5",
            include_bytes!("../tests/data/encrypted_aes_256_r5.pdf"),
            5,
            5,
        ),
        (
            "AES, 256 bits",
            include_bytes!("../tests/data/encrypted_aes_256.pdf"),
            5,
            6,
        ),
    ];

    #[test]
    fn a_file_that_opens_without_a_password_is_decrypted() {
        for (name, file, version, revision) in WITHOUT_PASSWORD {
            let found = examine(file);
            let stated = found.encryption.as_ref().expect(name);
            assert_eq!(
                (stated.version, stated.revision),
                (Some(version), Some(revision)),
                "{name}"
            );
            assert!(stated.opened, "{name}");
            assert_eq!(stated.password.as_deref(), Some(""), "{name}");
            // A stream and a string were decrypted
            assert_eq!(found.scripts.len(), 1, "{name}");
            assert!(
                found.scripts[0]
                    .1
                    .contains("http://198.51.100.7/hidden-note"),
                "{name}"
            );
            assert_eq!(found.click_targets.len(), 1, "{name}");
            assert_eq!(
                found.click_targets[0].url, "https://landing.example.test/square",
                "{name}"
            );
            let plain = String::from_utf8_lossy(found.plain.as_deref().expect(name)).to_string();
            assert!(
                plain.contains("(https://landing.example.test/square)"),
                "{name}"
            );
        }
    }

    #[test]
    fn a_file_that_needs_a_password_stays_closed() {
        let found = examine(include_bytes!(
            "../tests/data/encrypted_aes_256_password.pdf"
        ));
        let stated = found.encryption.as_ref().unwrap();
        assert!(!stated.opened);
        assert_eq!(stated.password, None);
        assert!(found.scripts.is_empty() && found.click_targets.is_empty());
        assert!(found.plain.is_none());
    }

    #[test]
    fn strings_are_read_as_they_are_written() {
        use super::raw_string;
        assert_eq!(
            raw_string(b"(a\\(b\\)\\101\\n)", 0),
            Some((b"a(b)A\n".to_vec(), 14))
        );
        assert_eq!(
            raw_string(b"(a (b) c) x", 0),
            Some((b"a (b) c".to_vec(), 9))
        );
        assert_eq!(raw_string(b"<41 4> x", 0), Some((b"A@".to_vec(), 6)));
    }
}
